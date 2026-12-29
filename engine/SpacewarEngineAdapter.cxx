// SPDX-License-Identifier: MIT
//
// SpacewarEngineAdapter.cxx - Windows Biometric Framework (WBF) Engine Adapter
// plug-in for Nothing Phone (1) (Spacewar) Goodix GW9578 on-TEE fingerprint sensor.
//
// Loaded by WbioSrvc alongside Microsoft built-in WinBioSensorAdapter.dll and
// WinBioStorageAdapter.dll. All biometric matching and template enrollment occur
// inside the Goodix TrustZone TA via SpacewarFpWbdi.sys; WinBioStorageAdapter.dll
// stores 16-byte SPFP_WBF_TEMPLATE_BLOB identity mappings ({magic, version, gid, fid}).

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <winioctl.h>
#include <bcrypt.h>
#include <winbio_types.h>
#include <winbio_ioctl.h>
#include <winbio_err.h>
#ifndef ARGUMENT_PRESENT
#define ARGUMENT_PRESENT(ArgumentPointer) \
    ((CHAR*)((ULONG_PTR)(ArgumentPointer)) != (CHAR*)(NULL))
#endif
#include <winbio_adapter.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

// WDK 10.0.28000.0 names for the BIR ValidFields bitmasks used by spacewar_wbf_abi.h
#ifndef WINBIO_BIR_FIELD_SUBTYPE
#define WINBIO_BIR_FIELD_SUBTYPE      WINBIO_BIR_FIELD_BIOMETRIC_SUBTYPE
#endif
#ifndef WINBIO_BIR_FIELD_PURPOSE
#define WINBIO_BIR_FIELD_PURPOSE      WINBIO_BIR_FIELD_BIOMETRIC_PURPOSE
#endif
#ifndef WINBIO_BIR_FIELD_DATA_QUALITY
#define WINBIO_BIR_FIELD_DATA_QUALITY WINBIO_BIR_FIELD_QUALITY
#endif

#include "../common/spacewar_wbf_abi.h"
#include "../common/gf_wire.h"

// ============================================================================
// Constants & Identifiers
// ============================================================================

namespace {

// Unique AdapterId GUID: {5A9E4C21-7B3F-4D82-A16E-957853504650}
constexpr GUID kSpacewarEngineAdapterId = {
    0x5a9e4c21U, 0x7b3fU, 0x4d82U,
    { 0xa1U, 0x6eU, 0x95U, 0x78U, 0x53U, 0x50U, 0x46U, 0x50U }
};

constexpr GUID kGuidNull = { 0U, 0U, 0U, { 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U } };

// Goodix GW9578 enrollment requires 20 touches
constexpr SIZE_T   kEnrollSampleHint       = 20U;
constexpr int32_t  kGfErrorCompareFail     = 1141; // GF_ERROR_COMPARE_FAIL
constexpr ULONG    kPbtApmSuspend          = 0x0004UL;
constexpr SIZE_T   kSha256DigestBytes      = 32U;
constexpr SIZE_T   kSha1DigestBytes        = 20U;
constexpr SIZE_T   kMaxStorageFingersCache = 256U;

// Static adapter-owned double-NUL-terminated ASCII OID list.
// Includes both NIST SHA-256 (preferred / default) and OIWSEC SHA-1
// (Windows 11 WbioSrvc scans QueryHashAlgorithms specifically for "1.3.14.3.2.26").
constexpr char kOidSha256[] = "2.16.840.1.101.3.4.2.1";
constexpr char kOidSha1[]   = "1.3.14.3.2.26";

static UCHAR g_SupportedHashAlgorithms[] =
    "2.16.840.1.101.3.4.2.1\0"
    "1.3.14.3.2.26\0";

static_assert(sizeof(kOidSha256) - 1U == 22U, "SHA-256 OID length");
static_assert(sizeof(kOidSha1) - 1U == 13U,   "SHA-1 OID length");
static_assert(sizeof(g_SupportedHashAlgorithms) == 23U + 14U + 1U, "Double-NUL OID buffer size");

enum class SpfpHashAlg : uint32_t {
    Sha256 = 0U,
    Sha1   = 1U,
};

} // namespace

// Injectable transport callback type (used by x64 ASan unit tests; defaults to
// overlapped DeviceIoControl in production).
typedef BOOL (WINAPI* PFN_SPFP_IOCTL)(
    HANDLE      deviceHandle,
    DWORD       ioctlCode,
    const void* inBuf,
    DWORD       inLen,
    void*       outBuf,
    DWORD       outLen,
    DWORD*      bytesReturned,
    void*       userCtx);

// Per-pipeline private context (Pipeline->EngineContext).
struct _WINIBIO_ENGINE_CONTEXT {
    // Current captured sample / feature set
    bool                     hasSample;
    SPFP_WBF_SAMPLE_PAYLOAD  lastSample;
    WINBIO_BIR_PURPOSE       lastPurpose;

    // Active enrollment state
    bool                     enrolling;
    uint32_t                 enrollGid;
    uint32_t                 enrollFid;
    uint32_t                 enrollSamplesRem;
    uint32_t                 enrollInitialTotal;
    uint32_t                 enrollGoodCount;
    bool                     enrollReady;
    bool                     enrollDuplicate;
    uint32_t                 enrollDuplicateGid;
    uint32_t                 enrollDuplicateFid;
    WINBIO_BIOMETRIC_SUBTYPE enrollSubFactor;
    WINBIO_REJECT_DETAIL     lastRejectDetail;

    // Template hash state (adapter-owned buffer kept valid until ClearContext /
    // CommitEnrollment / DiscardEnrollment / Detach)
    SpfpHashAlg              hashAlg;
    UCHAR                    hashBuf[kSha256DigestBytes];
    SIZE_T                   hashSize;

    // Adapter-owned copy of matched record PayloadBlob (kept valid until ClearContext / Detach)
    PUCHAR                   payloadBuf;
    SIZE_T                   payloadSize;

    // V3 lifecycle state
    bool                     activated;

    // IOCTL transport hook
    PFN_SPFP_IOCTL           ioctlFn;
    void*                    ioctlUserCtx;
};

namespace {

// ============================================================================
// Internal Helpers
// ============================================================================

HANDLE ResolveDeviceHandle(const WINBIO_PIPELINE* pipeline) {
    if (!pipeline) {
        return INVALID_HANDLE_VALUE;
    }
    if (pipeline->EngineHandle != nullptr && pipeline->EngineHandle != INVALID_HANDLE_VALUE) {
        return pipeline->EngineHandle;
    }
    if (pipeline->SensorHandle != nullptr && pipeline->SensorHandle != INVALID_HANDLE_VALUE) {
        return pipeline->SensorHandle;
    }
    return INVALID_HANDLE_VALUE;
}

// WbioSrvc opens WBDI handles with FILE_FLAG_OVERLAPPED; always use a local
// manual-reset event + OVERLAPPED + GetOverlappedResult when ERROR_IO_PENDING.
BOOL WINAPI DefaultDeviceIoctl(
    HANDLE      deviceHandle,
    DWORD       ioctlCode,
    const void* inBuf,
    DWORD       inLen,
    void*       outBuf,
    DWORD       outLen,
    DWORD*      bytesReturned,
    void*       userCtx)
{
    UNREFERENCED_PARAMETER(userCtx);
    if (bytesReturned) {
        *bytesReturned = 0;
    }
    if (deviceHandle == nullptr || deviceHandle == INVALID_HANDLE_VALUE) {
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }

    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (ev == nullptr) {
        return FALSE;
    }

    OVERLAPPED ov{};
    ov.hEvent = ev;

    DWORD transferred = 0;
    BOOL ok = DeviceIoControl(
        deviceHandle,
        ioctlCode,
        const_cast<void*>(inBuf),
        inLen,
        outBuf,
        outLen,
        &transferred,
        &ov);

    if (!ok) {
        const DWORD err = GetLastError();
        if (err == ERROR_IO_PENDING) {
            ok = GetOverlappedResult(deviceHandle, &ov, &transferred, TRUE);
        }
    }

    const DWORD finalErr = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(ev);

    if (bytesReturned) {
        *bytesReturned = transferred;
    }
    if (!ok) {
        SetLastError(finalErr);
    }
    return ok;
}

bool HasUsableTransport(const WINBIO_PIPELINE* pipeline, const _WINIBIO_ENGINE_CONTEXT* ctx) {
    if (!pipeline || !ctx || !ctx->ioctlFn) {
        return false;
    }
    if (ctx->ioctlFn != DefaultDeviceIoctl) {
        return true;
    }
    const HANDLE h = ResolveDeviceHandle(pipeline);
    return (h != nullptr && h != INVALID_HANDLE_VALUE);
}

HRESULT CallVendorCmdIoctl(
    const WINBIO_PIPELINE*         pipeline,
    const _WINIBIO_ENGINE_CONTEXT* ctx,
    DWORD                          ioctlCode,
    const void*                    inBuf,
    DWORD                          inLen,
    SPFP_WBF_CMD_OUT*              cmdOut)
{
    if (!cmdOut) {
        return E_POINTER;
    }
    memset(cmdOut, 0, sizeof(*cmdOut));
    if (!pipeline || !ctx || !ctx->ioctlFn) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    const HANDLE h = ResolveDeviceHandle(pipeline);
    if (ctx->ioctlFn == DefaultDeviceIoctl && (h == nullptr || h == INVALID_HANDLE_VALUE)) {
        return WINBIO_E_DEVICE_FAILURE;
    }

    DWORD bytesReturned = 0;
    const BOOL ok = ctx->ioctlFn(
        h,
        ioctlCode,
        inBuf,
        inLen,
        cmdOut,
        static_cast<DWORD>(sizeof(*cmdOut)),
        &bytesReturned,
        ctx->ioctlUserCtx);

    if (!ok || bytesReturned < sizeof(*cmdOut)) {
        return WINBIO_E_DEVICE_FAILURE;
    }
    if (cmdOut->ntstatus < 0) {
        return WINBIO_E_DEVICE_FAILURE;
    }
    if (cmdOut->gf_err != GF_SUCCESS) {
        if (cmdOut->gf_err == GF_ERROR_REACH_FINGERS_UPLIMIT ||
            cmdOut->gf_err == GF_ERROR_NO_SPACE)
        {
            return WINBIO_E_DATABASE_FULL;
        }
        return WINBIO_E_DEVICE_FAILURE;
    }
    return S_OK;
}

HRESULT CallVendorEnumIoctl(
    const WINBIO_PIPELINE*         pipeline,
    const _WINIBIO_ENGINE_CONTEXT* ctx,
    SPFP_WBF_ENUM_OUT*             enumOut)
{
    if (!enumOut) {
        return E_POINTER;
    }
    memset(enumOut, 0, sizeof(*enumOut));
    if (!pipeline || !ctx || !ctx->ioctlFn) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    const HANDLE h = ResolveDeviceHandle(pipeline);
    if (ctx->ioctlFn == DefaultDeviceIoctl && (h == nullptr || h == INVALID_HANDLE_VALUE)) {
        return WINBIO_E_DEVICE_FAILURE;
    }

    DWORD bytesReturned = 0;
    const BOOL ok = ctx->ioctlFn(
        h,
        IOCTL_SPFP_WBF_ENUMERATE,
        nullptr,
        0,
        enumOut,
        static_cast<DWORD>(sizeof(*enumOut)),
        &bytesReturned,
        ctx->ioctlUserCtx);

    if (!ok || bytesReturned < sizeof(*enumOut)) {
        return WINBIO_E_DEVICE_FAILURE;
    }
    if (enumOut->ntstatus < 0 || enumOut->gf_err != GF_SUCCESS) {
        return WINBIO_E_DEVICE_FAILURE;
    }
    if (enumOut->count > SPFP_WBF_MAX_ENUM_FINGERS) {
        enumOut->count = 0;
        return WINBIO_E_DEVICE_FAILURE;
    }
    return S_OK;
}

void BestEffortDiscardEnrollment(const WINBIO_PIPELINE* pipeline, _WINIBIO_ENGINE_CONTEXT* ctx) {
    if (!pipeline || !ctx || !ctx->enrolling) {
        return;
    }
    if (HasUsableTransport(pipeline, ctx)) {
        SPFP_WBF_CMD_OUT discardOut{};
        (void)CallVendorCmdIoctl(
            pipeline,
            ctx,
            IOCTL_SPFP_WBF_ENROLL_DISCARD,
            nullptr,
            0,
            &discardOut);
    }
}

void FreePayloadCopy(_WINIBIO_ENGINE_CONTEXT* ctx) {
    if (ctx && ctx->payloadBuf != nullptr) {
        HeapFree(GetProcessHeap(), 0, ctx->payloadBuf);
        ctx->payloadBuf  = nullptr;
        ctx->payloadSize = 0;
    }
}

HRESULT CopyRecordPayload(
    _WINIBIO_ENGINE_CONTEXT*     ctx,
    const WINBIO_STORAGE_RECORD& rec,
    PUCHAR*                      outBlob,
    PSIZE_T                      outSize)
{
    FreePayloadCopy(ctx);
    *outBlob = nullptr;
    *outSize = 0;

    if (rec.PayloadBlob == nullptr || rec.PayloadBlobSize == 0U) {
        return S_OK;
    }

    auto* copy = static_cast<PUCHAR>(HeapAlloc(GetProcessHeap(), 0, rec.PayloadBlobSize));
    if (!copy) {
        return E_OUTOFMEMORY;
    }
    memcpy(copy, rec.PayloadBlob, rec.PayloadBlobSize);
    ctx->payloadBuf  = copy;
    ctx->payloadSize = rec.PayloadBlobSize;
    *outBlob = ctx->payloadBuf;
    *outSize = ctx->payloadSize;
    return S_OK;
}

void ResetEnrollmentFields(_WINIBIO_ENGINE_CONTEXT* ctx) {
    ctx->enrolling          = false;
    ctx->enrollGid          = 0U;
    ctx->enrollFid          = 0U;
    ctx->enrollSamplesRem   = 0U;
    ctx->enrollInitialTotal = 0U;
    ctx->enrollGoodCount    = 0U;
    ctx->enrollReady        = false;
    ctx->enrollDuplicate    = false;
    ctx->enrollDuplicateGid = 0U;
    ctx->enrollDuplicateFid = 0U;
    ctx->enrollSubFactor    = WINBIO_SUBTYPE_NO_INFORMATION;
    ctx->lastRejectDetail   = 0U;
}

SPFP_WBF_TEMPLATE_BLOB MakeTemplateBlob(uint32_t gid, uint32_t fid) {
    SPFP_WBF_TEMPLATE_BLOB blob{};
    blob.magic   = SPFP_WBF_TEMPLATE_MAGIC;
    blob.version = SPFP_WBF_ABI_VERSION;
    blob.gid     = gid;
    blob.fid     = fid;
    return blob;
}

bool TryParseTemplateBlob(const WINBIO_STORAGE_RECORD& rec, SPFP_WBF_TEMPLATE_BLOB* out) {
    if (!out || !rec.TemplateBlob || rec.TemplateBlobSize != sizeof(SPFP_WBF_TEMPLATE_BLOB)) {
        return false;
    }
    SPFP_WBF_TEMPLATE_BLOB tmp{};
    memcpy(&tmp, rec.TemplateBlob, sizeof(tmp));
    if (tmp.magic != SPFP_WBF_TEMPLATE_MAGIC || tmp.version != SPFP_WBF_ABI_VERSION) {
        return false;
    }
    *out = tmp;
    return true;
}

WINBIO_IDENTITY MakeWildcardIdentity() {
    WINBIO_IDENTITY id{};
    id.Type           = WINBIO_ID_TYPE_WILDCARD;
    id.Value.Wildcard = WINBIO_IDENTITY_WILDCARD;
    return id;
}

HRESULT ComputeTemplateHash(
    SpfpHashAlg                   alg,
    const SPFP_WBF_TEMPLATE_BLOB& blob,
    UCHAR                         outBuf[kSha256DigestBytes],
    SIZE_T*                       outSize)
{
    if (!outBuf || !outSize) {
        return E_POINTER;
    }
    *outSize = 0;

    const LPCWSTR algId = (alg == SpfpHashAlg::Sha1)
                            ? BCRYPT_SHA1_ALGORITHM
                            : BCRYPT_SHA256_ALGORITHM;
    const ULONG digestLen = (alg == SpfpHashAlg::Sha1)
                              ? static_cast<ULONG>(kSha1DigestBytes)
                              : static_cast<ULONG>(kSha256DigestBytes);

    BCRYPT_ALG_HANDLE  hAlg  = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&hAlg, algId, nullptr, 0);
    if (st < 0) {
        return HRESULT_FROM_NT(st);
    }

    st = BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0);
    if (st >= 0) {
        st = BCryptHashData(
            hHash,
            const_cast<PUCHAR>(reinterpret_cast<const UCHAR*>(&blob)),
            static_cast<ULONG>(sizeof(blob)),
            0);
    }
    if (st >= 0) {
        st = BCryptFinishHash(hHash, outBuf, digestLen, 0);
    }

    if (hHash != nullptr) {
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);

    if (st < 0) {
        SecureZeroMemory(outBuf, kSha256DigestBytes);
        return HRESULT_FROM_NT(st);
    }

    *outSize = static_cast<SIZE_T>(digestLen);
    return S_OK;
}

bool IsQualityCaptureError(int32_t gfErr) {
    return (gfErr == GF_ERROR_PREPROCESS_FAILED ||
            gfErr == GF_ERROR_ACQUIRED_PARTIAL ||
            gfErr == GF_ERROR_ACQUIRED_IMAGER_DIRTY ||
            gfErr == GF_ERROR_DUPLICATE_AREA ||
            gfErr == GF_ERROR_INVALID_FINGER_PRESS ||
            gfErr == GF_ERROR_FINGER_NOT_LEAVE ||
            gfErr == GF_ERROR_TOO_UNDER_SATURATED ||
            gfErr == GF_ERROR_TOO_OVER_SATURATED ||
            gfErr == GF_ERROR_FAILED_AND_RETRY);
}

bool IsAuthNoMatchSample(const SPFP_WBF_SAMPLE_PAYLOAD& s) {
    return (s.gf_err == GF_ERROR_NOT_MATCH ||
            s.gf_err == GF_ERROR_BAD_PARAMS ||
            s.gf_err == kGfErrorCompareFail ||
            (s.gf_err == GF_SUCCESS && s.fid == 0U));
}

bool IsEmptyStorageHr(HRESULT hr) {
    return (hr == WINBIO_E_DATABASE_NO_RESULTS ||
            hr == WINBIO_E_DATABASE_NO_SUCH_RECORD ||
            hr == WINBIO_E_DATABASE_NO_MORE_RECORDS);
}

// Helper to scan storage records matching (Identity, SubFactor) for a specific (gid, fid).
// Returns:
//   S_OK                       -> found matching record (populated in matchedRec, outBlob)
//   WINBIO_E_DATABASE_NO_RESULTS -> query succeeded (or empty) and no record matched (gid, fid)
//   other FAILED(hr)           -> storage error
HRESULT FindStorageRecordByFinger(
    PWINBIO_PIPELINE         pipeline,
    PWINBIO_IDENTITY         queryIdentity,
    WINBIO_BIOMETRIC_SUBTYPE querySubFactor,
    uint32_t                 targetGid,
    uint32_t                 targetFid,
    WINBIO_STORAGE_RECORD*   matchedRec,
    SPFP_WBF_TEMPLATE_BLOB*  matchedBlob)
{
    if (!pipeline || !queryIdentity || !matchedRec || !matchedBlob) {
        return E_POINTER;
    }
    memset(matchedRec, 0, sizeof(*matchedRec));
    memset(matchedBlob, 0, sizeof(*matchedBlob));

    PWINBIO_STORAGE_INTERFACE storage = pipeline->StorageInterface;
    if (!storage ||
        !storage->QueryBySubject ||
        !storage->FirstRecord ||
        !storage->GetCurrentRecord ||
        !storage->NextRecord)
    {
        return E_POINTER;
    }

    HRESULT hr = storage->QueryBySubject(pipeline, queryIdentity, querySubFactor);
    if (IsEmptyStorageHr(hr)) {
        return WINBIO_E_DATABASE_NO_RESULTS;
    }
    if (FAILED(hr)) {
        return hr;
    }

    hr = storage->FirstRecord(pipeline);
    if (IsEmptyStorageHr(hr)) {
        return WINBIO_E_DATABASE_NO_RESULTS;
    }
    if (FAILED(hr)) {
        return hr;
    }

    for (;;) {
        WINBIO_STORAGE_RECORD rec{};
        hr = storage->GetCurrentRecord(pipeline, &rec);
        if (hr == WINBIO_E_DATABASE_NO_MORE_RECORDS) {
            break;
        }
        if (FAILED(hr)) {
            return hr;
        }

        SPFP_WBF_TEMPLATE_BLOB blob{};
        if (TryParseTemplateBlob(rec, &blob) &&
            blob.gid == targetGid &&
            blob.fid == targetFid)
        {
            *matchedRec  = rec;
            *matchedBlob = blob;
            return S_OK;
        }

        hr = storage->NextRecord(pipeline);
        if (hr == WINBIO_E_DATABASE_NO_MORE_RECORDS) {
            break;
        }
        if (FAILED(hr)) {
            return hr;
        }
    }

    return WINBIO_E_DATABASE_NO_RESULTS;
}

// Reconcile Goodix TA enrolled slots against WinBioStorageAdapter.dll before
// starting a new enrollment. Any TA (gid, fid) absent from WBF storage is removed
// from the TA so deleting a finger in Windows Settings frees the TA slot.
// Safety invariant: NEVER removes TA templates unless WBF storage was queried
// cleanly (S_OK with full iteration, or WINBIO_E_DATABASE_NO_RESULTS).
void SyncOrphanTaTemplates(PWINBIO_PIPELINE pipeline, const _WINIBIO_ENGINE_CONTEXT* ctx) {
    if (!pipeline || !ctx || !pipeline->StorageInterface) {
        return;
    }

    PWINBIO_STORAGE_INTERFACE storage = pipeline->StorageInterface;
    if (!storage->QueryBySubject ||
        !storage->FirstRecord ||
        !storage->GetCurrentRecord ||
        !storage->NextRecord)
    {
        return;
    }

    SPFP_WBF_ENUM_OUT taEnum{};
    if (FAILED(CallVendorEnumIoctl(pipeline, ctx, &taEnum)) || taEnum.count == 0U) {
        return;
    }

    struct StoredPair {
        uint32_t gid;
        uint32_t fid;
    };
    StoredPair stored[kMaxStorageFingersCache]{};
    SIZE_T storedCount = 0U;

    WINBIO_IDENTITY wildcard = MakeWildcardIdentity();
    HRESULT hr = storage->QueryBySubject(pipeline, &wildcard, WINBIO_SUBTYPE_ANY);
    if (IsEmptyStorageHr(hr)) {
        // Confirmed healthy empty WBF database -> every TA finger is an orphan.
    } else if (SUCCEEDED(hr)) {
        hr = storage->FirstRecord(pipeline);
        if (IsEmptyStorageHr(hr)) {
            // Empty result set
        } else if (SUCCEEDED(hr)) {
            for (;;) {
                WINBIO_STORAGE_RECORD rec{};
                hr = storage->GetCurrentRecord(pipeline, &rec);
                if (hr == WINBIO_E_DATABASE_NO_MORE_RECORDS) {
                    break;
                }
                if (FAILED(hr)) {
                    // DB read error mid-iteration: abort sync to avoid deleting valid TA slots.
                    return;
                }

                SPFP_WBF_TEMPLATE_BLOB blob{};
                if (TryParseTemplateBlob(rec, &blob)) {
                    if (storedCount < kMaxStorageFingersCache) {
                        stored[storedCount].gid = blob.gid;
                        stored[storedCount].fid = blob.fid;
                        ++storedCount;
                    } else {
                        // Unexpectedly huge DB: abort sync conservatively rather than risk false deletion.
                        return;
                    }
                }

                hr = storage->NextRecord(pipeline);
                if (hr == WINBIO_E_DATABASE_NO_MORE_RECORDS) {
                    break;
                }
                if (FAILED(hr)) {
                    return;
                }
            }
        } else {
            return;
        }
    } else {
        // DB error (locked / unreadable / corrupted): DO NOT touch TA slots.
        return;
    }

    for (uint32_t i = 0U; i < taEnum.count; ++i) {
        const uint32_t gid = taEnum.gids[i];
        const uint32_t fid = taEnum.fids[i];
        if (fid == 0U) {
            continue;
        }

        bool foundInStorage = false;
        for (SIZE_T j = 0U; j < storedCount; ++j) {
            if (stored[j].gid == gid && stored[j].fid == fid) {
                foundInStorage = true;
                break;
            }
        }

        if (!foundInStorage) {
            SPFP_WBF_FINGER_IN remIn{};
            remIn.gid = gid;
            remIn.fid = fid;
            SPFP_WBF_CMD_OUT remOut{};
            (void)CallVendorCmdIoctl(
                pipeline,
                ctx,
                IOCTL_SPFP_WBF_REMOVE_FINGER,
                &remIn,
                static_cast<DWORD>(sizeof(remIn)),
                &remOut);
        }
    }
}

// ============================================================================
// V1.0 Engine Adapter Methods
// ============================================================================

HRESULT WINAPI EngineAdapterAttach(
    _Inout_ PWINBIO_PIPELINE Pipeline)
{
    if (!Pipeline) {
        return E_POINTER;
    }
    if (Pipeline->EngineContext != nullptr) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    auto* ctx = static_cast<_WINIBIO_ENGINE_CONTEXT*>(
        HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(_WINIBIO_ENGINE_CONTEXT)));
    if (!ctx) {
        return E_OUTOFMEMORY;
    }

    ctx->hashAlg      = SpfpHashAlg::Sha256;
    ctx->ioctlFn      = DefaultDeviceIoctl;
    ctx->ioctlUserCtx = nullptr;

    Pipeline->EngineContext = ctx;
    return S_OK;
}

HRESULT WINAPI EngineAdapterDetach(
    _Inout_ PWINBIO_PIPELINE Pipeline)
{
    if (!Pipeline) {
        return E_POINTER;
    }
    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (ctx != nullptr) {
        BestEffortDiscardEnrollment(Pipeline, ctx);
        FreePayloadCopy(ctx);
        SecureZeroMemory(ctx, sizeof(*ctx));
        HeapFree(GetProcessHeap(), 0, ctx);
        Pipeline->EngineContext = nullptr;
    }
    return S_OK;
}

HRESULT WINAPI EngineAdapterClearContext(
    _Inout_ PWINBIO_PIPELINE Pipeline)
{
    if (!Pipeline) {
        return E_POINTER;
    }
    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    BestEffortDiscardEnrollment(Pipeline, ctx);
    FreePayloadCopy(ctx);

    ctx->hasSample   = false;
    ctx->lastSample  = {};
    ctx->lastPurpose = WINBIO_NO_PURPOSE_AVAILABLE;
    ResetEnrollmentFields(ctx);

    ctx->hashSize = 0U;
    SecureZeroMemory(ctx->hashBuf, sizeof(ctx->hashBuf));
    return S_OK;
}

HRESULT WINAPI EngineAdapterQueryPreferredFormat(
    _Inout_ PWINBIO_PIPELINE         Pipeline,
    _Out_   PWINBIO_REGISTERED_FORMAT StandardFormat,
    _Out_   PWINBIO_UUID             VendorFormat)
{
    if (!Pipeline || !StandardFormat || !VendorFormat) {
        return E_POINTER;
    }
    if (!Pipeline->EngineContext) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    StandardFormat->Owner = WINBIO_ANSI_381_FORMAT_OWNER;
    StandardFormat->Type  = WINBIO_ANSI_381_FORMAT_TYPE;
    *VendorFormat         = kGuidNull;
    return S_OK;
}

HRESULT WINAPI EngineAdapterQueryIndexVectorSize(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_   PSIZE_T          IndexElementCount)
{
    if (!Pipeline || !IndexElementCount) {
        return E_POINTER;
    }
    if (!Pipeline->EngineContext) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    *IndexElementCount = 0U;
    return S_OK;
}

HRESULT WINAPI EngineAdapterQueryHashAlgorithms(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_   PSIZE_T          AlgorithmCount,
    _Out_   PSIZE_T          AlgorithmBufferSize,
    _Outptr_result_bytebuffer_all_(*AlgorithmBufferSize)
        _At_(*AlgorithmBuffer, _Post_ _NullNull_terminated_) PUCHAR* AlgorithmBuffer)
{
    if (!Pipeline || !AlgorithmCount || !AlgorithmBufferSize || !AlgorithmBuffer) {
        return E_POINTER;
    }
    if (!Pipeline->EngineContext) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    *AlgorithmCount      = 2U;
    *AlgorithmBufferSize = sizeof(g_SupportedHashAlgorithms);
    *AlgorithmBuffer     = g_SupportedHashAlgorithms;
    return S_OK;
}

HRESULT WINAPI EngineAdapterSetHashAlgorithm(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_    SIZE_T           AlgorithmBufferSize,
    _In_reads_z_(AlgorithmBufferSize) PUCHAR AlgorithmBuffer)
{
    if (!Pipeline || !AlgorithmBuffer) {
        return E_POINTER;
    }
    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    if (AlgorithmBufferSize == 0U) {
        return E_INVALIDARG;
    }

    // Bounded NUL search to avoid over-reading caller buffer
    SIZE_T len = 0U;
    while (len < AlgorithmBufferSize && AlgorithmBuffer[len] != '\0') {
        ++len;
    }
    if (len == AlgorithmBufferSize || len == 0U) {
        return E_INVALIDARG;
    }

    if (len == (sizeof(kOidSha256) - 1U) &&
        memcmp(AlgorithmBuffer, kOidSha256, len) == 0)
    {
        ctx->hashAlg = SpfpHashAlg::Sha256;
        return S_OK;
    }
    if (len == (sizeof(kOidSha1) - 1U) &&
        memcmp(AlgorithmBuffer, kOidSha1, len) == 0)
    {
        ctx->hashAlg = SpfpHashAlg::Sha1;
        return S_OK;
    }

    return E_INVALIDARG;
}

HRESULT WINAPI EngineAdapterQuerySampleHint(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_   PSIZE_T          SampleHint)
{
    if (!Pipeline || !SampleHint) {
        return E_POINTER;
    }
    if (!Pipeline->EngineContext) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    *SampleHint = kEnrollSampleHint;
    return S_OK;
}

HRESULT WINAPI EngineAdapterAcceptSampleData(
    _Inout_ PWINBIO_PIPELINE         Pipeline,
    _In_reads_bytes_(SampleSize) PWINBIO_BIR SampleBuffer,
    _In_    SIZE_T                   SampleSize,
    _In_    WINBIO_BIR_PURPOSE       Purpose,
    _Out_   PWINBIO_REJECT_DETAIL    RejectDetail)
{
    if (!Pipeline || !SampleBuffer || !RejectDetail) {
        return E_POINTER;
    }
    *RejectDetail = 0U;

    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    if (SampleSize < sizeof(WINBIO_BIR)) {
        return E_INVALIDARG;
    }
    if (Purpose == WINBIO_NO_PURPOSE_AVAILABLE) {
        return E_INVALIDARG;
    }

    const bool isEnroll = spfp_wbf_purpose_is_enroll(Purpose);
    const bool isAuth   = (Purpose == WINBIO_PURPOSE_VERIFY ||
                           Purpose == WINBIO_PURPOSE_IDENTIFY);
    if (!isEnroll && !isAuth) {
        return WINBIO_E_UNSUPPORTED_PURPOSE;
    }

    // Copy WINBIO_BIR safely (SampleBuffer may only be 4-byte aligned from WINBIO_CAPTURE_DATA)
    WINBIO_BIR bir{};
    memcpy(&bir, SampleBuffer, sizeof(bir));

    // Validate optional HeaderBlock bounds if present
    if (bir.HeaderBlock.Size != 0U) {
        const SIZE_T hdrOff  = static_cast<SIZE_T>(bir.HeaderBlock.Offset);
        const SIZE_T hdrSize = static_cast<SIZE_T>(bir.HeaderBlock.Size);
        if (hdrOff < sizeof(WINBIO_BIR) ||
            hdrOff > SampleSize ||
            hdrSize > (SampleSize - hdrOff))
        {
            ctx->hasSample        = false;
            ctx->lastRejectDetail = WINBIO_FP_POOR_QUALITY;
            *RejectDetail         = WINBIO_FP_POOR_QUALITY;
            return WINBIO_E_BAD_CAPTURE;
        }
    }

    // Overflow-safe bounds check of StandardDataBlock
    const SIZE_T dataOffset = static_cast<SIZE_T>(bir.StandardDataBlock.Offset);
    const SIZE_T dataSize   = static_cast<SIZE_T>(bir.StandardDataBlock.Size);
    if (dataOffset < sizeof(WINBIO_BIR) ||
        dataOffset > SampleSize ||
        dataSize < sizeof(SPFP_WBF_SAMPLE_PAYLOAD) ||
        dataSize > (SampleSize - dataOffset))
    {
        ctx->hasSample        = false;
        ctx->lastRejectDetail = WINBIO_FP_POOR_QUALITY;
        *RejectDetail         = WINBIO_FP_POOR_QUALITY;
        return WINBIO_E_BAD_CAPTURE;
    }

    SPFP_WBF_SAMPLE_PAYLOAD payload{};
    memcpy(
        &payload,
        reinterpret_cast<const uint8_t*>(SampleBuffer) + dataOffset,
        sizeof(payload));

    if (payload.magic != SPFP_WBF_SAMPLE_MAGIC ||
        payload.version != SPFP_WBF_ABI_VERSION)
    {
        ctx->hasSample        = false;
        ctx->lastRejectDetail = WINBIO_FP_POOR_QUALITY;
        *RejectDetail         = WINBIO_FP_POOR_QUALITY;
        return WINBIO_E_BAD_CAPTURE;
    }

    // Capture quality errors -> WINBIO_E_BAD_CAPTURE with mapped RejectDetail.
    // Preserve any active enrollment progress so the user can retry the touch.
    if (IsQualityCaptureError(payload.gf_err)) {
        const WINBIO_REJECT_DETAIL detail = spfp_wbf_gf_err_to_reject_detail(payload.gf_err);
        ctx->hasSample        = false;
        ctx->lastRejectDetail = detail;
        *RejectDetail         = detail;
        return WINBIO_E_BAD_CAPTURE;
    }

    if (isEnroll) {
        // Duplicate enrolled finger detected by TA during enrollment.
        // Mark duplicate in context and return S_OK so UpdateEnrollment reports
        // WINBIO_E_DUPLICATE_ENROLLMENT and CheckForDuplicate reports *Duplicate=TRUE.
        if (payload.gf_err == GF_ERROR_DUPLICATE_FINGER) {
            ctx->hasSample        = true;
            ctx->lastSample       = payload;
            ctx->lastPurpose      = Purpose;
            ctx->lastRejectDetail = 0U;
            if (ctx->enrolling) {
                ctx->enrollDuplicate    = true;
                ctx->enrollDuplicateGid = payload.gid;
                ctx->enrollDuplicateFid = payload.fid;
            }
            return S_OK;
        }

        if (payload.gf_err == GF_SUCCESS) {
            ctx->hasSample        = true;
            ctx->lastSample       = payload;
            ctx->lastPurpose      = Purpose;
            ctx->lastRejectDetail = 0U;

            if (ctx->enrolling) {
                ctx->enrollGid          = payload.gid;
                ctx->enrollFid          = payload.fid;
                ctx->enrollSamplesRem   = payload.samples_rem;
                ctx->enrollDuplicate    = false;
                ctx->enrollDuplicateGid = 0U;
                ctx->enrollDuplicateFid = 0U;

                if (ctx->enrollGoodCount == 0U && payload.samples_rem > 0U) {
                    ctx->enrollInitialTotal = payload.samples_rem + 1U;
                }
                ++ctx->enrollGoodCount;
                ctx->enrollReady = (payload.samples_rem == 0U && payload.fid != 0U);
            }
            return S_OK;
        }

        const WINBIO_REJECT_DETAIL detail = spfp_wbf_gf_err_to_reject_detail(payload.gf_err);
        ctx->hasSample        = false;
        ctx->lastRejectDetail = detail;
        *RejectDetail         = detail;
        return WINBIO_E_BAD_CAPTURE;
    }

    // VERIFY / IDENTIFY purposes
    if (IsAuthNoMatchSample(payload)) {
        ctx->hasSample        = true;
        ctx->lastSample       = payload;
        ctx->lastSample.fid   = 0U; // Ensure unambiguous no-match marker
        ctx->lastPurpose      = Purpose;
        ctx->lastRejectDetail = 0U;
        return S_OK;
    }

    if (payload.gf_err == GF_SUCCESS && payload.fid != 0U) {
        ctx->hasSample        = true;
        ctx->lastSample       = payload;
        ctx->lastPurpose      = Purpose;
        ctx->lastRejectDetail = 0U;
        return S_OK;
    }

    const WINBIO_REJECT_DETAIL detail = spfp_wbf_gf_err_to_reject_detail(payload.gf_err);
    ctx->hasSample        = false;
    ctx->lastRejectDetail = detail;
    *RejectDetail         = detail;
    return WINBIO_E_BAD_CAPTURE;
}

HRESULT WINAPI EngineAdapterExportEngineData(
    _Inout_ PWINBIO_PIPELINE      Pipeline,
    _In_    WINBIO_BIR_DATA_FLAGS Flags,
    _Outptr_result_bytebuffer_all_(*SampleSize) PWINBIO_BIR* SampleBuffer,
    _Out_   PSIZE_T               SampleSize)
{
    UNREFERENCED_PARAMETER(Flags);
    if (!Pipeline || !SampleBuffer || !SampleSize) {
        return E_POINTER;
    }
    *SampleBuffer = nullptr;
    *SampleSize   = 0U;

    if (!Pipeline->EngineContext) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    // On-TEE Goodix GW9578 templates never leave TrustZone.
    return E_NOTIMPL;
}

HRESULT WINAPI EngineAdapterVerifyFeatureSet(
    _Inout_ PWINBIO_PIPELINE         Pipeline,
    _In_    PWINBIO_IDENTITY         Identity,
    _In_    WINBIO_BIOMETRIC_SUBTYPE SubFactor,
    _Out_   PBOOLEAN                 Match,
    _Outptr_result_bytebuffer_all_(*PayloadBlobSize) PUCHAR* PayloadBlob,
    _Out_   PSIZE_T                  PayloadBlobSize,
    _Outptr_result_bytebuffer_all_(*HashSize) PUCHAR* HashValue,
    _Out_   PSIZE_T                  HashSize,
    _Out_   PWINBIO_REJECT_DETAIL    RejectDetail)
{
    if (!Pipeline || !Identity || !Match ||
        !PayloadBlob || !PayloadBlobSize ||
        !HashValue || !HashSize || !RejectDetail)
    {
        return E_POINTER;
    }

    *Match           = FALSE;
    *PayloadBlob     = nullptr;
    *PayloadBlobSize = 0U;
    *HashValue       = nullptr;
    *HashSize        = 0U;
    *RejectDetail    = 0U;

    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    if (!ctx->hasSample) {
        return WINBIO_E_NO_CAPTURE_DATA;
    }

    // Per Windows 11 WbioSrvc verification dispatch, returning WINBIO_E_NO_MATCH
    // with *Match = FALSE triggers proper no-match auditing and lockout accounting.
    if (ctx->lastSample.gf_err != GF_SUCCESS || ctx->lastSample.fid == 0U) {
        return WINBIO_E_NO_MATCH;
    }

    WINBIO_STORAGE_RECORD  rec{};
    SPFP_WBF_TEMPLATE_BLOB blob{};
    HRESULT hr = FindStorageRecordByFinger(
        Pipeline,
        Identity,
        SubFactor,
        ctx->lastSample.gid,
        ctx->lastSample.fid,
        &rec,
        &blob);

    if (hr == WINBIO_E_DATABASE_NO_RESULTS) {
        return WINBIO_E_NO_MATCH;
    }
    if (FAILED(hr)) {
        return hr;
    }

    hr = CopyRecordPayload(ctx, rec, PayloadBlob, PayloadBlobSize);
    if (FAILED(hr)) {
        return hr;
    }

    hr = ComputeTemplateHash(ctx->hashAlg, blob, ctx->hashBuf, &ctx->hashSize);
    if (FAILED(hr)) {
        FreePayloadCopy(ctx);
        *PayloadBlob     = nullptr;
        *PayloadBlobSize = 0U;
        return hr;
    }

    *HashValue = ctx->hashBuf;
    *HashSize  = ctx->hashSize;
    *Match     = TRUE;
    return S_OK;
}

HRESULT WINAPI EngineAdapterIdentifyFeatureSet(
    _Inout_ PWINBIO_PIPELINE          Pipeline,
    _Out_   PWINBIO_IDENTITY          Identity,
    _Out_   PWINBIO_BIOMETRIC_SUBTYPE SubFactor,
    _Outptr_result_bytebuffer_all_(*PayloadBlobSize) PUCHAR* PayloadBlob,
    _Out_   PSIZE_T                   PayloadBlobSize,
    _Outptr_result_bytebuffer_all_(*HashSize) PUCHAR* HashValue,
    _Out_   PSIZE_T                   HashSize,
    _Out_   PWINBIO_REJECT_DETAIL     RejectDetail)
{
    if (!Pipeline || !Identity || !SubFactor ||
        !PayloadBlob || !PayloadBlobSize ||
        !HashValue || !HashSize || !RejectDetail)
    {
        return E_POINTER;
    }

    memset(Identity, 0, sizeof(*Identity));
    Identity->Type   = WINBIO_ID_TYPE_NULL;
    *SubFactor       = WINBIO_SUBTYPE_NO_INFORMATION;
    *PayloadBlob     = nullptr;
    *PayloadBlobSize = 0U;
    *HashValue       = nullptr;
    *HashSize        = 0U;
    *RejectDetail    = 0U;

    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    if (!ctx->hasSample) {
        return WINBIO_E_NO_CAPTURE_DATA;
    }
    if (ctx->lastSample.gf_err != GF_SUCCESS || ctx->lastSample.fid == 0U) {
        return WINBIO_E_UNKNOWN_ID;
    }

    WINBIO_IDENTITY        wildcard = MakeWildcardIdentity();
    WINBIO_STORAGE_RECORD  rec{};
    SPFP_WBF_TEMPLATE_BLOB blob{};
    HRESULT hr = FindStorageRecordByFinger(
        Pipeline,
        &wildcard,
        WINBIO_SUBTYPE_ANY,
        ctx->lastSample.gid,
        ctx->lastSample.fid,
        &rec,
        &blob);

    if (hr == WINBIO_E_DATABASE_NO_RESULTS) {
        return WINBIO_E_UNKNOWN_ID;
    }
    if (FAILED(hr)) {
        return hr;
    }
    if (!rec.Identity) {
        return WINBIO_E_DATABASE_CORRUPTED;
    }

    hr = CopyRecordPayload(ctx, rec, PayloadBlob, PayloadBlobSize);
    if (FAILED(hr)) {
        return hr;
    }

    hr = ComputeTemplateHash(ctx->hashAlg, blob, ctx->hashBuf, &ctx->hashSize);
    if (FAILED(hr)) {
        FreePayloadCopy(ctx);
        *PayloadBlob     = nullptr;
        *PayloadBlobSize = 0U;
        return hr;
    }

    *Identity  = *rec.Identity;
    *SubFactor = rec.SubFactor;
    *HashValue = ctx->hashBuf;
    *HashSize  = ctx->hashSize;
    return S_OK;
}

HRESULT WINAPI EngineAdapterCreateEnrollment(
    _Inout_ PWINBIO_PIPELINE Pipeline)
{
    if (!Pipeline) {
        return E_POINTER;
    }
    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    if (ctx->enrolling) {
        return WINBIO_E_ENROLLMENT_IN_PROGRESS;
    }

    // 1. Reconcile Goodix TA slots against WinBioStorageAdapter.dll so deleted
    //    Windows Hello fingerprints free TA slots automatically.
    SyncOrphanTaTemplates(Pipeline, ctx);

    // 2. Begin TA enrollment (gid = 0).
    SPFP_WBF_GID_IN  beginIn{};
    beginIn.gid = 0U;
    SPFP_WBF_CMD_OUT beginOut{};
    const HRESULT hr = CallVendorCmdIoctl(
        Pipeline,
        ctx,
        IOCTL_SPFP_WBF_ENROLL_BEGIN,
        &beginIn,
        static_cast<DWORD>(sizeof(beginIn)),
        &beginOut);
    if (FAILED(hr)) {
        return hr;
    }

    // 3. Initialize enrollment tracking state.
    ctx->hasSample          = false;
    ctx->lastSample         = {};
    ctx->lastPurpose        = WINBIO_NO_PURPOSE_AVAILABLE;
    ResetEnrollmentFields(ctx);
    ctx->enrolling          = true;
    ctx->enrollSamplesRem   = static_cast<uint32_t>(kEnrollSampleHint);
    ctx->enrollInitialTotal = static_cast<uint32_t>(kEnrollSampleHint);
    ctx->hashSize           = 0U;
    SecureZeroMemory(ctx->hashBuf, sizeof(ctx->hashBuf));
    return S_OK;
}

HRESULT WINAPI EngineAdapterUpdateEnrollment(
    _Inout_ PWINBIO_PIPELINE      Pipeline,
    _Out_   PWINBIO_REJECT_DETAIL RejectDetail)
{
    if (!Pipeline || !RejectDetail) {
        return E_POINTER;
    }
    *RejectDetail = 0U;

    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    if (!ctx->enrolling) {
        return WINBIO_E_INVALID_OPERATION;
    }
    if (!ctx->hasSample) {
        return WINBIO_E_NO_CAPTURE_DATA;
    }

    // Consume current feature set so a single capture cannot be applied twice.
    ctx->hasSample = false;

    if (ctx->enrollDuplicate) {
        return WINBIO_E_DUPLICATE_ENROLLMENT;
    }
    if (ctx->enrollSamplesRem > 0U) {
        return WINBIO_I_MORE_DATA;
    }
    if (ctx->enrollSamplesRem == 0U && ctx->enrollFid != 0U) {
        ctx->enrollReady = true;
        return S_OK;
    }

    ctx->lastRejectDetail = WINBIO_FP_POOR_QUALITY;
    *RejectDetail         = WINBIO_FP_POOR_QUALITY;
    return WINBIO_E_BAD_CAPTURE;
}

HRESULT WINAPI EngineAdapterGetEnrollmentStatus(
    _Inout_ PWINBIO_PIPELINE      Pipeline,
    _Out_   PWINBIO_REJECT_DETAIL RejectDetail)
{
    if (!Pipeline || !RejectDetail) {
        return E_POINTER;
    }
    *RejectDetail = 0U;

    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    if (!ctx->enrolling) {
        return WINBIO_E_INVALID_OPERATION;
    }

    *RejectDetail = ctx->lastRejectDetail;
    if (ctx->enrollDuplicate) {
        return WINBIO_E_DUPLICATE_ENROLLMENT;
    }
    return ctx->enrollReady ? S_OK : WINBIO_I_MORE_DATA;
}

HRESULT WINAPI EngineAdapterGetEnrollmentHash(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Outptr_result_bytebuffer_all_(*HashSize) PUCHAR* HashValue,
    _Out_   PSIZE_T          HashSize)
{
    if (!Pipeline || !HashValue || !HashSize) {
        return E_POINTER;
    }
    *HashValue = nullptr;
    *HashSize  = 0U;

    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    if (!ctx->enrolling || !ctx->enrollReady || ctx->enrollFid == 0U) {
        return WINBIO_E_INVALID_OPERATION;
    }

    const SPFP_WBF_TEMPLATE_BLOB blob = MakeTemplateBlob(ctx->enrollGid, ctx->enrollFid);
    const HRESULT hr = ComputeTemplateHash(ctx->hashAlg, blob, ctx->hashBuf, &ctx->hashSize);
    if (FAILED(hr)) {
        return hr;
    }

    // Adapter-owned buffer, valid until ClearContext / CommitEnrollment / DiscardEnrollment / Detach
    *HashValue = ctx->hashBuf;
    *HashSize  = ctx->hashSize;
    return S_OK;
}

HRESULT WINAPI EngineAdapterCheckForDuplicate(
    _Inout_ PWINBIO_PIPELINE          Pipeline,
    _Out_   PWINBIO_IDENTITY          Identity,
    _Out_   PWINBIO_BIOMETRIC_SUBTYPE SubFactor,
    _Out_   PBOOLEAN                  Duplicate)
{
    if (!Pipeline || !Identity || !SubFactor || !Duplicate) {
        return E_POINTER;
    }

    memset(Identity, 0, sizeof(*Identity));
    Identity->Type = WINBIO_ID_TYPE_NULL;
    *SubFactor     = WINBIO_SUBTYPE_NO_INFORMATION;
    *Duplicate     = FALSE;

    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    if (!ctx->enrolling) {
        return WINBIO_E_INVALID_OPERATION;
    }

    if (ctx->enrollDuplicate) {
        *Duplicate = TRUE;
        if (ctx->enrollDuplicateFid != 0U && Pipeline->StorageInterface != nullptr) {
            WINBIO_IDENTITY        wildcard = MakeWildcardIdentity();
            WINBIO_STORAGE_RECORD  rec{};
            SPFP_WBF_TEMPLATE_BLOB blob{};
            const HRESULT hr = FindStorageRecordByFinger(
                Pipeline,
                &wildcard,
                WINBIO_SUBTYPE_ANY,
                ctx->enrollDuplicateGid,
                ctx->enrollDuplicateFid,
                &rec,
                &blob);
            if (SUCCEEDED(hr) && rec.Identity != nullptr) {
                *Identity  = *rec.Identity;
                *SubFactor = rec.SubFactor;
            }
        }
        return S_OK;
    }

    if (ctx->enrollFid == 0U) {
        return S_OK;
    }

    WINBIO_IDENTITY        wildcard = MakeWildcardIdentity();
    WINBIO_STORAGE_RECORD  rec{};
    SPFP_WBF_TEMPLATE_BLOB blob{};
    const HRESULT hr = FindStorageRecordByFinger(
        Pipeline,
        &wildcard,
        WINBIO_SUBTYPE_ANY,
        ctx->enrollGid,
        ctx->enrollFid,
        &rec,
        &blob);

    if (hr == WINBIO_E_DATABASE_NO_RESULTS) {
        *Duplicate = FALSE;
        return S_OK;
    }
    if (FAILED(hr)) {
        return hr;
    }

    if (rec.Identity != nullptr) {
        *Identity = *rec.Identity;
    }
    *SubFactor = rec.SubFactor;
    *Duplicate = TRUE;
    return S_OK;
}

HRESULT WINAPI EngineAdapterCommitEnrollment(
    _Inout_ PWINBIO_PIPELINE         Pipeline,
    _In_    PWINBIO_IDENTITY         Identity,
    _In_    WINBIO_BIOMETRIC_SUBTYPE SubFactor,
    _In_reads_bytes_(PayloadBlobSize) PUCHAR PayloadBlob,
    _In_    SIZE_T                   PayloadBlobSize)
{
    if (!Pipeline || !Identity) {
        return E_POINTER;
    }
    if (PayloadBlobSize > 0U && PayloadBlob == nullptr) {
        return E_INVALIDARG;
    }

    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    if (!ctx->enrolling || !ctx->enrollReady || ctx->enrollFid == 0U) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    if (!Pipeline->StorageInterface || !Pipeline->StorageInterface->AddRecord) {
        return E_POINTER;
    }

    const uint32_t gid = ctx->enrollGid;
    const uint32_t fid = ctx->enrollFid;

    // 1. Persist template in Goodix TA
    SPFP_WBF_FINGER_IN commitIn{};
    commitIn.gid = gid;
    commitIn.fid = fid;
    SPFP_WBF_CMD_OUT commitOut{};
    HRESULT hr = CallVendorCmdIoctl(
        Pipeline,
        ctx,
        IOCTL_SPFP_WBF_ENROLL_COMMIT,
        &commitIn,
        static_cast<DWORD>(sizeof(commitIn)),
        &commitOut);
    if (FAILED(hr)) {
        // Per WBF contract: leave context state intact on commit failure
        return hr;
    }

    // 2. Store 16-byte SPFP_WBF_TEMPLATE_BLOB record in WinBioStorageAdapter.dll
    SPFP_WBF_TEMPLATE_BLOB blob = MakeTemplateBlob(gid, fid);
    WINBIO_STORAGE_RECORD  rec{};
    rec.Identity          = Identity;
    rec.SubFactor         = SubFactor;
    rec.IndexVector       = nullptr;
    rec.IndexElementCount = 0U;
    rec.TemplateBlob      = reinterpret_cast<PUCHAR>(&blob);
    rec.TemplateBlobSize  = sizeof(blob);
    rec.PayloadBlob       = PayloadBlob;
    rec.PayloadBlobSize   = PayloadBlobSize;

    hr = Pipeline->StorageInterface->AddRecord(Pipeline, &rec);
    if (FAILED(hr)) {
        // Roll back TA slot so the failed commit does not leak a TA template
        SPFP_WBF_CMD_OUT remOut{};
        (void)CallVendorCmdIoctl(
            Pipeline,
            ctx,
            IOCTL_SPFP_WBF_REMOVE_FINGER,
            &commitIn,
            static_cast<DWORD>(sizeof(commitIn)),
            &remOut);
        return hr;
    }

    // 3. Flush enrollment state from pipeline upon successful commit
    ctx->hasSample   = false;
    ctx->lastSample  = {};
    ctx->lastPurpose = WINBIO_NO_PURPOSE_AVAILABLE;
    ResetEnrollmentFields(ctx);
    ctx->hashSize = 0U;
    SecureZeroMemory(ctx->hashBuf, sizeof(ctx->hashBuf));
    return S_OK;
}

HRESULT WINAPI EngineAdapterDiscardEnrollment(
    _Inout_ PWINBIO_PIPELINE Pipeline)
{
    if (!Pipeline) {
        return E_POINTER;
    }
    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    BestEffortDiscardEnrollment(Pipeline, ctx);

    ctx->hasSample   = false;
    ctx->lastSample  = {};
    ctx->lastPurpose = WINBIO_NO_PURPOSE_AVAILABLE;
    ResetEnrollmentFields(ctx);
    ctx->hashSize = 0U;
    SecureZeroMemory(ctx->hashBuf, sizeof(ctx->hashBuf));
    return S_OK;
}

HRESULT WINAPI EngineAdapterControlUnit(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_    ULONG            ControlCode,
    _In_reads_bytes_(SendBufferSize) PUCHAR SendBuffer,
    _In_    SIZE_T           SendBufferSize,
    _Out_writes_bytes_to_(ReceiveBufferSize, *ReceiveDataSize) PUCHAR ReceiveBuffer,
    _In_    SIZE_T           ReceiveBufferSize,
    _Out_   PSIZE_T          ReceiveDataSize,
    _Out_   PULONG           OperationStatus)
{
    UNREFERENCED_PARAMETER(ControlCode);
    UNREFERENCED_PARAMETER(SendBuffer);
    UNREFERENCED_PARAMETER(SendBufferSize);
    UNREFERENCED_PARAMETER(ReceiveBuffer);
    UNREFERENCED_PARAMETER(ReceiveBufferSize);

    if (!Pipeline || !ReceiveDataSize || !OperationStatus) {
        return E_POINTER;
    }
    *ReceiveDataSize = 0U;
    *OperationStatus = 0U;

    if (!Pipeline->EngineContext) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    return WINBIO_E_INVALID_CONTROL_CODE;
}

HRESULT WINAPI EngineAdapterControlUnitPrivileged(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_    ULONG            ControlCode,
    _In_reads_bytes_(SendBufferSize) PUCHAR SendBuffer,
    _In_    SIZE_T           SendBufferSize,
    _Out_writes_bytes_to_(ReceiveBufferSize, *ReceiveDataSize) PUCHAR ReceiveBuffer,
    _In_    SIZE_T           ReceiveBufferSize,
    _Out_   PSIZE_T          ReceiveDataSize,
    _Out_   PULONG           OperationStatus)
{
    UNREFERENCED_PARAMETER(ControlCode);
    UNREFERENCED_PARAMETER(SendBuffer);
    UNREFERENCED_PARAMETER(SendBufferSize);
    UNREFERENCED_PARAMETER(ReceiveBuffer);
    UNREFERENCED_PARAMETER(ReceiveBufferSize);

    if (!Pipeline || !ReceiveDataSize || !OperationStatus) {
        return E_POINTER;
    }
    *ReceiveDataSize = 0U;
    *OperationStatus = 0U;

    if (!Pipeline->EngineContext) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    return WINBIO_E_INVALID_CONTROL_CODE;
}

// ============================================================================
// V2.0 Engine Adapter Methods
// ============================================================================

HRESULT WINAPI EngineAdapterNotifyPowerChange(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_    ULONG            PowerEventType)
{
    if (!Pipeline) {
        return E_POINTER;
    }
    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    if (PowerEventType == kPbtApmSuspend && ctx->enrolling) {
        BestEffortDiscardEnrollment(Pipeline, ctx);
        ResetEnrollmentFields(ctx);
        ctx->hasSample = false;
    }
    return S_OK;
}

// ============================================================================
// V3.0 Engine Adapter Methods
// ============================================================================

HRESULT WINAPI EngineAdapterPipelineInit(
    _Inout_ PWINBIO_PIPELINE Pipeline)
{
    if (!Pipeline) {
        return E_POINTER;
    }
    if (!Pipeline->EngineContext) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    return S_OK;
}

HRESULT WINAPI EngineAdapterPipelineCleanup(
    _Inout_ PWINBIO_PIPELINE Pipeline)
{
    if (!Pipeline) {
        return E_POINTER;
    }
    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    BestEffortDiscardEnrollment(Pipeline, ctx);
    ResetEnrollmentFields(ctx);
    return S_OK;
}

HRESULT WINAPI EngineAdapterActivate(
    _Inout_ PWINBIO_PIPELINE Pipeline)
{
    if (!Pipeline) {
        return E_POINTER;
    }
    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    ctx->activated = true;
    return S_OK;
}

HRESULT WINAPI EngineAdapterDeactivate(
    _Inout_ PWINBIO_PIPELINE Pipeline)
{
    if (!Pipeline) {
        return E_POINTER;
    }
    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    BestEffortDiscardEnrollment(Pipeline, ctx);
    ResetEnrollmentFields(ctx);
    ctx->activated = false;
    return S_OK;
}

HRESULT WINAPI EngineAdapterQueryExtendedInfo(
    _Inout_ PWINBIO_PIPELINE           Pipeline,
    _Out_writes_bytes_(EngineInfoSize) PWINBIO_EXTENDED_ENGINE_INFO EngineInfo,
    _In_    SIZE_T                     EngineInfoSize)
{
    if (!Pipeline || !EngineInfo) {
        return E_POINTER;
    }
    if (!Pipeline->EngineContext) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    if (EngineInfoSize < sizeof(WINBIO_EXTENDED_ENGINE_INFO)) {
        return E_INVALIDARG;
    }

    memset(EngineInfo, 0, sizeof(WINBIO_EXTENDED_ENGINE_INFO));
    EngineInfo->GenericEngineCapabilities = 0U;
    EngineInfo->Factor                    = WINBIO_TYPE_FINGERPRINT;
    EngineInfo->Specific.Fingerprint.Capabilities = 0U;
    EngineInfo->Specific.Fingerprint.EnrollmentRequirements.GeneralSamples =
        static_cast<ULONG>(kEnrollSampleHint);
    return S_OK;
}

HRESULT WINAPI EngineAdapterIdentifyAll(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_   PSIZE_T          PresenceCount,
    _Out_   PWINBIO_PRESENCE* PresenceArray)
{
    if (!Pipeline || !PresenceCount || !PresenceArray) {
        return E_POINTER;
    }
    *PresenceCount = 0U;
    *PresenceArray = nullptr;
    return E_NOTIMPL;
}

HRESULT WINAPI EngineAdapterSetEnrollmentSelector(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_    ULONGLONG        SelectorValue)
{
    UNREFERENCED_PARAMETER(SelectorValue);
    if (!Pipeline) {
        return E_POINTER;
    }
    if (!Pipeline->EngineContext) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    return E_NOTIMPL;
}

HRESULT WINAPI EngineAdapterSetEnrollmentParameters(
    _Inout_ PWINBIO_PIPELINE                      Pipeline,
    _In_    PWINBIO_EXTENDED_ENROLLMENT_PARAMETERS Parameters)
{
    if (!Pipeline || !Parameters) {
        return E_POINTER;
    }
    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    if (Parameters->Size != sizeof(WINBIO_EXTENDED_ENROLLMENT_PARAMETERS)) {
        return E_INVALIDARG;
    }
    ctx->enrollSubFactor = Parameters->SubFactor;
    return S_OK;
}

HRESULT WINAPI EngineAdapterQueryExtendedEnrollmentStatus(
    _Inout_ PWINBIO_PIPELINE                   Pipeline,
    _Out_writes_bytes_(EnrollmentStatusSize) PWINBIO_EXTENDED_ENROLLMENT_STATUS EnrollmentStatus,
    _In_    SIZE_T                             EnrollmentStatusSize)
{
    if (!Pipeline || !EnrollmentStatus) {
        return E_POINTER;
    }
    _WINIBIO_ENGINE_CONTEXT* ctx = Pipeline->EngineContext;
    if (!ctx) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    if (EnrollmentStatusSize < sizeof(WINBIO_EXTENDED_ENROLLMENT_STATUS)) {
        return E_INVALIDARG;
    }

    memset(EnrollmentStatus, 0, sizeof(WINBIO_EXTENDED_ENROLLMENT_STATUS));
    EnrollmentStatus->Factor    = WINBIO_TYPE_FINGERPRINT;
    EnrollmentStatus->SubFactor = ctx->enrollSubFactor;

    if (!ctx->enrolling) {
        EnrollmentStatus->TemplateStatus  = WINBIO_E_INVALID_OPERATION;
        EnrollmentStatus->RejectDetail    = 0U;
        EnrollmentStatus->PercentComplete = 0U;
        return S_OK;
    }

    EnrollmentStatus->RejectDetail = ctx->lastRejectDetail;
    if (ctx->enrollDuplicate) {
        EnrollmentStatus->TemplateStatus = WINBIO_E_DUPLICATE_ENROLLMENT;
    } else {
        EnrollmentStatus->TemplateStatus = ctx->enrollReady ? S_OK : WINBIO_I_MORE_DATA;
    }

    if (ctx->enrollReady) {
        EnrollmentStatus->PercentComplete = 100U;
    } else if (ctx->enrollGoodCount == 0U) {
        EnrollmentStatus->PercentComplete = 0U;
    } else {
        const uint32_t total = (ctx->enrollInitialTotal > 0U)
                                 ? ctx->enrollInitialTotal
                                 : static_cast<uint32_t>(kEnrollSampleHint);
        const uint32_t done  = (total > ctx->enrollSamplesRem)
                                 ? (total - ctx->enrollSamplesRem)
                                 : ctx->enrollGoodCount;
        ULONG pct = static_cast<ULONG>((static_cast<uint64_t>(done) * 100ULL) / total);
        if (pct >= 100U) {
            pct = 99U;
        }
        EnrollmentStatus->PercentComplete = pct;
    }

    EnrollmentStatus->Specific.Fingerprint.GeneralSamples = ctx->enrollSamplesRem;
    return S_OK;
}

HRESULT WINAPI EngineAdapterRefreshCache(
    _Inout_ PWINBIO_PIPELINE Pipeline)
{
    if (!Pipeline) {
        return E_POINTER;
    }
    if (!Pipeline->EngineContext) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    return S_OK;
}

HRESULT WINAPI EngineAdapterSelectCalibrationFormat(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_reads_(FormatCount) PWINBIO_UUID FormatArray,
    _In_    SIZE_T           FormatCount,
    _Out_   PWINBIO_UUID     SelectedFormat,
    _Out_   PSIZE_T          MaxBufferSize)
{
    UNREFERENCED_PARAMETER(FormatArray);
    UNREFERENCED_PARAMETER(FormatCount);
    if (!Pipeline || !SelectedFormat || !MaxBufferSize) {
        return E_POINTER;
    }
    *SelectedFormat = kGuidNull;
    *MaxBufferSize  = 0U;
    return E_NOTIMPL;
}

HRESULT WINAPI EngineAdapterQueryCalibrationData(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_   PBOOLEAN         DiscardAndRepeatCapture,
    _Out_writes_bytes_to_(MaxBufferSize, *CalibrationBufferSize) PUCHAR CalibrationBuffer,
    _Out_   PSIZE_T          CalibrationBufferSize,
    _In_    SIZE_T           MaxBufferSize)
{
    UNREFERENCED_PARAMETER(CalibrationBuffer);
    UNREFERENCED_PARAMETER(MaxBufferSize);
    if (!Pipeline || !DiscardAndRepeatCapture || !CalibrationBufferSize) {
        return E_POINTER;
    }
    *DiscardAndRepeatCapture = FALSE;
    *CalibrationBufferSize   = 0U;
    return E_NOTIMPL;
}

HRESULT WINAPI EngineAdapterSetAccountPolicy(
    _Inout_ PWINBIO_PIPELINE      Pipeline,
    _In_reads_(PolicyItemCount) PWINBIO_ACCOUNT_POLICY PolicyItemArray,
    _In_    SIZE_T                PolicyItemCount)
{
    if (!Pipeline) {
        return E_POINTER;
    }
    if (PolicyItemCount > 0U && !PolicyItemArray) {
        return E_POINTER;
    }
    if (!Pipeline->EngineContext) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    return S_OK;
}

// ============================================================================
// Engine Interface Dispatch Table (WINBIO_ENGINE_INTERFACE_VERSION_3)
// ============================================================================

static WINBIO_ENGINE_INTERFACE g_EngineInterface = {
    WINBIO_ENGINE_INTERFACE_VERSION_3,
    WINBIO_ADAPTER_TYPE_ENGINE,
    sizeof(WINBIO_ENGINE_INTERFACE),
    kSpacewarEngineAdapterId,

    // V1.0 methods
    EngineAdapterAttach,
    EngineAdapterDetach,
    EngineAdapterClearContext,
    EngineAdapterQueryPreferredFormat,
    EngineAdapterQueryIndexVectorSize,
    EngineAdapterQueryHashAlgorithms,
    EngineAdapterSetHashAlgorithm,
    EngineAdapterQuerySampleHint,
    EngineAdapterAcceptSampleData,
    EngineAdapterExportEngineData,
    EngineAdapterVerifyFeatureSet,
    EngineAdapterIdentifyFeatureSet,
    EngineAdapterCreateEnrollment,
    EngineAdapterUpdateEnrollment,
    EngineAdapterGetEnrollmentStatus,
    EngineAdapterGetEnrollmentHash,
    EngineAdapterCheckForDuplicate,
    EngineAdapterCommitEnrollment,
    EngineAdapterDiscardEnrollment,
    EngineAdapterControlUnit,
    EngineAdapterControlUnitPrivileged,

    // V2.0 methods
    EngineAdapterNotifyPowerChange,
    nullptr, // Reserved_1

    // V3.0 methods
    EngineAdapterPipelineInit,
    EngineAdapterPipelineCleanup,
    EngineAdapterActivate,
    EngineAdapterDeactivate,
    EngineAdapterQueryExtendedInfo,
    EngineAdapterIdentifyAll,
    EngineAdapterSetEnrollmentSelector,
    EngineAdapterSetEnrollmentParameters,
    EngineAdapterQueryExtendedEnrollmentStatus,
    EngineAdapterRefreshCache,
    EngineAdapterSelectCalibrationFormat,
    EngineAdapterQueryCalibrationData,
    EngineAdapterSetAccountPolicy,

    // V4.0..V6.0 methods (not advertised by V3 non-VSM adapter)
    nullptr, // CreateKey
    nullptr, // IdentifyFeatureSetSecure
    nullptr, // AcceptPrivateSensorTypeInfo
    nullptr, // CreateEnrollmentAuthenticated
    nullptr  // IdentifyFeatureSetAuthenticated
};

#if defined(_WIN64)
static_assert(sizeof(WINBIO_ENGINE_INTERFACE) == 360U, "WINBIO_ENGINE_INTERFACE 64-bit size");
static_assert(offsetof(WINBIO_ENGINE_INTERFACE, SetAccountPolicy) == 0x138U, "V3 table end offset");
#endif

} // namespace

// ============================================================================
// Required WBF Plug-in Export
// ============================================================================

extern "C" HRESULT WINAPI WbioQueryEngineInterface(
    _Out_ PWINBIO_ENGINE_INTERFACE* EngineInterface)
{
    if (!EngineInterface) {
        return E_POINTER;
    }
    *EngineInterface = &g_EngineInterface;
    return S_OK;
}

#ifdef SPFP_ENGINE_UNIT_TEST
// Internal test-only helper to inject a mock IOCTL transport without adding any
// exports to the production DLL.
static HRESULT SpfpEngineTestSetIoctlHook(
    PWINBIO_PIPELINE pipeline,
    PFN_SPFP_IOCTL   ioctlFn,
    void*            userCtx)
{
    if (!pipeline || !pipeline->EngineContext) {
        return E_POINTER;
    }
    pipeline->EngineContext->ioctlFn      = ioctlFn ? ioctlFn : DefaultDeviceIoctl;
    pipeline->EngineContext->ioctlUserCtx = userCtx;
    return S_OK;
}
#else
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    UNREFERENCED_PARAMETER(lpvReserved);
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
    }
    return TRUE;
}
#endif
