// SPDX-License-Identifier: MIT
//
// engine_adapter_test.cxx - Comprehensive x64 ASan unit test suite for
// SpacewarEngineAdapter.cxx (WBF Engine Adapter plug-in).
// Exercises all V1/V2/V3 interface methods, full 20-sample enrollment with
// bad-capture recovery, orphan TA cleanup + DB-error safety guard, Identify &
// Verify match/no-match, SHA-256 & SHA-1 hashing, duplicate handling, commit
// rollback, overlapped handle resolution, and adversarial BIR bounds checks.

#define SPFP_ENGINE_UNIT_TEST 1
#include "../engine/SpacewarEngineAdapter.cxx"

#include <stdio.h>
#include <stdlib.h>
#include <vector>

namespace {

int g_TestsPassed = 0;
int g_TestsFailed = 0;

#define EXPECT(cond)                                                              \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            ++g_TestsFailed;                                                      \
            return;                                                               \
        }                                                                         \
    } while (0)

#define EXPECT_HR(actual, expected)                                               \
    do {                                                                          \
        const HRESULT _hr = (actual);                                             \
        const HRESULT _ex = (expected);                                           \
        if (_hr != _ex) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s = 0x%08lX, expected 0x%08lX\n",       \
                    __FILE__, __LINE__, #actual,                                  \
                    static_cast<unsigned long>(_hr),                              \
                    static_cast<unsigned long>(_ex));                             \
            ++g_TestsFailed;                                                      \
            return;                                                               \
        }                                                                         \
    } while (0)

#define RUN_TEST(fn)                                                              \
    do {                                                                          \
        const int _before = g_TestsFailed;                                        \
        fn();                                                                     \
        if (g_TestsFailed == _before) {                                           \
            ++g_TestsPassed;                                                      \
            printf("PASS %s\n", #fn);                                             \
        }                                                                         \
    } while (0)

// ============================================================================
// Mock Storage Adapter (simulates Microsoft WinBioStorageAdapter.dll)
// ============================================================================

struct MockStorageRecord {
    WINBIO_IDENTITY          identity{};
    WINBIO_BIOMETRIC_SUBTYPE subFactor = WINBIO_SUBTYPE_NO_INFORMATION;
    std::vector<UCHAR>       templateBlob;
    std::vector<UCHAR>       payloadBlob;
};

struct MockStorageState {
    std::vector<MockStorageRecord> records;
    std::vector<size_t>            queryIndices;
    size_t                         cursor = 0;
    bool                           hasQuery = false;

    HRESULT forceQueryHr     = S_OK;
    HRESULT forceAddRecordHr = S_OK;
    HRESULT forceMidIterHr   = S_OK;
    size_t  failAfterReads   = SIZE_MAX;
    size_t  readCount        = 0;
    bool    sawBadWildcard   = false;
};

static bool IdentitiesEqual(const WINBIO_IDENTITY& a, const WINBIO_IDENTITY& b) {
    if (a.Type != b.Type) {
        return false;
    }
    switch (a.Type) {
        case WINBIO_ID_TYPE_GUID:
            return memcmp(&a.Value.TemplateGuid, &b.Value.TemplateGuid, sizeof(GUID)) == 0;
        case WINBIO_ID_TYPE_SID:
            return a.Value.AccountSid.Size == b.Value.AccountSid.Size &&
                   a.Value.AccountSid.Size <= SECURITY_MAX_SID_SIZE &&
                   memcmp(a.Value.AccountSid.Data, b.Value.AccountSid.Data, a.Value.AccountSid.Size) == 0;
        default:
            return false;
    }
}

static MockStorageState* GetMockStorage(PWINBIO_PIPELINE p) {
    return reinterpret_cast<MockStorageState*>(p->StorageContext);
}

static HRESULT WINAPI MockStorageAddRecord(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_    PWINBIO_STORAGE_RECORD RecordContents)
{
    auto* st = GetMockStorage(Pipeline);
    if (!st || !RecordContents || !RecordContents->Identity) {
        return E_POINTER;
    }
    if (FAILED(st->forceAddRecordHr)) {
        return st->forceAddRecordHr;
    }
    if (RecordContents->IndexElementCount != 0U) {
        return WINBIO_E_DATABASE_BAD_INDEX_VECTOR;
    }
    if (!RecordContents->TemplateBlob || RecordContents->TemplateBlobSize == 0U) {
        return E_INVALIDARG;
    }
    if (RecordContents->PayloadBlobSize > 0U && !RecordContents->PayloadBlob) {
        return E_INVALIDARG;
    }

    MockStorageRecord rec{};
    rec.identity  = *RecordContents->Identity;
    rec.subFactor = RecordContents->SubFactor;
    rec.templateBlob.assign(
        RecordContents->TemplateBlob,
        RecordContents->TemplateBlob + RecordContents->TemplateBlobSize);
    if (RecordContents->PayloadBlob && RecordContents->PayloadBlobSize > 0U) {
        rec.payloadBlob.assign(
            RecordContents->PayloadBlob,
            RecordContents->PayloadBlob + RecordContents->PayloadBlobSize);
    }
    st->records.push_back(std::move(rec));
    return S_OK;
}

static HRESULT WINAPI MockStorageQueryBySubject(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_    PWINBIO_IDENTITY Identity,
    _In_    WINBIO_BIOMETRIC_SUBTYPE SubFactor)
{
    auto* st = GetMockStorage(Pipeline);
    if (!st || !Identity) {
        return E_POINTER;
    }
    st->queryIndices.clear();
    st->cursor    = 0;
    st->hasQuery  = false;
    st->readCount = 0;

    // Enforce exact WinBioStorageAdapter.dll wildcard contract!
    if (Identity->Type == WINBIO_ID_TYPE_WILDCARD) {
        if (Identity->Value.Wildcard != WINBIO_IDENTITY_WILDCARD) {
            st->sawBadWildcard = true;
            return E_INVALIDARG;
        }
    }
    if (SubFactor == WINBIO_SUBTYPE_NO_INFORMATION) {
        return E_INVALIDARG;
    }

    if (FAILED(st->forceQueryHr)) {
        return st->forceQueryHr;
    }

    for (size_t i = 0; i < st->records.size(); ++i) {
        const auto& r = st->records[i];
        const bool idMatch =
            (Identity->Type == WINBIO_ID_TYPE_WILDCARD) ||
            IdentitiesEqual(*Identity, r.identity);
        const bool subMatch =
            (SubFactor == WINBIO_SUBTYPE_ANY) ||
            (SubFactor == r.subFactor);
        if (idMatch && subMatch) {
            st->queryIndices.push_back(i);
        }
    }

    if (st->queryIndices.empty()) {
        return WINBIO_E_DATABASE_NO_RESULTS;
    }
    st->hasQuery = true;
    return S_OK;
}

static HRESULT WINAPI MockStorageFirstRecord(_Inout_ PWINBIO_PIPELINE Pipeline) {
    auto* st = GetMockStorage(Pipeline);
    if (!st || !st->hasQuery) {
        return WINBIO_E_DATABASE_NO_RESULTS;
    }
    st->cursor = 0;
    return st->queryIndices.empty() ? WINBIO_E_DATABASE_NO_RESULTS : S_OK;
}

static HRESULT WINAPI MockStorageNextRecord(_Inout_ PWINBIO_PIPELINE Pipeline) {
    auto* st = GetMockStorage(Pipeline);
    if (!st || !st->hasQuery) {
        return WINBIO_E_DATABASE_NO_MORE_RECORDS;
    }
    ++st->cursor;
    if (st->cursor >= st->queryIndices.size()) {
        return WINBIO_E_DATABASE_NO_MORE_RECORDS;
    }
    return S_OK;
}

static HRESULT WINAPI MockStorageGetCurrentRecord(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_   PWINBIO_STORAGE_RECORD RecordContents)
{
    auto* st = GetMockStorage(Pipeline);
    if (!st || !RecordContents) {
        return E_POINTER;
    }
    if (!st->hasQuery || st->cursor >= st->queryIndices.size()) {
        return WINBIO_E_DATABASE_NO_MORE_RECORDS;
    }
    if (st->readCount >= st->failAfterReads && FAILED(st->forceMidIterHr)) {
        return st->forceMidIterHr;
    }
    ++st->readCount;

    auto& r = st->records[st->queryIndices[st->cursor]];
    memset(RecordContents, 0, sizeof(*RecordContents));
    RecordContents->Identity          = &r.identity;
    RecordContents->SubFactor         = r.subFactor;
    RecordContents->IndexVector       = nullptr;
    RecordContents->IndexElementCount = 0;
    RecordContents->TemplateBlob      = r.templateBlob.empty() ? nullptr : r.templateBlob.data();
    RecordContents->TemplateBlobSize  = r.templateBlob.size();
    RecordContents->PayloadBlob       = r.payloadBlob.empty() ? nullptr : r.payloadBlob.data();
    RecordContents->PayloadBlobSize   = r.payloadBlob.size();
    return S_OK;
}

static WINBIO_STORAGE_INTERFACE g_MockStorageInterface = []() {
    WINBIO_STORAGE_INTERFACE si{};
    si.Version          = WINBIO_STORAGE_INTERFACE_VERSION_1;
    si.Type             = WINBIO_ADAPTER_TYPE_STORAGE;
    si.Size             = sizeof(WINBIO_STORAGE_INTERFACE);
    si.AddRecord        = MockStorageAddRecord;
    si.QueryBySubject   = MockStorageQueryBySubject;
    si.FirstRecord      = MockStorageFirstRecord;
    si.NextRecord       = MockStorageNextRecord;
    si.GetCurrentRecord = MockStorageGetCurrentRecord;
    return si;
}();

// ============================================================================
// Mock WBDI / Goodix TA Transport
// ============================================================================

struct MockTaFinger {
    uint32_t gid;
    uint32_t fid;
};

struct MockIoctlState {
    std::vector<MockTaFinger> taFingers;
    std::vector<DWORD>        ioctlLog;
    std::vector<MockTaFinger> removedFingers;
    HANDLE                    lastHandle = nullptr;

    int32_t beginNtstatus   = 0;
    int32_t beginGfErr      = 0;
    int32_t commitNtstatus  = 0;
    int32_t commitGfErr     = 0;
    bool    failCommitIoctl = false;
    bool    failEnumIoctl   = false;
    uint32_t enrollBegins   = 0;
    uint32_t enrollCommits  = 0;
    uint32_t enrollDiscards = 0;
};

static BOOL WINAPI MockIoctlFn(
    HANDLE      deviceHandle,
    DWORD       ioctlCode,
    const void* inBuf,
    DWORD       inLen,
    void*       outBuf,
    DWORD       outLen,
    DWORD*      bytesReturned,
    void*       userCtx)
{
    auto* st = static_cast<MockIoctlState*>(userCtx);
    st->lastHandle = deviceHandle;
    st->ioctlLog.push_back(ioctlCode);
    if (bytesReturned) {
        *bytesReturned = 0;
    }

    switch (ioctlCode) {
        case IOCTL_SPFP_WBF_ENUMERATE: {
            if (st->failEnumIoctl || outLen < sizeof(SPFP_WBF_ENUM_OUT)) {
                SetLastError(ERROR_GEN_FAILURE);
                return FALSE;
            }
            SPFP_WBF_ENUM_OUT out{};
            out.ntstatus = 0;
            out.gf_err   = 0;
            const uint32_t n = static_cast<uint32_t>(
                st->taFingers.size() < SPFP_WBF_MAX_ENUM_FINGERS
                    ? st->taFingers.size()
                    : SPFP_WBF_MAX_ENUM_FINGERS);
            out.count = n;
            for (uint32_t i = 0; i < n; ++i) {
                out.gids[i] = st->taFingers[i].gid;
                out.fids[i] = st->taFingers[i].fid;
            }
            memcpy(outBuf, &out, sizeof(out));
            if (bytesReturned) *bytesReturned = sizeof(out);
            return TRUE;
        }
        case IOCTL_SPFP_WBF_ENROLL_BEGIN: {
            if (inLen < sizeof(SPFP_WBF_GID_IN) || !inBuf || outLen < sizeof(SPFP_WBF_CMD_OUT)) {
                SetLastError(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            ++st->enrollBegins;
            SPFP_WBF_CMD_OUT out{};
            out.ntstatus = st->beginNtstatus;
            out.gf_err   = st->beginGfErr;
            memcpy(outBuf, &out, sizeof(out));
            if (bytesReturned) *bytesReturned = sizeof(out);
            return TRUE;
        }
        case IOCTL_SPFP_WBF_ENROLL_COMMIT: {
            if (st->failCommitIoctl || inLen < sizeof(SPFP_WBF_FINGER_IN) || !inBuf || outLen < sizeof(SPFP_WBF_CMD_OUT)) {
                SetLastError(ERROR_GEN_FAILURE);
                return FALSE;
            }
            SPFP_WBF_FINGER_IN in{};
            memcpy(&in, inBuf, sizeof(in));
            ++st->enrollCommits;
            SPFP_WBF_CMD_OUT out{};
            out.ntstatus = st->commitNtstatus;
            out.gf_err   = st->commitGfErr;
            out.fid      = in.fid;
            if (out.ntstatus >= 0 && out.gf_err == 0) {
                st->taFingers.push_back({ in.gid, in.fid });
            }
            memcpy(outBuf, &out, sizeof(out));
            if (bytesReturned) *bytesReturned = sizeof(out);
            return TRUE;
        }
        case IOCTL_SPFP_WBF_ENROLL_DISCARD: {
            if (outLen < sizeof(SPFP_WBF_CMD_OUT)) {
                SetLastError(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            ++st->enrollDiscards;
            SPFP_WBF_CMD_OUT out{};
            memcpy(outBuf, &out, sizeof(out));
            if (bytesReturned) *bytesReturned = sizeof(out);
            return TRUE;
        }
        case IOCTL_SPFP_WBF_REMOVE_FINGER: {
            if (inLen < sizeof(SPFP_WBF_FINGER_IN) || !inBuf || outLen < sizeof(SPFP_WBF_CMD_OUT)) {
                SetLastError(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            SPFP_WBF_FINGER_IN in{};
            memcpy(&in, inBuf, sizeof(in));
            st->removedFingers.push_back({ in.gid, in.fid });
            for (auto it = st->taFingers.begin(); it != st->taFingers.end(); ++it) {
                if (it->gid == in.gid && it->fid == in.fid) {
                    st->taFingers.erase(it);
                    break;
                }
            }
            SPFP_WBF_CMD_OUT out{};
            out.fid = in.fid;
            memcpy(outBuf, &out, sizeof(out));
            if (bytesReturned) *bytesReturned = sizeof(out);
            return TRUE;
        }
        default:
            SetLastError(ERROR_INVALID_FUNCTION);
            return FALSE;
    }
}

struct TestHarness {
    PWINBIO_ENGINE_INTERFACE iface = nullptr;
    WINBIO_PIPELINE          pipe{};
    MockStorageState         storage{};
    MockIoctlState           ioctl{};

    bool Init(HANDLE engineHandle = reinterpret_cast<HANDLE>(0x1234),
              HANDLE sensorHandle = reinterpret_cast<HANDLE>(0x5678))
    {
        if (FAILED(WbioQueryEngineInterface(&iface)) || !iface) {
            return false;
        }
        pipe                  = {};
        pipe.EngineHandle     = engineHandle;
        pipe.SensorHandle     = sensorHandle;
        pipe.EngineInterface  = iface;
        pipe.StorageInterface = &g_MockStorageInterface;
        pipe.StorageContext   = reinterpret_cast<PWINIBIO_STORAGE_CONTEXT>(&storage);
        if (FAILED(iface->Attach(&pipe))) {
            return false;
        }
        if (FAILED(SpfpEngineTestSetIoctlHook(&pipe, MockIoctlFn, &ioctl))) {
            return false;
        }
        return true;
    }

    ~TestHarness() {
        if (iface && pipe.EngineContext) {
            (void)iface->Detach(&pipe);
        }
    }
};

static WINBIO_IDENTITY MakeSidIdentity(uint8_t tag) {
    WINBIO_IDENTITY id{};
    id.Type                 = WINBIO_ID_TYPE_SID;
    id.Value.AccountSid.Size = 12;
    id.Value.AccountSid.Data[0] = 1;
    id.Value.AccountSid.Data[1] = 1;
    id.Value.AccountSid.Data[7] = 5;
    id.Value.AccountSid.Data[8] = tag;
    return id;
}

static void SeedStorageFinger(
    MockStorageState&        st,
    const WINBIO_IDENTITY&   id,
    WINBIO_BIOMETRIC_SUBTYPE subFactor,
    uint32_t                 gid,
    uint32_t                 fid,
    const std::vector<UCHAR>& payload = {})
{
    SPFP_WBF_TEMPLATE_BLOB blob = MakeTemplateBlob(gid, fid);
    MockStorageRecord rec{};
    rec.identity  = id;
    rec.subFactor = subFactor;
    rec.templateBlob.assign(
        reinterpret_cast<const UCHAR*>(&blob),
        reinterpret_cast<const UCHAR*>(&blob) + sizeof(blob));
    rec.payloadBlob = payload;
    st.records.push_back(std::move(rec));
}

// ============================================================================
// Unit Tests
// ============================================================================

void TestInterfaceTableAndMetadata() {
    PWINBIO_ENGINE_INTERFACE iface = nullptr;
    EXPECT_HR(WbioQueryEngineInterface(nullptr), E_POINTER);
    EXPECT_HR(WbioQueryEngineInterface(&iface), S_OK);
    EXPECT(iface != nullptr);

    // Must match Windows 11 WbioSrvc::ValidateEngineInterface requirements for V3
    EXPECT(iface->Version.MajorVersion == 3);
    EXPECT(iface->Version.MinorVersion == 0);
    EXPECT(iface->Type == WINBIO_ADAPTER_TYPE_ENGINE);
    EXPECT(iface->Size == sizeof(WINBIO_ENGINE_INTERFACE));
    EXPECT(iface->Size >= 0x140U);

    // All V1/V2/V3 slots must be non-null; Reserved_1 and V4..V6 must be null
    EXPECT(iface->Attach != nullptr);
    EXPECT(iface->Detach != nullptr);
    EXPECT(iface->ClearContext != nullptr);
    EXPECT(iface->QueryPreferredFormat != nullptr);
    EXPECT(iface->QueryIndexVectorSize != nullptr);
    EXPECT(iface->QueryHashAlgorithms != nullptr);
    EXPECT(iface->SetHashAlgorithm != nullptr);
    EXPECT(iface->QuerySampleHint != nullptr);
    EXPECT(iface->AcceptSampleData != nullptr);
    EXPECT(iface->ExportEngineData != nullptr);
    EXPECT(iface->VerifyFeatureSet != nullptr);
    EXPECT(iface->IdentifyFeatureSet != nullptr);
    EXPECT(iface->CreateEnrollment != nullptr);
    EXPECT(iface->UpdateEnrollment != nullptr);
    EXPECT(iface->GetEnrollmentStatus != nullptr);
    EXPECT(iface->GetEnrollmentHash != nullptr);
    EXPECT(iface->CheckForDuplicate != nullptr);
    EXPECT(iface->CommitEnrollment != nullptr);
    EXPECT(iface->DiscardEnrollment != nullptr);
    EXPECT(iface->ControlUnit != nullptr);
    EXPECT(iface->ControlUnitPrivileged != nullptr);
    EXPECT(iface->NotifyPowerChange != nullptr);
    EXPECT(iface->Reserved_1 == nullptr);
    EXPECT(iface->PipelineInit != nullptr);
    EXPECT(iface->PipelineCleanup != nullptr);
    EXPECT(iface->Activate != nullptr);
    EXPECT(iface->Deactivate != nullptr);
    EXPECT(iface->QueryExtendedInfo != nullptr);
    EXPECT(iface->IdentifyAll != nullptr);
    EXPECT(iface->SetEnrollmentSelector != nullptr);
    EXPECT(iface->SetEnrollmentParameters != nullptr);
    EXPECT(iface->QueryExtendedEnrollmentStatus != nullptr);
    EXPECT(iface->RefreshCache != nullptr);
    EXPECT(iface->SelectCalibrationFormat != nullptr);
    EXPECT(iface->QueryCalibrationData != nullptr);
    EXPECT(iface->SetAccountPolicy != nullptr);
    EXPECT(iface->CreateKey == nullptr);
    EXPECT(iface->IdentifyFeatureSetSecure == nullptr);
    EXPECT(iface->AcceptPrivateSensorTypeInfo == nullptr);
    EXPECT(iface->CreateEnrollmentAuthenticated == nullptr);
    EXPECT(iface->IdentifyFeatureSetAuthenticated == nullptr);

    TestHarness h;
    EXPECT(h.Init());
    EXPECT_HR(h.iface->Attach(&h.pipe), WINBIO_E_INVALID_DEVICE_STATE); // double attach guard

    WINBIO_REGISTERED_FORMAT fmt{};
    WINBIO_UUID vendorFmt{ 1, 2, 3, {4, 5, 6, 7, 8, 9, 10, 11} };
    EXPECT_HR(h.iface->QueryPreferredFormat(&h.pipe, &fmt, &vendorFmt), S_OK);
    EXPECT(fmt.Owner == WINBIO_ANSI_381_FORMAT_OWNER);
    EXPECT(fmt.Type == WINBIO_ANSI_381_FORMAT_TYPE);
    EXPECT(memcmp(&vendorFmt, &kGuidNull, sizeof(GUID)) == 0);

    SIZE_T idxCount = 99;
    EXPECT_HR(h.iface->QueryIndexVectorSize(&h.pipe, &idxCount), S_OK);
    EXPECT(idxCount == 0U);

    SIZE_T hint = 0;
    EXPECT_HR(h.iface->QuerySampleHint(&h.pipe, &hint), S_OK);
    EXPECT(hint == 20U);

    // V3 extended info
    WINBIO_EXTENDED_ENGINE_INFO extInfo{};
    EXPECT_HR(h.iface->QueryExtendedInfo(&h.pipe, &extInfo, sizeof(extInfo) - 1), E_INVALIDARG);
    EXPECT_HR(h.iface->QueryExtendedInfo(&h.pipe, &extInfo, sizeof(extInfo)), S_OK);
    EXPECT(extInfo.Factor == WINBIO_TYPE_FINGERPRINT);
    EXPECT(extInfo.Specific.Fingerprint.EnrollmentRequirements.GeneralSamples == 20U);

    // ExportEngineData -> E_NOTIMPL
    PWINBIO_BIR exported = reinterpret_cast<PWINBIO_BIR>(0x1);
    SIZE_T expSize = 99;
    EXPECT_HR(h.iface->ExportEngineData(&h.pipe, WINBIO_DATA_FLAG_PROCESSED, &exported, &expSize), E_NOTIMPL);
    EXPECT(exported == nullptr && expSize == 0U);

    // ControlUnit / ControlUnitPrivileged / V3 lifecycle methods
    SIZE_T rxSize = 99;
    ULONG opStatus = 99;
    EXPECT_HR(h.iface->ControlUnit(&h.pipe, 1, nullptr, 0, nullptr, 0, &rxSize, &opStatus),
              WINBIO_E_INVALID_CONTROL_CODE);
    EXPECT(rxSize == 0U && opStatus == 0U);
    EXPECT_HR(h.iface->ControlUnitPrivileged(&h.pipe, 1, nullptr, 0, nullptr, 0, &rxSize, &opStatus),
              WINBIO_E_INVALID_CONTROL_CODE);
    EXPECT_HR(h.iface->PipelineInit(&h.pipe), S_OK);
    EXPECT_HR(h.iface->Activate(&h.pipe), S_OK);
    EXPECT_HR(h.iface->RefreshCache(&h.pipe), S_OK);
    EXPECT_HR(h.iface->SetAccountPolicy(&h.pipe, nullptr, 0), S_OK);
    EXPECT_HR(h.iface->Deactivate(&h.pipe), S_OK);
    EXPECT_HR(h.iface->PipelineCleanup(&h.pipe), S_OK);
}

void TestHashAlgorithmsAndDigests() {
    TestHarness h;
    EXPECT(h.Init());

    SIZE_T algCount = 0;
    SIZE_T algBufSize = 0;
    PUCHAR algBuf = nullptr;
    EXPECT_HR(h.iface->QueryHashAlgorithms(&h.pipe, &algCount, &algBufSize, &algBuf), S_OK);
    EXPECT(algCount == 2U);
    EXPECT(algBuf != nullptr);
    EXPECT(algBufSize == 38U);
    EXPECT(algBuf[algBufSize - 1] == '\0');
    EXPECT(algBuf[algBufSize - 2] == '\0');

    // Verify exact double-NUL layout (first SHA-256, second SHA-1 for WbioSrvc)
    const char* oid0 = reinterpret_cast<const char*>(algBuf);
    EXPECT(strcmp(oid0, "2.16.840.1.101.3.4.2.1") == 0);
    const char* oid1 = oid0 + strlen(oid0) + 1;
    EXPECT(strcmp(oid1, "1.3.14.3.2.26") == 0);

    // Reject unknown / malformed OIDs
    UCHAR badOid[] = "1.2.3.4.5";
    EXPECT_HR(h.iface->SetHashAlgorithm(&h.pipe, sizeof(badOid), badOid), E_INVALIDARG);
    UCHAR nonTerminated[] = { '1', '.', '3' };
    EXPECT_HR(h.iface->SetHashAlgorithm(&h.pipe, sizeof(nonTerminated), nonTerminated), E_INVALIDARG);
    EXPECT_HR(h.iface->SetHashAlgorithm(&h.pipe, 0, badOid), E_INVALIDARG);

    // Accept SHA-256 and SHA-1
    UCHAR sha256Oid[] = "2.16.840.1.101.3.4.2.1";
    UCHAR sha1Oid[]   = "1.3.14.3.2.26";
    EXPECT_HR(h.iface->SetHashAlgorithm(&h.pipe, sizeof(sha256Oid), sha256Oid), S_OK);
    EXPECT_HR(h.iface->SetHashAlgorithm(&h.pipe, sizeof(sha1Oid), sha1Oid), S_OK);

    // Verify hash lengths match selected algorithm during enrollment
    EXPECT_HR(h.iface->CreateEnrollment(&h.pipe), S_OK);
    SPFP_WBF_BIR_PACKET pkt{};
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_ENROLL, GF_SUCCESS, 0, 777, 0);
    WINBIO_REJECT_DETAIL rej = 0;
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt), WINBIO_PURPOSE_ENROLL, &rej), S_OK);
    EXPECT_HR(h.iface->UpdateEnrollment(&h.pipe, &rej), S_OK);

    PUCHAR hashSha1 = nullptr;
    SIZE_T hashSha1Len = 0;
    EXPECT_HR(h.iface->GetEnrollmentHash(&h.pipe, &hashSha1, &hashSha1Len), S_OK);
    EXPECT(hashSha1 != nullptr && hashSha1Len == 20U);
    static const UCHAR kExpectedSha1[20] = {
        0xA2, 0x9A, 0x69, 0xEC, 0xF5, 0xB1, 0xCF, 0x59, 0x0F, 0x7B,
        0x50, 0x4C, 0x8D, 0xCF, 0x78, 0x0E, 0x75, 0x52, 0xE9, 0xBC
    };
    EXPECT(memcmp(hashSha1, kExpectedSha1, sizeof(kExpectedSha1)) == 0);

    // Switch back to SHA-256 and verify exact 32-byte NIST SHA-256 digest
    EXPECT_HR(h.iface->SetHashAlgorithm(&h.pipe, sizeof(sha256Oid), sha256Oid), S_OK);
    PUCHAR hashSha256 = nullptr;
    SIZE_T hashSha256Len = 0;
    EXPECT_HR(h.iface->GetEnrollmentHash(&h.pipe, &hashSha256, &hashSha256Len), S_OK);
    EXPECT(hashSha256 != nullptr && hashSha256Len == 32U);
    static const UCHAR kExpectedSha256[32] = {
        0x0F, 0x28, 0xF0, 0x4D, 0x61, 0x90, 0x83, 0x4F, 0xBA, 0xFD, 0xAF, 0x93, 0xF0, 0x30, 0x86, 0x4F,
        0xE6, 0xBE, 0x44, 0x03, 0xDC, 0x83, 0x30, 0x99, 0x7F, 0x13, 0x4A, 0x96, 0xCB, 0xD6, 0x11, 0x8B
    };
    EXPECT(memcmp(hashSha256, kExpectedSha256, sizeof(kExpectedSha256)) == 0);

    // ClearContext must preserve selected hash algorithm (SHA-256)
    EXPECT_HR(h.iface->ClearContext(&h.pipe), S_OK);
    EXPECT(h.ioctl.enrollDiscards == 1U); // uncommitted enrollment discarded!
    EXPECT(h.pipe.EngineContext->hashAlg == SpfpHashAlg::Sha256);
}

void TestFull20SampleEnrollmentWithBadCaptureRecovery() {
    TestHarness h;
    EXPECT(h.Init());

    WINBIO_EXTENDED_ENROLLMENT_PARAMETERS params{};
    params.Size      = sizeof(params);
    params.SubFactor = WINBIO_ANSI_381_POS_RH_THUMB;
    EXPECT_HR(h.iface->SetEnrollmentParameters(&h.pipe, &params), S_OK);

    // Extended status before enrollment -> S_OK with TemplateStatus = WINBIO_E_INVALID_OPERATION
    WINBIO_EXTENDED_ENROLLMENT_STATUS extSt{};
    EXPECT_HR(h.iface->QueryExtendedEnrollmentStatus(&h.pipe, &extSt, sizeof(extSt)), S_OK);
    EXPECT(extSt.TemplateStatus == WINBIO_E_INVALID_OPERATION);

    EXPECT_HR(h.iface->CreateEnrollment(&h.pipe), S_OK);
    EXPECT(h.ioctl.enrollBegins == 1U);

    // Duplicate CreateEnrollment while already enrolling -> WINBIO_E_ENROLLMENT_IN_PROGRESS
    EXPECT_HR(h.iface->CreateEnrollment(&h.pipe), WINBIO_E_ENROLLMENT_IN_PROGRESS);

    WINBIO_REJECT_DETAIL rej = 0;
    EXPECT_HR(h.iface->GetEnrollmentStatus(&h.pipe, &rej), WINBIO_I_MORE_DATA);

    // GetEnrollmentHash before ready must fail
    PUCHAR hval = nullptr;
    SIZE_T hlen = 0;
    EXPECT_HR(h.iface->GetEnrollmentHash(&h.pipe, &hval, &hlen), WINBIO_E_INVALID_OPERATION);

    const uint32_t enrollFid = 0x10042U;
    for (uint32_t touch = 1; touch <= 20; ++touch) {
        // Inject bad captures on touches 5, 10, 15, 19 to test all 4 quality error codes
        if (touch == 5 || touch == 10 || touch == 15 || touch == 19) {
            const int32_t badErr = (touch == 5)  ? GF_ERROR_ACQUIRED_PARTIAL :
                                   (touch == 10) ? GF_ERROR_ACQUIRED_IMAGER_DIRTY :
                                   (touch == 15) ? GF_ERROR_DUPLICATE_AREA :
                                                   GF_ERROR_INVALID_FINGER_PRESS;
            const WINBIO_REJECT_DETAIL expectedRej =
                (touch == 5)  ? WINBIO_FP_TOO_SHORT :
                (touch == 10) ? WINBIO_FP_POOR_QUALITY :
                (touch == 15) ? WINBIO_FP_TOO_SKEWED :
                                WINBIO_FP_TOO_FAST;

            SPFP_WBF_BIR_PACKET badPkt{};
            spfp_wbf_init_bir_packet(&badPkt, WINBIO_PURPOSE_ENROLL_FOR_IDENTIFICATION, badErr, 0, 0, 0);
            rej = 0;
            EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &badPkt.bir, sizeof(badPkt),
                                                WINBIO_PURPOSE_ENROLL_FOR_IDENTIFICATION, &rej),
                      WINBIO_E_BAD_CAPTURE);
            EXPECT(rej == expectedRej);

            // Progress must NOT be lost after a bad capture!
            EXPECT_HR(h.iface->GetEnrollmentStatus(&h.pipe, &rej), WINBIO_I_MORE_DATA);
            EXPECT(rej == expectedRej);
        }

        const uint32_t rem = 20U - touch;
        SPFP_WBF_BIR_PACKET pkt{};
        spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_ENROLL_FOR_IDENTIFICATION, GF_SUCCESS, 0, enrollFid, rem);

        // Place packet at an unaligned offset (+4) just like WINBIO_CAPTURE_DATA.CaptureData.Data!
        std::vector<uint8_t> unaligned(sizeof(pkt) + 4U);
        memcpy(unaligned.data() + 4U, &pkt, sizeof(pkt));

        rej = 99;
        EXPECT_HR(h.iface->AcceptSampleData(
                      &h.pipe,
                      reinterpret_cast<PWINBIO_BIR>(unaligned.data() + 4U),
                      sizeof(pkt),
                      WINBIO_PURPOSE_ENROLL_FOR_IDENTIFICATION,
                      &rej),
                  S_OK);
        EXPECT(rej == 0U);

        const HRESULT expectedUpd = (rem == 0U) ? S_OK : WINBIO_I_MORE_DATA;
        EXPECT_HR(h.iface->UpdateEnrollment(&h.pipe, &rej), expectedUpd);

        EXPECT_HR(h.iface->QueryExtendedEnrollmentStatus(&h.pipe, &extSt, sizeof(extSt)), S_OK);
        EXPECT(extSt.TemplateStatus == expectedUpd);
        EXPECT(extSt.PercentComplete == (touch * 100U) / 20U);
        EXPECT(extSt.Specific.Fingerprint.GeneralSamples == rem);
    }

    // Ready to check duplicate, hash, and commit!
    EXPECT_HR(h.iface->GetEnrollmentStatus(&h.pipe, &rej), S_OK);

    WINBIO_IDENTITY dupId{};
    WINBIO_BIOMETRIC_SUBTYPE dupSub = 0;
    BOOLEAN isDup = TRUE;
    EXPECT_HR(h.iface->CheckForDuplicate(&h.pipe, &dupId, &dupSub, &isDup), S_OK);
    EXPECT(isDup == FALSE);
    EXPECT(!h.storage.sawBadWildcard);

    EXPECT_HR(h.iface->GetEnrollmentHash(&h.pipe, &hval, &hlen), S_OK);
    EXPECT(hval != nullptr && hlen == 32U);
    std::vector<UCHAR> enrollHash(hval, hval + hlen);

    WINBIO_IDENTITY user = MakeSidIdentity(0x42);
    UCHAR payloadBytes[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    EXPECT_HR(h.iface->CommitEnrollment(&h.pipe, &user, WINBIO_ANSI_381_POS_RH_THUMB,
                                        payloadBytes, sizeof(payloadBytes)),
              S_OK);
    EXPECT(h.ioctl.enrollCommits == 1U);
    EXPECT(h.storage.records.size() == 1U);
    EXPECT(h.ioctl.taFingers.size() == 1U);
    EXPECT(h.ioctl.taFingers[0].fid == enrollFid);

    // Enrollment cleared after commit
    EXPECT_HR(h.iface->GetEnrollmentStatus(&h.pipe, &rej), WINBIO_E_INVALID_OPERATION);

    // Immediately verify IdentifyFeatureSet matches the newly enrolled finger + hash + payload!
    SPFP_WBF_BIR_PACKET authPkt{};
    spfp_wbf_init_bir_packet(&authPkt, WINBIO_PURPOSE_IDENTIFY, GF_SUCCESS, 0, enrollFid, 0);
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &authPkt.bir, sizeof(authPkt), WINBIO_PURPOSE_IDENTIFY, &rej), S_OK);

    WINBIO_IDENTITY outId{};
    WINBIO_BIOMETRIC_SUBTYPE outSub = 0;
    PUCHAR outPayload = nullptr;
    SIZE_T outPayloadSize = 0;
    PUCHAR outHash = nullptr;
    SIZE_T outHashSize = 0;
    EXPECT_HR(h.iface->IdentifyFeatureSet(&h.pipe, &outId, &outSub,
                                          &outPayload, &outPayloadSize,
                                          &outHash, &outHashSize, &rej),
              S_OK);
    EXPECT(IdentitiesEqual(outId, user));
    EXPECT(outSub == WINBIO_ANSI_381_POS_RH_THUMB);
    EXPECT(outPayload != nullptr && outPayloadSize == sizeof(payloadBytes));
    EXPECT(memcmp(outPayload, payloadBytes, sizeof(payloadBytes)) == 0);
    EXPECT(outHash != nullptr && outHashSize == 32U);
    EXPECT(memcmp(outHash, enrollHash.data(), 32U) == 0);
}

void TestOrphanTaCleanupAndDbErrorSafetyGuard() {
    // Case 1: Healthy DB with fid=100; TA has fid=100, 200, 300 -> must remove 200 and 300 ONLY!
    {
        TestHarness h;
        EXPECT(h.Init());
        WINBIO_IDENTITY u = MakeSidIdentity(1);
        SeedStorageFinger(h.storage, u, WINBIO_ANSI_381_POS_RH_INDEX_FINGER, 0, 100);
        h.ioctl.taFingers = { {0, 100}, {0, 200}, {0, 300} };

        EXPECT_HR(h.iface->CreateEnrollment(&h.pipe), S_OK);
        EXPECT(!h.storage.sawBadWildcard);
        EXPECT(h.ioctl.removedFingers.size() == 2U);
        EXPECT(h.ioctl.removedFingers[0].fid == 200U);
        EXPECT(h.ioctl.removedFingers[1].fid == 300U);
        EXPECT(h.ioctl.taFingers.size() == 1U);
        EXPECT(h.ioctl.taFingers[0].fid == 100U);
        EXPECT_HR(h.iface->DiscardEnrollment(&h.pipe), S_OK);
    }

    // Case 2: Confirmed empty DB (WINBIO_E_DATABASE_NO_RESULTS) -> must remove ALL TA orphans!
    {
        TestHarness h;
        EXPECT(h.Init());
        h.ioctl.taFingers = { {0, 11}, {0, 22} };

        EXPECT_HR(h.iface->CreateEnrollment(&h.pipe), S_OK);
        EXPECT(h.ioctl.removedFingers.size() == 2U);
        EXPECT(h.ioctl.taFingers.empty());
        EXPECT_HR(h.iface->DiscardEnrollment(&h.pipe), S_OK);
    }

    // Case 3: DB returns error (WINBIO_E_DATABASE_LOCKED) -> MUST NOT delete ANY TA templates!
    {
        TestHarness h;
        EXPECT(h.Init());
        h.ioctl.taFingers      = { {0, 55}, {0, 66} };
        h.storage.forceQueryHr = WINBIO_E_DATABASE_LOCKED;

        EXPECT_HR(h.iface->CreateEnrollment(&h.pipe), S_OK);
        EXPECT(h.ioctl.removedFingers.empty());
        EXPECT(h.ioctl.taFingers.size() == 2U);
        EXPECT_HR(h.iface->DiscardEnrollment(&h.pipe), S_OK);
    }

    // Case 4: DB fails mid-iteration -> MUST NOT delete ANY TA templates!
    {
        TestHarness h;
        EXPECT(h.Init());
        WINBIO_IDENTITY u = MakeSidIdentity(2);
        SeedStorageFinger(h.storage, u, WINBIO_ANSI_381_POS_RH_THUMB, 0, 55);
        SeedStorageFinger(h.storage, u, WINBIO_ANSI_381_POS_LH_THUMB, 0, 66);
        h.ioctl.taFingers        = { {0, 55}, {0, 66}, {0, 77} };
        h.storage.failAfterReads = 1;
        h.storage.forceMidIterHr = WINBIO_E_DATABASE_READ_ERROR;

        EXPECT_HR(h.iface->CreateEnrollment(&h.pipe), S_OK);
        EXPECT(h.ioctl.removedFingers.empty());
        EXPECT(h.ioctl.taFingers.size() == 3U);
        EXPECT_HR(h.iface->DiscardEnrollment(&h.pipe), S_OK);
    }
}

void TestVerifyAndIdentifyMatchAndNoMatch() {
    TestHarness h;
    EXPECT(h.Init());

    WINBIO_IDENTITY alice = MakeSidIdentity(0xA1);
    WINBIO_IDENTITY bob   = MakeSidIdentity(0xB2);
    SeedStorageFinger(h.storage, alice, WINBIO_ANSI_381_POS_RH_INDEX_FINGER, 0, 501);
    SeedStorageFinger(h.storage, bob,   WINBIO_ANSI_381_POS_LH_THUMB,        0, 502);

    WINBIO_REJECT_DETAIL rej = 0;
    BOOLEAN match = FALSE;
    PUCHAR payload = nullptr; SIZE_T payloadSize = 0;
    PUCHAR hash = nullptr;    SIZE_T hashSize = 0;

    // 1. VerifyFeatureSet: exact match for Alice
    SPFP_WBF_BIR_PACKET pkt{};
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_VERIFY, GF_SUCCESS, 0, 501, 0);
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt), WINBIO_PURPOSE_VERIFY, &rej), S_OK);
    EXPECT_HR(h.iface->VerifyFeatureSet(&h.pipe, &alice, WINBIO_ANSI_381_POS_RH_INDEX_FINGER,
                                        &match, &payload, &payloadSize, &hash, &hashSize, &rej),
              S_OK);
    EXPECT(match == TRUE);
    EXPECT(payload == nullptr && payloadSize == 0U);
    EXPECT(hash != nullptr && hashSize == 32U);

    // 2. VerifyFeatureSet: same sample (Alice's fid 501) verified against Bob -> WINBIO_E_NO_MATCH + Match=FALSE
    EXPECT_HR(h.iface->VerifyFeatureSet(&h.pipe, &bob, WINBIO_SUBTYPE_ANY,
                                        &match, &payload, &payloadSize, &hash, &hashSize, &rej),
              WINBIO_E_NO_MATCH);
    EXPECT(match == FALSE);
    EXPECT(hash == nullptr && hashSize == 0U);

    // 3. VerifyFeatureSet & IdentifyFeatureSet with GF_ERROR_NOT_MATCH (1008)
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_VERIFY, GF_ERROR_NOT_MATCH, 0, 0, 0);
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt), WINBIO_PURPOSE_VERIFY, &rej), S_OK);
    EXPECT_HR(h.iface->VerifyFeatureSet(&h.pipe, &alice, WINBIO_SUBTYPE_ANY,
                                        &match, &payload, &payloadSize, &hash, &hashSize, &rej),
              WINBIO_E_NO_MATCH);
    EXPECT(match == FALSE);

    WINBIO_IDENTITY foundId{};
    WINBIO_BIOMETRIC_SUBTYPE foundSub = 0;
    EXPECT_HR(h.iface->IdentifyFeatureSet(&h.pipe, &foundId, &foundSub,
                                          &payload, &payloadSize, &hash, &hashSize, &rej),
              WINBIO_E_UNKNOWN_ID);

    // 4. GF_ERROR_COMPARE_FAIL (1141) -> AcceptSampleData returns S_OK, Identify returns WINBIO_E_UNKNOWN_ID
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_IDENTIFY, 1141, 0, 999, 0);
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt), WINBIO_PURPOSE_IDENTIFY, &rej), S_OK);
    EXPECT_HR(h.iface->IdentifyFeatureSet(&h.pipe, &foundId, &foundSub,
                                          &payload, &payloadSize, &hash, &hashSize, &rej),
              WINBIO_E_UNKNOWN_ID);

    // 5. gf_err=0 && fid=0 -> AcceptSampleData returns S_OK, Identify returns WINBIO_E_UNKNOWN_ID
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_IDENTIFY, GF_SUCCESS, 0, 0, 0);
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt), WINBIO_PURPOSE_IDENTIFY, &rej), S_OK);
    EXPECT_HR(h.iface->IdentifyFeatureSet(&h.pipe, &foundId, &foundSub,
                                          &payload, &payloadSize, &hash, &hashSize, &rej),
              WINBIO_E_UNKNOWN_ID);

    // 6. TA returns fid=999 not in storage -> Identify returns WINBIO_E_UNKNOWN_ID
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_IDENTIFY, GF_SUCCESS, 0, 999, 0);
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt), WINBIO_PURPOSE_IDENTIFY, &rej), S_OK);
    EXPECT_HR(h.iface->IdentifyFeatureSet(&h.pipe, &foundId, &foundSub,
                                          &payload, &payloadSize, &hash, &hashSize, &rej),
              WINBIO_E_UNKNOWN_ID);

    // 7. Identify Bob (fid=502) succeeds
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_IDENTIFY, GF_SUCCESS, 0, 502, 0);
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt), WINBIO_PURPOSE_IDENTIFY, &rej), S_OK);
    EXPECT_HR(h.iface->IdentifyFeatureSet(&h.pipe, &foundId, &foundSub,
                                          &payload, &payloadSize, &hash, &hashSize, &rej),
              S_OK);
    EXPECT(IdentitiesEqual(foundId, bob));
    EXPECT(foundSub == WINBIO_ANSI_381_POS_LH_THUMB);

    // 8. Auth with unknown non-zero gf_err (e.g., 1085 TOO_UNDER_SATURATED) -> WINBIO_E_BAD_CAPTURE
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_IDENTIFY, GF_ERROR_TOO_UNDER_SATURATED, 0, 0, 0);
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt), WINBIO_PURPOSE_IDENTIFY, &rej),
              WINBIO_E_BAD_CAPTURE);
    EXPECT(rej == WINBIO_FP_POOR_QUALITY);
}

void TestDuplicateHandlingAndCommitRollback() {
    TestHarness h;
    EXPECT(h.Init());

    WINBIO_IDENTITY alice = MakeSidIdentity(0x11);
    SeedStorageFinger(h.storage, alice, WINBIO_ANSI_381_POS_RH_MIDDLE_FINGER, 0, 303);
    h.ioctl.taFingers = { {0, 303} };

    // Case 1: TA reports GF_ERROR_DUPLICATE_FINGER (1015) during enrollment
    EXPECT_HR(h.iface->CreateEnrollment(&h.pipe), S_OK);
    SPFP_WBF_BIR_PACKET pkt{};
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_ENROLL, GF_ERROR_DUPLICATE_FINGER, 0, 303, 19);
    WINBIO_REJECT_DETAIL rej = 0;
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt), WINBIO_PURPOSE_ENROLL, &rej), S_OK);
    EXPECT_HR(h.iface->UpdateEnrollment(&h.pipe, &rej), WINBIO_E_DUPLICATE_ENROLLMENT);

    WINBIO_IDENTITY dupId{};
    WINBIO_BIOMETRIC_SUBTYPE dupSub = 0;
    BOOLEAN isDup = FALSE;
    EXPECT_HR(h.iface->CheckForDuplicate(&h.pipe, &dupId, &dupSub, &isDup), S_OK);
    EXPECT(isDup == TRUE);
    EXPECT(IdentitiesEqual(dupId, alice));
    EXPECT(dupSub == WINBIO_ANSI_381_POS_RH_MIDDLE_FINGER);
    EXPECT_HR(h.iface->DiscardEnrollment(&h.pipe), S_OK);

    // Case 2: Storage already contains enrollFid -> CheckForDuplicate catches it even without gf_err=1015
    EXPECT_HR(h.iface->CreateEnrollment(&h.pipe), S_OK);
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_ENROLL, GF_SUCCESS, 0, 303, 0);
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt), WINBIO_PURPOSE_ENROLL, &rej), S_OK);
    EXPECT_HR(h.iface->UpdateEnrollment(&h.pipe, &rej), S_OK);
    isDup = FALSE;
    EXPECT_HR(h.iface->CheckForDuplicate(&h.pipe, &dupId, &dupSub, &isDup), S_OK);
    EXPECT(isDup == TRUE);
    EXPECT(IdentitiesEqual(dupId, alice));
    EXPECT(dupSub == WINBIO_ANSI_381_POS_RH_MIDDLE_FINGER);
    EXPECT_HR(h.iface->DiscardEnrollment(&h.pipe), S_OK);

    // Case 3: CommitEnrollment AddRecord failure triggers TA rollback (IOCTL_SPFP_WBF_REMOVE_FINGER)
    EXPECT_HR(h.iface->CreateEnrollment(&h.pipe), S_OK);
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_ENROLL, GF_SUCCESS, 0, 404, 0);
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt), WINBIO_PURPOSE_ENROLL, &rej), S_OK);
    EXPECT_HR(h.iface->UpdateEnrollment(&h.pipe, &rej), S_OK);

    h.storage.forceAddRecordHr = WINBIO_E_DATABASE_WRITE_ERROR;
    WINBIO_IDENTITY bob = MakeSidIdentity(0x22);
    EXPECT_HR(h.iface->CommitEnrollment(&h.pipe, &bob, WINBIO_ANSI_381_POS_LH_INDEX_FINGER, nullptr, 0),
              WINBIO_E_DATABASE_WRITE_ERROR);
    EXPECT(h.ioctl.removedFingers.size() == 1U);
    EXPECT(h.ioctl.removedFingers[0].fid == 404U);
    // TA should no longer contain 404 after rollback!
    for (const auto& f : h.ioctl.taFingers) {
        EXPECT(f.fid != 404U);
    }
    EXPECT_HR(h.iface->DiscardEnrollment(&h.pipe), S_OK);
}

void TestMalformedBirBoundsAndHandleFallback() {
    // Verify EngineHandle == INVALID_HANDLE_VALUE falls back to SensorHandle
    {
        TestHarness h;
        const HANDLE sensorH = reinterpret_cast<HANDLE>(0xCAFEBABEULL);
        EXPECT(h.Init(INVALID_HANDLE_VALUE, sensorH));
        EXPECT_HR(h.iface->CreateEnrollment(&h.pipe), S_OK);
        EXPECT(h.ioctl.lastHandle == sensorH);
        EXPECT_HR(h.iface->NotifyPowerChange(&h.pipe, PBT_APMSUSPEND), S_OK);
        EXPECT(h.ioctl.enrollDiscards == 1U);
    }

    // Malformed BIR tests (all must fail safely with zero ASan violations!)
    TestHarness h;
    EXPECT(h.Init());
    WINBIO_REJECT_DETAIL rej = 0;

    // 1. SampleSize < sizeof(WINBIO_BIR)
    uint8_t tiny[8]{};
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, reinterpret_cast<PWINBIO_BIR>(tiny), sizeof(tiny),
                                        WINBIO_PURPOSE_IDENTIFY, &rej),
              E_INVALIDARG);

    // 2. Integer overflow: Offset = 0xFFFFFFF0, Size = 0x20
    WINBIO_BIR badBir{};
    badBir.StandardDataBlock.Offset = 0xFFFFFFF0U;
    badBir.StandardDataBlock.Size   = 0x20U;
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &badBir, sizeof(badBir),
                                        WINBIO_PURPOSE_IDENTIFY, &rej),
              WINBIO_E_BAD_CAPTURE);
    EXPECT(rej == WINBIO_FP_POOR_QUALITY);

    // 3. Offset inside WINBIO_BIR header itself (overlapping)
    SPFP_WBF_BIR_PACKET pkt{};
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_IDENTIFY, GF_SUCCESS, 0, 1, 0);
    pkt.bir.StandardDataBlock.Offset = 4U;
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt),
                                        WINBIO_PURPOSE_IDENTIFY, &rej),
              WINBIO_E_BAD_CAPTURE);

    // 4. StandardDataBlock.Size < sizeof(SPFP_WBF_SAMPLE_PAYLOAD)
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_IDENTIFY, GF_SUCCESS, 0, 1, 0);
    pkt.bir.StandardDataBlock.Size = sizeof(SPFP_WBF_SAMPLE_PAYLOAD) - 1U;
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt),
                                        WINBIO_PURPOSE_IDENTIFY, &rej),
              WINBIO_E_BAD_CAPTURE);

    // 5. StandardDataBlock extends past SampleSize by 1 byte
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_IDENTIFY, GF_SUCCESS, 0, 1, 0);
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt) - 1U,
                                        WINBIO_PURPOSE_IDENTIFY, &rej),
              WINBIO_E_BAD_CAPTURE);

    // 6. Bad HeaderBlock offset
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_IDENTIFY, GF_SUCCESS, 0, 1, 0);
    pkt.bir.HeaderBlock.Offset = 0x100000U;
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt),
                                        WINBIO_PURPOSE_IDENTIFY, &rej),
              WINBIO_E_BAD_CAPTURE);

    // 7. Bad magic / version
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_IDENTIFY, GF_SUCCESS, 0, 1, 0);
    pkt.sample.magic = 0x12345678U;
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt),
                                        WINBIO_PURPOSE_IDENTIFY, &rej),
              WINBIO_E_BAD_CAPTURE);

    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_IDENTIFY, GF_SUCCESS, 0, 1, 0);
    pkt.sample.version = 99U;
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt),
                                        WINBIO_PURPOSE_IDENTIFY, &rej),
              WINBIO_E_BAD_CAPTURE);

    // 8. Unsupported purpose
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_AUDIT, GF_SUCCESS, 0, 1, 0);
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt),
                                        WINBIO_PURPOSE_AUDIT, &rej),
              WINBIO_E_UNSUPPORTED_PURPOSE);
}

void TestTaErrorsMappedCleanly() {
    TestHarness h;
    EXPECT(h.Init());

    // GF_ERROR_REACH_FINGERS_UPLIMIT -> WINBIO_E_DATABASE_FULL
    h.ioctl.beginGfErr = GF_ERROR_REACH_FINGERS_UPLIMIT;
    EXPECT_HR(h.iface->CreateEnrollment(&h.pipe), WINBIO_E_DATABASE_FULL);

    // Negative NTSTATUS in CMD_OUT -> WINBIO_E_DEVICE_FAILURE
    h.ioctl.beginGfErr    = 0;
    h.ioctl.beginNtstatus = static_cast<int32_t>(0xC0000185UL); // STATUS_IO_DEVICE_ERROR
    EXPECT_HR(h.iface->CreateEnrollment(&h.pipe), WINBIO_E_DEVICE_FAILURE);
}

void TestDoubleUpdateAndMultiRecordAndNullGuards() {
    TestHarness h;
    EXPECT(h.Init());

    // Null & detached guards
    WINBIO_PIPELINE detached{};
    WINBIO_REJECT_DETAIL rej = 0;
    EXPECT_HR(h.iface->Attach(nullptr), E_POINTER);
    EXPECT_HR(h.iface->Detach(nullptr), E_POINTER);
    EXPECT_HR(h.iface->ClearContext(&detached), WINBIO_E_INVALID_DEVICE_STATE);
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, nullptr, 64, WINBIO_PURPOSE_VERIFY, &rej), E_POINTER);

    // AcceptSampleData(ENROLL) without CreateEnrollment must not allow UpdateEnrollment
    SPFP_WBF_BIR_PACKET pkt{};
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_ENROLL, GF_SUCCESS, 0, 888, 0);
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt), WINBIO_PURPOSE_ENROLL, &rej), S_OK);
    EXPECT_HR(h.iface->UpdateEnrollment(&h.pipe, &rej), WINBIO_E_INVALID_OPERATION);

    // Calling UpdateEnrollment twice on a single captured touch fails on the second call
    EXPECT_HR(h.iface->CreateEnrollment(&h.pipe), S_OK);
    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_ENROLL, GF_SUCCESS, 0, 888, 19);
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt), WINBIO_PURPOSE_ENROLL, &rej), S_OK);
    EXPECT_HR(h.iface->UpdateEnrollment(&h.pipe, &rej), WINBIO_I_MORE_DATA);
    EXPECT_HR(h.iface->UpdateEnrollment(&h.pipe, &rej), WINBIO_E_NO_CAPTURE_DATA);
    EXPECT_HR(h.iface->DiscardEnrollment(&h.pipe), S_OK);

    // Multi-record storage with corrupted/foreign template blob skipped cleanly
    WINBIO_IDENTITY alice = MakeSidIdentity(0x55);
    MockStorageRecord junk{};
    junk.identity  = alice;
    junk.subFactor = WINBIO_ANSI_381_POS_RH_LITTLE_FINGER;
    junk.templateBlob = { 1, 2, 3, 4 }; // wrong size / magic
    h.storage.records.push_back(std::move(junk));
    SeedStorageFinger(h.storage, alice, WINBIO_ANSI_381_POS_RH_THUMB, 0, 901);
    SeedStorageFinger(h.storage, alice, WINBIO_ANSI_381_POS_RH_INDEX_FINGER, 0, 902, { 0xAA, 0xBB });

    spfp_wbf_init_bir_packet(&pkt, WINBIO_PURPOSE_VERIFY, GF_SUCCESS, 0, 902, 0);
    EXPECT_HR(h.iface->AcceptSampleData(&h.pipe, &pkt.bir, sizeof(pkt), WINBIO_PURPOSE_VERIFY, &rej), S_OK);

    BOOLEAN match = FALSE;
    PUCHAR payload = nullptr; SIZE_T payloadSize = 0;
    PUCHAR hash = nullptr;    SIZE_T hashSize = 0;
    EXPECT_HR(h.iface->VerifyFeatureSet(&h.pipe, &alice, WINBIO_SUBTYPE_ANY,
                                        &match, &payload, &payloadSize, &hash, &hashSize, &rej),
              S_OK);
    EXPECT(match == TRUE);
    EXPECT(payload != nullptr && payloadSize == 2U && payload[0] == 0xAA && payload[1] == 0xBB);
    EXPECT(hash != nullptr && hashSize == 32U);
}

} // namespace

int main() {
    RUN_TEST(TestInterfaceTableAndMetadata);
    RUN_TEST(TestHashAlgorithmsAndDigests);
    RUN_TEST(TestFull20SampleEnrollmentWithBadCaptureRecovery);
    RUN_TEST(TestOrphanTaCleanupAndDbErrorSafetyGuard);
    RUN_TEST(TestVerifyAndIdentifyMatchAndNoMatch);
    RUN_TEST(TestDuplicateHandlingAndCommitRollback);
    RUN_TEST(TestMalformedBirBoundsAndHandleFallback);
    RUN_TEST(TestTaErrorsMappedCleanly);
    RUN_TEST(TestDoubleUpdateAndMultiRecordAndNullGuards);

    printf("\nSUMMARY: %d passed, %d failed\n", g_TestsPassed, g_TestsFailed);
    return (g_TestsFailed == 0) ? 0 : 1;
}
