// SPDX-License-Identifier: MIT

#ifndef SPFP_HOST_TEST
#include <ntddk.h>
#include <wdf.h>
#include <wdmsec.h>
#include <initguid.h>
#include <stdint.h>
#include <string.h>

typedef LONG HRESULT;
typedef int BOOL;
struct RECT { LONG left, top, right, bottom; };
struct POINT { LONG x, y; };
#define SECURITY_MAX_SID_SIZE 68
typedef ULONG DWORD;
typedef UCHAR BYTE;
typedef USHORT WORD;
#define S_OK ((HRESULT)0)
#define E_FAIL ((HRESULT)0x80004005L)
#endif
// WDK 28000 names for the locked ABI field masks.
#define WINBIO_BIR_FIELD_SUBTYPE WINBIO_BIR_FIELD_BIOMETRIC_SUBTYPE
#define WINBIO_BIR_FIELD_PURPOSE WINBIO_BIR_FIELD_BIOMETRIC_PURPOSE
#define WINBIO_BIR_FIELD_DATA_QUALITY WINBIO_BIR_FIELD_QUALITY
#include "../common/spacewar_wbf_abi.h"
#include <winbio_err.h>

constexpr ULONG CaptureBytes = offsetof(WINBIO_CAPTURE_DATA, CaptureData.Data) + sizeof(SPFP_WBF_BIR_PACKET);
enum class Probe { Short, Size, Full };
static Probe CheckSize(size_t n, ULONG need, void* buffer, size_t& info) {
    info = 0;
    if (n >= need) return Probe::Full;
    if (n >= sizeof(ULONG)) {
        memcpy(buffer, &need, sizeof(need));
        info = sizeof(need);
        if (n == sizeof(need)) return Probe::Size;
    }
    return Probe::Short;
}

static void FillCapture(WINBIO_CAPTURE_DATA* data, WINBIO_BIR_PURPOSE purpose,
                        int err, bool captureFailed, ULONG gid, ULONG fid, ULONG remaining) {
    memset(data, 0, CaptureBytes);
    data->PayloadSize = CaptureBytes;
    data->SensorStatus = captureFailed ? WINBIO_SENSOR_REJECT : WINBIO_SENSOR_ACCEPT;
    data->WinBioHresult = captureFailed ? WINBIO_E_BAD_CAPTURE : S_OK;
    if (captureFailed) data->RejectDetail = spfp_wbf_gf_err_to_reject_detail(err);
    SPFP_WBF_BIR_PACKET packet{};
    spfp_wbf_init_bir_packet(&packet, purpose, err, gid, fid, remaining);
    data->CaptureData.Size = sizeof(packet);
    // Data starts at +20 and does not guarantee natural alignment for LARGE_INTEGER.
    memcpy(data->CaptureData.Data, &packet, sizeof(packet));
}

#ifndef SPFP_HOST_TEST
// Transport from SpacewarFpBridge 1.0.0.9, without its public diagnostic IOCTLs.
#include "../common/gf_wire.h"
#include "../common/qctree_abi.h"
#include "../common/tlmm_fp.h"
#include "../common/spacewar_fp_ioctl.h"
#include "../src/qsee_fs_listeners.hxx"
static constexpr uint32_t kCmdBufAllocSize   = 0x20000U; // 128 KiB (< 4 GiB SMB)
static constexpr uint32_t kOuterReqOffset    = 0x0000U;  // 64 B (page 0)
static constexpr uint32_t kOuterRspOffset    = 0x0040U;  // 64 B (page 0)
static constexpr uint32_t kInnerBufOffset    = 0x1000U;  // Separate 4 KiB-aligned page (qsee_register_shared_buffer rejects overlap with req/rsp page!)
static constexpr uint32_t kMaxMbnFileSize    = 20U * 1024U * 1024U;
static constexpr uint32_t kMinMbnFileSize    = 4096U;
static constexpr ULONG    kPoolTag           = 'pFpS';

struct DEVICE_CONTEXT {
    WDFDEVICE Control;
    WDFQUEUE CaptureQueue, FodWaitQueue;
    WDFREQUEST Pending;
    WINBIO_BIR_PURPOSE CapturePurpose;
    SPFP_FOD_STATE FodState;
    BOOLEAN TaInitialized, BaseReady;
    SPFP_TA_SEND_IN Tx;
    SPFP_TA_SEND_OUT Rx;
    WDFDEVICE        Device;
    WDFWAITLOCK      OpLock;

    // 3 individual 4 KiB TLMM mappings (never maps GPIO 56..59 or SPI14!)
    volatile ULONG*  GpioPowerPage; // 0x0F102000
    volatile ULONG*  GpioIrqPage;   // 0x0F122000
    volatile ULONG*  GpioResetPage; // 0x0F13D000
    BOOLEAN          TlmmMapped;

    // Live QcTrEE TrEE targets
    WDFIOTARGET      PassThroughTarget;
    WDFIOTARGET      MemShareTarget;
    BOOLEAN          PassThroughOpen;
    BOOLEAN          MemShareOpen;

    // Persistent 128 KiB < 4 GiB SMB command buffer
    PVOID            CmdBufVa;
    uint64_t         CmdBufPa;
    uint32_t         CmdBufSize;
    uint32_t         CmdBufCookie;
    BOOLEAN          CmdBufAllocated;

    // Self-contained QSEE FS (0x0A) and GPFS/FTS (0x7000) listener buffers (< 4 GiB SMB)
    PVOID            Fs0aVa;
    uint64_t         Fs0aPa;
    uint32_t         Fs0aCookie;
    BOOLEAN          OwnsFs0a;

    PVOID            Gpfs7000Va;
    uint64_t         Gpfs7000Pa;
    uint32_t         Gpfs7000Cookie;
    BOOLEAN          OwnsGpfs7000;

    BOOLEAN          FsListenersReady;
    SPFP_FS_STATE    Fs;

    // Loaded TA tracking
    uint32_t         CachedAppId;
    BOOLEAN          OwnsCachedApp;
    uint32_t         SeqNum;
    NTSTATUS         LastStatus;
};

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(DEVICE_CONTEXT, GetDeviceContext)

static uint64_t GetTimestampMs() {
    LARGE_INTEGER t{};
    KeQuerySystemTimePrecise(&t);
    return static_cast<uint64_t>(t.QuadPart) / 10000ULL;
}
static void SleepMs(uint32_t ms) {
    if (ms == 0U) {
        return;
    }
    LARGE_INTEGER interval{};
    interval.QuadPart = -10000LL * static_cast<LONGLONG>(ms);
    KeDelayExecutionThread(KernelMode, FALSE, &interval);
}

// ============================================================================
// TLMM GPIO Helpers (Strictly limited to GPIO 2, 34, 61)
// ============================================================================

static NTSTATUS MapSingleTlmmPin(uint32_t pin, volatile ULONG** outPage) {
    *outPage = nullptr;
    if (!spfp_gpio_is_allowed(pin)) {
        return STATUS_ACCESS_DENIED;
    }
    const uint64_t paVal = spfp_gpio_phys_addr(pin);
    if (paVal == 0ULL) {
        return STATUS_INVALID_PARAMETER;
    }
    PHYSICAL_ADDRESS pa{};
    pa.QuadPart = static_cast<LONGLONG>(paVal);
    PVOID mapped = MmMapIoSpace(pa, SPFP_TLMM_PIN_PAGE_SIZE, MmNonCached);
    if (!mapped) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    *outPage = static_cast<volatile ULONG*>(mapped);
    return STATUS_SUCCESS;
}

static void UnmapTlmmPages(DEVICE_CONTEXT* ctx) {
    if (ctx->GpioPowerPage) {
        MmUnmapIoSpace(const_cast<ULONG*>(ctx->GpioPowerPage), SPFP_TLMM_PIN_PAGE_SIZE);
        ctx->GpioPowerPage = nullptr;
    }
    if (ctx->GpioIrqPage) {
        MmUnmapIoSpace(const_cast<ULONG*>(ctx->GpioIrqPage), SPFP_TLMM_PIN_PAGE_SIZE);
        ctx->GpioIrqPage = nullptr;
    }
    if (ctx->GpioResetPage) {
        MmUnmapIoSpace(const_cast<ULONG*>(ctx->GpioResetPage), SPFP_TLMM_PIN_PAGE_SIZE);
        ctx->GpioResetPage = nullptr;
    }
    ctx->TlmmMapped = FALSE;
}

static NTSTATUS InitTlmmPages(DEVICE_CONTEXT* ctx) {
    NTSTATUS st = MapSingleTlmmPin(SPFP_GPIO_POWER, &ctx->GpioPowerPage);
    if (!NT_SUCCESS(st)) {
        UnmapTlmmPages(ctx);
        return st;
    }
    st = MapSingleTlmmPin(SPFP_GPIO_IRQ, &ctx->GpioIrqPage);
    if (!NT_SUCCESS(st)) {
        UnmapTlmmPages(ctx);
        return st;
    }
    st = MapSingleTlmmPin(SPFP_GPIO_RESET, &ctx->GpioResetPage);
    if (!NT_SUCCESS(st)) {
        UnmapTlmmPages(ctx);
        return st;
    }
    ctx->TlmmMapped = TRUE;
    return STATUS_SUCCESS;
}

static NTSTATUS DriveAllowedOutputPin(DEVICE_CONTEXT* ctx, uint32_t pin, BOOLEAN high) {
    if (!ctx->TlmmMapped || !spfp_gpio_is_output_allowed(pin)) {
        return STATUS_ACCESS_DENIED;
    }
    volatile ULONG* page = (pin == SPFP_GPIO_POWER) ? ctx->GpioPowerPage : ctx->GpioResetPage;
    if (!page) {
        return STATUS_DEVICE_NOT_READY;
    }
    // Preload output latch before enabling OE to avoid glitching
    const uint32_t oldIo  = READ_REGISTER_ULONG(const_cast<ULONG*>(page + 1));
    const uint32_t newIo  = spfp_tlmm_make_io_out(oldIo, high ? 1 : 0);
    WRITE_REGISTER_ULONG(const_cast<ULONG*>(page + 1), newIo);

    const uint32_t oldCtl = READ_REGISTER_ULONG(const_cast<ULONG*>(page));
    const uint32_t newCtl = spfp_tlmm_make_ctl_output(oldCtl);
    WRITE_REGISTER_ULONG(const_cast<ULONG*>(page), newCtl);

    WRITE_REGISTER_ULONG(const_cast<ULONG*>(page + 1), newIo);
    KeMemoryBarrier();
    return STATUS_SUCCESS;
}

// ============================================================================
// QcTrEE.sys TrEE Service Transport (PassThrough + MemShare)
// ============================================================================

static NTSTATUS OpenTreeService(WDFDEVICE device, const GUID* svcGuid, WDFIOTARGET* outTarget) {
    *outTarget = nullptr;
    PZZWSTR links = nullptr;
    NTSTATUS st = IoGetDeviceInterfaces(svcGuid, nullptr, 0, &links);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    if (!links || links[0] == L'\0') {
        if (links) {
            ExFreePool(links);
        }
        return STATUS_DEVICE_NOT_READY;
    }

    UNICODE_STRING symLink{};
    RtlInitUnicodeString(&symLink, links);

    WDFIOTARGET target = nullptr;
    st = WdfIoTargetCreate(device, WDF_NO_OBJECT_ATTRIBUTES, &target);
    if (NT_SUCCESS(st)) {
        WDF_IO_TARGET_OPEN_PARAMS openParams{};
        WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(
            &openParams, &symLink, GENERIC_READ | GENERIC_WRITE);
        st = WdfIoTargetOpen(target, &openParams);
        if (NT_SUCCESS(st)) {
            *outTarget = target;
        } else {
            WdfObjectDelete(target);
        }
    }

    ExFreePool(links);
    return st;
}

static NTSTATUS TreeExec(
    WDFIOTARGET target,
    ULONG functionCode,
    PVOID inBuf,
    ULONG64 inSize,
    PVOID outBuf,
    ULONG64 outSize,
    ULONG64* bytesWrittenOut)
{
    if (!target) {
        return STATUS_DEVICE_NOT_READY;
    }
    TR_SERVICE_REQUEST req{};
    TR_SERVICE_REQUEST_RESPONSE rsp{};
    req.InterfaceVersion    = TRUSTED_RUNTIME_INTERFACE_VERSION;
    req.ServiceMajorVersion = 1;
    req.ServiceMinorVersion = 0;
    req.FunctionCode        = functionCode;
    req.InputBuffer         = inBuf;
    req.InputBufferSize     = inSize;
    req.OutputBuffer        = outBuf;
    req.OutputBufferSize    = outSize;

    WDF_MEMORY_DESCRIPTOR inDesc{};
    WDF_MEMORY_DESCRIPTOR outDesc{};
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc,  &req, sizeof(req));
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outDesc, &rsp, sizeof(rsp));

    ULONG_PTR bytesReturned = 0;
    NTSTATUS st = WdfIoTargetSendIoctlSynchronously(
        target,
        nullptr,
        IOCTL_TR_EXECUTE_FUNCTION,
        &inDesc,
        &outDesc,
        nullptr,
        &bytesReturned);

    if (NT_SUCCESS(st) && bytesWrittenOut) {
        *bytesWrittenOut = rsp.BytesWritten;
    }
    return st;
}

static NTSTATUS MemShareAllocLocked(
    DEVICE_CONTEXT* ctx,
    uint32_t size,
    QCTREE_MEMSHARE_ALLOC_OUT* out)
{
    memset(out, 0, sizeof(*out));
    QCTREE_MEMSHARE_ALLOC_IN in{};
    in.Size = size;
    ULONG64 written = 0;
    NTSTATUS st = TreeExec(
        ctx->MemShareTarget,
        QCTREE_MEMSHARE_ALLOC,
        &in,
        sizeof(in),
        out,
        sizeof(*out),
        &written);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    if (out->VirtualAddress == 0ULL || !gf_pa_range_is_below_4gib(out->PhysicalAddress, size)) {
        // Immediately release if address violates < 4 GiB invariant
        if (out->VirtualAddress != 0ULL) {
            QCTREE_MEMSHARE_FREE_IN fin{};
            fin.VirtualAddress = out->VirtualAddress;
            fin.Cookie         = out->Cookie;
            int32_t freeSt = 0;
            (void)TreeExec(
                ctx->MemShareTarget,
                QCTREE_MEMSHARE_FREE,
                &fin,
                sizeof(fin),
                &freeSt,
                sizeof(freeSt),
                nullptr);
        }
        return STATUS_INVALID_ADDRESS;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS MemShareFreeLocked(DEVICE_CONTEXT* ctx, uint64_t va, uint32_t cookie) {
    if (!ctx->MemShareOpen || va == 0ULL) {
        return STATUS_SUCCESS;
    }
    QCTREE_MEMSHARE_FREE_IN in{};
    in.VirtualAddress = va;
    in.Cookie         = cookie;
    int32_t outSt = 0;
    NTSTATUS st = TreeExec(
        ctx->MemShareTarget,
        QCTREE_MEMSHARE_FREE,
        &in,
        sizeof(in),
        &outSt,
        sizeof(outSt),
        nullptr);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    return static_cast<NTSTATUS>(outSt);
}

static NTSTATUS MemShareShmBridgeCreateLocked(
    DEVICE_CONTEXT* ctx,
    uint64_t physAddr,
    uint32_t alignedSize,
    uint64_t* handleOut)
{
    *handleOut = 0ULL;
    QCTREE_VMID_PERM vmidPerm{};
    vmidPerm.Vmid = QCOM_VMID_HLOS;
    vmidPerm.Perm = QCOM_PERM_RW;

    QCTREE_SHMBRIDGE_CREATE_IN in{};
    in.PhysAddr         = physAddr;
    in.DestPhysAddr     = 0ULL;
    in.Size             = alignedSize;
    in.NumVmids         = 1U;
    in.VmidPermArrayPtr = reinterpret_cast<uint64_t>(&vmidPerm);
    in.Flags            = 0U;

    QCTREE_SHMBRIDGE_CREATE_OUT out{};
    NTSTATUS st = TreeExec(
        ctx->MemShareTarget,
        QCTREE_MEMSHARE_SHMBRIDGE_CREATE,
        &in,
        sizeof(in),
        &out,
        sizeof(out),
        nullptr);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    if (!NT_SUCCESS(static_cast<NTSTATUS>(out.Status))) {
        return static_cast<NTSTATUS>(out.Status);
    }
    *handleOut = out.BridgeHandle;
    return STATUS_SUCCESS;
}

static void MemShareShmBridgeDeleteLocked(DEVICE_CONTEXT* ctx, uint64_t handle) {
    if (!ctx->MemShareOpen || handle == 0ULL) {
        return;
    }
    QCTREE_SHMBRIDGE_DELETE_IN in{};
    in.BridgeHandle = handle;
    int32_t outSt = 0;
    (void)TreeExec(
        ctx->MemShareTarget,
        QCTREE_MEMSHARE_SHMBRIDGE_DELETE,
        &in,
        sizeof(in),
        &outSt,
        sizeof(outSt),
        nullptr);
}

static NTSTATUS PassThroughSipLocked(
    DEVICE_CONTEXT* ctx,
    const QCTREE_SMC_IN* smcIn,
    uint32_t pinCpu0,
    QCTREE_SIP_OUT* sipOut)
{
    memset(sipOut, 0, sizeof(*sipOut));
    ULONG func = QCTREE_PASSTHROUGH_SIP_SYSCALL | (pinCpu0 ? QCTREE_FUNC_PIN_CPU0 : 0UL);
    KeMemoryBarrier();
    NTSTATUS st = TreeExec(
        ctx->PassThroughTarget,
        func,
        const_cast<QCTREE_SMC_IN*>(smcIn),
        sizeof(*smcIn),
        sipOut,
        sizeof(*sipOut),
        nullptr);
    KeMemoryBarrier();
    return st;
}

static NTSTATUS PassThroughTzOsLocked(
    DEVICE_CONTEXT* ctx,
    const QCTREE_SMC_IN* smcIn,
    uint32_t pinCpu0,
    QCTREE_TZOS_OUT* tzOut)
{
    memset(tzOut, 0, sizeof(*tzOut));
    ULONG func = QCTREE_PASSTHROUGH_TZOS_SYSCALL | (pinCpu0 ? QCTREE_FUNC_PIN_CPU0 : 0UL);
    KeMemoryBarrier();
    NTSTATUS st = TreeExec(
        ctx->PassThroughTarget,
        func,
        const_cast<QCTREE_SMC_IN*>(smcIn),
        sizeof(*smcIn),
        tzOut,
        sizeof(*tzOut),
        nullptr);
    KeMemoryBarrier();
    return st;
}

static void TeardownFsListenersLocked(DEVICE_CONTEXT* ctx) {
    SpfpFsCloseAll(&ctx->Fs);
    if (ctx->OwnsGpfs7000 && ctx->PassThroughOpen) {
        QCTREE_SMC_IN d{};
        d.SmcId   = QSEOS_LISTENER_DEREG_SMC_ID;
        d.ParamId = QSEOS_LISTENER_DEREG_PARAM_ID;
        d.Args[0] = 0x7000ULL;
        QCTREE_TZOS_OUT dro{};
        (void)PassThroughTzOsLocked(ctx, &d, 0U, &dro);
        ctx->OwnsGpfs7000 = FALSE;
    }
    if (ctx->OwnsFs0a && ctx->PassThroughOpen) {
        QCTREE_SMC_IN d{};
        d.SmcId   = QSEOS_LISTENER_DEREG_SMC_ID;
        d.ParamId = QSEOS_LISTENER_DEREG_PARAM_ID;
        d.Args[0] = 0x0AULL;
        QCTREE_TZOS_OUT dro{};
        (void)PassThroughTzOsLocked(ctx, &d, 0U, &dro);
        ctx->OwnsFs0a = FALSE;
    }
    if (ctx->Gpfs7000Va) {
        (void)MemShareFreeLocked(ctx, reinterpret_cast<uint64_t>(ctx->Gpfs7000Va), ctx->Gpfs7000Cookie);
        ctx->Gpfs7000Va     = nullptr;
        ctx->Gpfs7000Pa     = 0ULL;
        ctx->Gpfs7000Cookie = 0U;
    }
    if (ctx->Fs0aVa) {
        (void)MemShareFreeLocked(ctx, reinterpret_cast<uint64_t>(ctx->Fs0aVa), ctx->Fs0aCookie);
        ctx->Fs0aVa     = nullptr;
        ctx->Fs0aPa     = 0ULL;
        ctx->Fs0aCookie = 0U;
    }
    if (ctx->Fs.BounceBuf) {
        ExFreePoolWithTag(ctx->Fs.BounceBuf, kPoolTag);
        ctx->Fs.BounceBuf = nullptr;
    }
    ctx->FsListenersReady = FALSE;
}

static NTSTATUS EnsureFsListenersReadyLocked(DEVICE_CONTEXT* ctx) {
    if (ctx->FsListenersReady) {
        return STATUS_SUCCESS;
    }
    if (!ctx->PassThroughOpen || !ctx->MemShareOpen) {
        return STATUS_DEVICE_NOT_READY;
    }

    if (!ctx->Fs.BounceBuf) {
        ctx->Fs.BounceBuf = static_cast<uint8_t*>(
            ExAllocatePool2(POOL_FLAG_NON_PAGED, kSpfpGpfsMaxRw, kPoolTag));
        if (!ctx->Fs.BounceBuf) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }

    QCTREE_MEMSHARE_ALLOC_OUT a0a{};
    NTSTATUS st = MemShareAllocLocked(ctx, kSpfpFs0aBufSize, &a0a);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    ctx->Fs0aVa     = reinterpret_cast<PVOID>(a0a.VirtualAddress);
    ctx->Fs0aPa     = a0a.PhysicalAddress;
    ctx->Fs0aCookie = a0a.Cookie;
    memset(ctx->Fs0aVa, 0, kSpfpFs0aBufSize);

    QCTREE_MEMSHARE_ALLOC_OUT a7000{};
    st = MemShareAllocLocked(ctx, kSpfpGpfs7000BufSize, &a7000);
    if (!NT_SUCCESS(st)) {
        TeardownFsListenersLocked(ctx);
        return st;
    }
    ctx->Gpfs7000Va     = reinterpret_cast<PVOID>(a7000.VirtualAddress);
    ctx->Gpfs7000Pa     = a7000.PhysicalAddress;
    ctx->Gpfs7000Cookie = a7000.Cookie;
    memset(ctx->Gpfs7000Va, 0, kSpfpGpfs7000BufSize);
    KeMemoryBarrier();

    QCTREE_SMC_IN r1{};
    r1.SmcId   = QSEOS_LISTENER_REG_SMC_ID;
    r1.ParamId = QSEOS_LISTENER_REG_PARAM_ID;
    r1.Args[0] = 0x0AULL;
    r1.Args[1] = ctx->Fs0aPa;
    r1.Args[2] = kSpfpFs0aBufSize;
    QCTREE_TZOS_OUT ro1{};
    st = PassThroughTzOsLocked(ctx, &r1, 0U, &ro1);
    if (!NT_SUCCESS(st) || ro1.Result != 0ULL) {
        TeardownFsListenersLocked(ctx);
        return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
    }
    ctx->OwnsFs0a = TRUE;

    QCTREE_SMC_IN r2{};
    r2.SmcId   = QSEOS_LISTENER_REG_SMC_ID;
    r2.ParamId = QSEOS_LISTENER_REG_PARAM_ID;
    r2.Args[0] = 0x7000ULL;
    r2.Args[1] = ctx->Gpfs7000Pa;
    r2.Args[2] = kSpfpGpfs7000BufSize;
    QCTREE_TZOS_OUT ro2{};
    st = PassThroughTzOsLocked(ctx, &r2, 0U, &ro2);
    if (!NT_SUCCESS(st) || ro2.Result != 0ULL) {
        TeardownFsListenersLocked(ctx);
        return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
    }
    ctx->OwnsGpfs7000     = TRUE;
    ctx->FsListenersReady = TRUE;
    return STATUS_SUCCESS;
}

// Executes a TZOS SMC via raw PassThrough SIP (FunctionCode 0) and services
// QSEOS_RESULT_INCOMPLETE (1) callbacks for listeners 0x0A and 0x7000 directly.
static NTSTATUS PassThroughTzOsWithListenersLocked(
    DEVICE_CONTEXT* ctx,
    const QCTREE_SMC_IN* smcIn,
    uint32_t pinCpu0,
    QCTREE_TZOS_OUT* tzOut)
{
    memset(tzOut, 0, sizeof(*tzOut));
    QCTREE_SMC_IN cur = *smcIn;
    QCTREE_SIP_OUT sipOut{};
    NTSTATUS st = STATUS_UNSUCCESSFUL;

    for (uint32_t iter = 0; iter < 1024U; ++iter) {
        // QcTrEE.sys 0x1e5d8 sets sipOut.Results[0] = 1 on SMC success (w0 == 0),
        // with Results[1] = QSEOS status (0 = DONE, 1 = QSEOS_RESULT_INCOMPLETE),
        // Results[2] = resp_type (0xEE01), Results[3] = listener_id or app_id.
        for (uint32_t retry = 0; retry < 16U; ++retry) {
            st = PassThroughSipLocked(ctx, &cur, pinCpu0, &sipOut);
            if (st != static_cast<NTSTATUS>(-12)) {
                break;
            }
            SleepMs(1U);
        }
        if (!NT_SUCCESS(st)) {
            tzOut->Result = sipOut.Results[0];
            return st;
        }

        if (sipOut.Results[0] != 1ULL) {
            tzOut->Result       = sipOut.Results[0];
            tzOut->ResponseType = sipOut.Results[1];
            tzOut->Data         = sipOut.Results[2];
            return STATUS_UNSUCCESSFUL;
        }

        if (sipOut.Results[1] != QSEOS_RESULT_INCOMPLETE) {
            tzOut->Result       = sipOut.Results[1];
            tzOut->ResponseType = sipOut.Results[2];
            tzOut->Data         = sipOut.Results[3];
            return STATUS_SUCCESS;
        }

        const uint32_t listenerId = static_cast<uint32_t>(sipOut.Results[3]);
        int32_t lrc = -1;
        KeMemoryBarrier();
        if (listenerId == 0x0AU && ctx->Fs0aVa != nullptr) {
            lrc = SpfpHandleFs0a(&ctx->Fs, static_cast<uint8_t*>(ctx->Fs0aVa), kSpfpFs0aBufSize);
        } else if (listenerId == 0x7000U && ctx->Gpfs7000Va != nullptr) {
            lrc = SpfpHandleGpfs7000(&ctx->Fs, static_cast<uint8_t*>(ctx->Gpfs7000Va), kSpfpGpfs7000BufSize);
        } else {
            ++ctx->Fs.UnknownListenerCalls;
            ctx->Fs.LastListenerId = listenerId;
        }
        KeMemoryBarrier();

        memset(&cur, 0, sizeof(cur));
        cur.SmcId   = QSEOS_LISTENER_RSP_SMC_ID;
        cur.ParamId = QSEOS_LISTENER_RSP_PARAM_ID;
        cur.Args[0] = static_cast<uint64_t>(listenerId);
        cur.Args[1] = (lrc >= 0) ? 0ULL : 0xFFFFFFFFULL;
    }

    return STATUS_IO_TIMEOUT;
}

static NTSTATUS EnsureTreeReadyLocked(DEVICE_CONTEXT* ctx) {
    if (!ctx->MemShareOpen) {
        NTSTATUS st = OpenTreeService(ctx->Device, &GUID_QCTREE_MEMSHARE_SERVICE, &ctx->MemShareTarget);
        if (!NT_SUCCESS(st)) {
            ctx->LastStatus = st;
            return st;
        }
        ctx->MemShareOpen = TRUE;
    }
    if (!ctx->PassThroughOpen) {
        NTSTATUS st = OpenTreeService(ctx->Device, &GUID_QCTREE_PASSTHROUGH_SERVICE, &ctx->PassThroughTarget);
        if (!NT_SUCCESS(st)) {
            ctx->LastStatus = st;
            return st;
        }
        ctx->PassThroughOpen = TRUE;
    }
    if (!ctx->CmdBufAllocated) {
        QCTREE_MEMSHARE_ALLOC_OUT alloc{};
        NTSTATUS st = MemShareAllocLocked(ctx, kCmdBufAllocSize, &alloc);
        if (!NT_SUCCESS(st)) {
            ctx->LastStatus = st;
            return st;
        }
        ctx->CmdBufVa        = reinterpret_cast<PVOID>(alloc.VirtualAddress);
        ctx->CmdBufPa        = alloc.PhysicalAddress;
        ctx->CmdBufSize      = alloc.AllocatedSize ? alloc.AllocatedSize : kCmdBufAllocSize;
        ctx->CmdBufCookie    = alloc.Cookie;
        ctx->CmdBufAllocated = TRUE;
        memset(ctx->CmdBufVa, 0, kCmdBufAllocSize);
        KeMemoryBarrier();
    }
    return STATUS_SUCCESS;
}

// ============================================================================
// TA Operations (Lookup / Load / Unload / Send)
// ============================================================================

static NTSTATUS TaLookupLocked(
    DEVICE_CONTEXT* ctx,
    const SPFP_TA_LOOKUP_IN* in,
    SPFP_TA_LOOKUP_OUT* out)
{
    // Copy input before zeroing out (METHOD_BUFFERED aliases in == out!)
    const SPFP_TA_LOOKUP_IN reqIn = *in;
    memset(out, 0, sizeof(*out));
    NTSTATUS st = EnsureTreeReadyLocked(ctx);
    if (!NT_SUCCESS(st)) {
        out->ntstatus = st;
        return st;
    }

    const char* effectiveName = (reqIn.app_name[0] != '\0') ? reqIn.app_name : GOODIX_TA_APP_NAME;
    size_t nameLen = 0;
    while (nameLen < 63U && effectiveName[nameLen] != '\0') {
        ++nameLen;
    }
    if (nameLen == 0U) {
        out->ntstatus = STATUS_INVALID_PARAMETER;
        return STATUS_INVALID_PARAMETER;
    }

    // Use the persistent SMB buffer at +0x100 for the NUL-terminated ASCII name
    auto* nameBuf = reinterpret_cast<char*>(ctx->CmdBufVa) + kInnerBufOffset;
    memset(nameBuf, 0, 64U);
    memcpy(nameBuf, effectiveName, nameLen);
    KeMemoryBarrier();

    QCTREE_SMC_IN smc{};
    smc.SmcId   = QSEOS_APP_LOOKUP_SMC_ID;
    smc.ParamId = QSEOS_APP_LOOKUP_PARAM_ID;
    smc.Args[0] = ctx->CmdBufPa + kInnerBufOffset;
    smc.Args[1] = static_cast<uint64_t>(nameLen);

    QCTREE_TZOS_OUT tzOut{};
    st = PassThroughTzOsLocked(ctx, &smc, reqIn.pin_cpu0, &tzOut);
    out->ntstatus     = st;
    out->tz_result    = tzOut.Result;
    out->tz_resp_type = tzOut.ResponseType;
    out->tz_data      = tzOut.Data;
    if (NT_SUCCESS(st) && tzOut.Result == 0ULL && tzOut.ResponseType == QSEOS_RESP_APP_ID && tzOut.Data != 0ULL) {
        out->app_id = static_cast<uint32_t>(tzOut.Data);
    }
    ctx->LastStatus = st;
    return st;
}

static NTSTATUS TaUnloadLocked(
    DEVICE_CONTEXT* ctx,
    uint32_t reqAppId,
    uint32_t pinCpu0,
    SPFP_TA_UNLOAD_OUT* out)
{
    memset(out, 0, sizeof(*out));
    NTSTATUS st = EnsureTreeReadyLocked(ctx);
    if (!NT_SUCCESS(st)) {
        out->ntstatus = st;
        return st;
    }

    const uint32_t targetId = (reqAppId != 0U) ? reqAppId : ctx->CachedAppId;
    if (targetId == 0U) {
        out->ntstatus = STATUS_INVALID_DEVICE_STATE;
        return STATUS_INVALID_DEVICE_STATE;
    }

    QCTREE_SMC_IN smc{};
    smc.SmcId   = QSEOS_APP_SHUTDOWN_SMC_ID;
    smc.ParamId = QSEOS_APP_SHUTDOWN_PARAM_ID;
    smc.Args[0] = static_cast<uint64_t>(targetId);

    QCTREE_TZOS_OUT tzOut{};
    (void)EnsureFsListenersReadyLocked(ctx);
    if (ctx->FsListenersReady) {
        st = PassThroughTzOsWithListenersLocked(ctx, &smc, pinCpu0, &tzOut);
    } else {
        st = PassThroughTzOsLocked(ctx, &smc, pinCpu0, &tzOut);
    }
    out->ntstatus        = st;
    out->unloaded_app_id = targetId;
    out->tz_result       = tzOut.Result;
    out->tz_resp_type    = tzOut.ResponseType;
    out->tz_data         = tzOut.Data;

    if (NT_SUCCESS(st) && tzOut.Result == 0ULL && tzOut.ResponseType == QSEOS_RESP_APP_ID) {
        if (targetId == ctx->CachedAppId) {
            ctx->CachedAppId   = 0U;
            ctx->OwnsCachedApp = FALSE;
        }
    }
    ctx->LastStatus = st;
    return st;
}

static bool IsSafeNtPath(const wchar_t* path, size_t maxChars) {
    if (!path || path[0] == L'\0') {
        return false;
    }
    bool nulFound = false;
    for (size_t i = 0; i < maxChars; ++i) {
        if (path[i] == L'\0') {
            nulFound = true;
            break;
        }
    }
    if (!nulFound) {
        return false;
    }
    // Require \??\ or \SystemRoot\ prefix
    if (wcsncmp(path, L"\\??\\", 4) == 0 || wcsncmp(path, L"\\SystemRoot\\", 12) == 0) {
        return true;
    }
    return false;
}

static NTSTATUS ReadFileIntoBuffer(HANDLE fileHandle, uint8_t* dst, uint32_t totalBytes) {
    uint32_t offset = 0U;
    while (offset < totalBytes) {
        const uint32_t remaining = totalBytes - offset;
        const ULONG chunk = (remaining > 0x100000U) ? 0x100000UL : static_cast<ULONG>(remaining);
        IO_STATUS_BLOCK iosb{};
        LARGE_INTEGER byteOff{};
        byteOff.QuadPart = static_cast<LONGLONG>(offset);
        NTSTATUS st = ZwReadFile(
            fileHandle,
            nullptr,
            nullptr,
            nullptr,
            &iosb,
            dst + offset,
            chunk,
            &byteOff,
            nullptr);
        if (!NT_SUCCESS(st)) {
            return st;
        }
        if (iosb.Information == 0U) {
            return STATUS_END_OF_FILE;
        }
        offset += static_cast<uint32_t>(iosb.Information);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS TaLoadLocked(
    DEVICE_CONTEXT* ctx,
    const SPFP_TA_LOAD_IN* in,
    SPFP_TA_LOAD_OUT* out)
{
    // Copy input before zeroing out (METHOD_BUFFERED aliases in == out!)
    const uint32_t pinCpu0       = in->pin_cpu0;
    const uint32_t reuseIfLoaded = in->reuse_if_loaded;
    wchar_t localPath[SPFP_MAX_PATH_CHARS]{};
    memcpy(localPath, in->nt_path, sizeof(localPath));
    localPath[SPFP_MAX_PATH_CHARS - 1U] = L'\0';

    memset(out, 0, sizeof(*out));
    NTSTATUS st = EnsureTreeReadyLocked(ctx);
    if (!NT_SUCCESS(st)) {
        out->ntstatus = st;
        return st;
    }

    // Optional lookup-first to reuse an already-loaded TA instance
    if (reuseIfLoaded != 0U) {
        SPFP_TA_LOOKUP_IN lkpIn{};
        memcpy(lkpIn.app_name, GOODIX_TA_APP_NAME, GOODIX_TA_APP_NAME_LEN + 1U);
        lkpIn.pin_cpu0 = pinCpu0;
        SPFP_TA_LOOKUP_OUT lkp{};
        NTSTATUS lst = TaLookupLocked(ctx, &lkpIn, &lkp);
        if (NT_SUCCESS(lst) && lkp.app_id != 0U) {
            ctx->CachedAppId     = lkp.app_id;
            ctx->OwnsCachedApp   = FALSE;
            out->ntstatus        = STATUS_SUCCESS;
            out->app_id          = lkp.app_id;
            out->reused_existing = 1U;
            out->tz_result       = lkp.tz_result;
            out->tz_resp_type    = lkp.tz_resp_type;
            out->tz_data         = lkp.tz_data;
            return STATUS_SUCCESS;
        }
    }

    if (!IsSafeNtPath(localPath, SPFP_MAX_PATH_CHARS)) {
        out->ntstatus = STATUS_OBJECT_NAME_INVALID;
        return STATUS_OBJECT_NAME_INVALID;
    }

    UNICODE_STRING fileName{};
    RtlInitUnicodeString(&fileName, localPath);
    OBJECT_ATTRIBUTES oa{};
    InitializeObjectAttributes(&oa, &fileName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);

    HANDLE fileHandle = nullptr;
    IO_STATUS_BLOCK iosb{};
    st = ZwCreateFile(
        &fileHandle,
        FILE_GENERIC_READ,
        &oa,
        &iosb,
        nullptr,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ,
        FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
        nullptr,
        0);
    if (!NT_SUCCESS(st)) {
        out->ntstatus = st;
        ctx->LastStatus = st;
        return st;
    }

    FILE_STANDARD_INFORMATION stdInfo{};
    st = ZwQueryInformationFile(
        fileHandle,
        &iosb,
        &stdInfo,
        sizeof(stdInfo),
        FileStandardInformation);
    if (!NT_SUCCESS(st) ||
        stdInfo.EndOfFile.QuadPart < static_cast<LONGLONG>(kMinMbnFileSize) ||
        stdInfo.EndOfFile.QuadPart > static_cast<LONGLONG>(kMaxMbnFileSize))
    {
        ZwClose(fileHandle);
        out->ntstatus = NT_SUCCESS(st) ? STATUS_INVALID_IMAGE_FORMAT : st;
        ctx->LastStatus = out->ntstatus;
        return out->ntstatus;
    }

    const uint32_t fileSize    = static_cast<uint32_t>(stdInfo.EndOfFile.QuadPart);
    const uint32_t alignedSize = (fileSize + 0xFFFU) & ~0xFFFU;
    out->file_size = fileSize;

    // 1) Try QcTrEE 20 MiB SMB first (already SHM-bridge registered, < 4 GiB)
    uint8_t* imgVa       = nullptr;
    uint64_t imgPa       = 0ULL;
    uint32_t smbCookie   = 0U;
    uint64_t bridgeHandle = 0ULL;
    bool     usedFallback = false;

    QCTREE_MEMSHARE_ALLOC_OUT smbAlloc{};
    st = MemShareAllocLocked(ctx, alignedSize, &smbAlloc);
    if (NT_SUCCESS(st)) {
        imgVa     = reinterpret_cast<uint8_t*>(smbAlloc.VirtualAddress);
        imgPa     = smbAlloc.PhysicalAddress;
        smbCookie = smbAlloc.Cookie;
    } else {
        // 2) Fallback: contiguous < 4 GiB non-cached RAM + explicit SHMBridgeCreate
        PHYSICAL_ADDRESS lowAddr{};
        PHYSICAL_ADDRESS highAddr{};
        PHYSICAL_ADDRESS boundary{};
        lowAddr.QuadPart  = 0LL;
        highAddr.QuadPart = 0xFFFFFFFFLL;
        boundary.QuadPart = 0LL;

        PVOID contig = MmAllocateContiguousNodeMemory(
            alignedSize,
            lowAddr,
            highAddr,
            boundary,
            PAGE_READWRITE | PAGE_NOCACHE,
            MM_ANY_NODE_OK);
        if (!contig) {
            ZwClose(fileHandle);
            out->ntstatus = STATUS_INSUFFICIENT_RESOURCES;
            ctx->LastStatus = out->ntstatus;
            return out->ntstatus;
        }
        const PHYSICAL_ADDRESS phys = MmGetPhysicalAddress(contig);
        imgPa = static_cast<uint64_t>(phys.QuadPart);
        if (!gf_pa_range_is_below_4gib(imgPa, alignedSize) || (imgPa & 0xFFFULL) != 0ULL) {
            MmFreeContiguousMemory(contig);
            ZwClose(fileHandle);
            out->ntstatus = STATUS_INVALID_ADDRESS;
            ctx->LastStatus = out->ntstatus;
            return out->ntstatus;
        }
        st = MemShareShmBridgeCreateLocked(ctx, imgPa, alignedSize, &bridgeHandle);
        if (!NT_SUCCESS(st)) {
            MmFreeContiguousMemory(contig);
            ZwClose(fileHandle);
            out->ntstatus = st;
            ctx->LastStatus = st;
            return st;
        }
        imgVa        = static_cast<uint8_t*>(contig);
        usedFallback = true;
    }

    out->used_shmbridge_fallback = usedFallback ? 1U : 0U;
    out->img_phys_addr           = imgPa;

    // Zero tail padding and read entire unified MBN into < 4 GiB non-cached buffer
    if (alignedSize > fileSize) {
        memset(imgVa + fileSize, 0, alignedSize - fileSize);
    }
    st = ReadFileIntoBuffer(fileHandle, imgVa, fileSize);
    ZwClose(fileHandle);

    if (NT_SUCCESS(st)) {
        // Quick ELF64 magic sanity check (\x7FELF)
        if (imgVa[0] != 0x7FU || imgVa[1] != 'E' || imgVa[2] != 'L' || imgVa[3] != 'F') {
            st = STATUS_INVALID_IMAGE_FORMAT;
        }
    }

    if (NT_SUCCESS(st)) {
        KeMemoryBarrier();
        QCTREE_SMC_IN smc{};
        smc.SmcId   = QSEOS_APP_START_SMC_ID;
        smc.ParamId = QSEOS_APP_START_PARAM_ID;
        smc.Args[0] = 0ULL; // mdt_len = 0 for unified MBN
        smc.Args[1] = static_cast<uint64_t>(fileSize);
        smc.Args[2] = imgPa;

        QCTREE_TZOS_OUT tzOut{};
        st = PassThroughTzOsLocked(ctx, &smc, pinCpu0, &tzOut);
        out->tz_result    = tzOut.Result;
        out->tz_resp_type = tzOut.ResponseType;
        out->tz_data      = tzOut.Data;

        if (NT_SUCCESS(st) && tzOut.Result == 0ULL && tzOut.ResponseType == QSEOS_RESP_APP_ID && tzOut.Data != 0ULL) {
            out->app_id        = static_cast<uint32_t>(tzOut.Data);
            ctx->CachedAppId   = out->app_id;
            ctx->OwnsCachedApp = TRUE;
        }
    }

    // Always free the 12.79 MiB image buffer immediately after QSEE loads it into TZApps
    if (usedFallback) {
        MemShareShmBridgeDeleteLocked(ctx, bridgeHandle);
        MmFreeContiguousMemory(imgVa);
    } else {
        (void)MemShareFreeLocked(ctx, reinterpret_cast<uint64_t>(imgVa), smbCookie);
    }

    out->ntstatus   = st;
    ctx->LastStatus = st;
    return st;
}

static NTSTATUS TaSendLocked(
    DEVICE_CONTEXT* ctx,
    const SPFP_TA_SEND_IN* in,
    SPFP_TA_SEND_OUT* out)
{
    // Read all input fields BEFORE touching out (METHOD_BUFFERED aliases in == out!)
    const uint32_t reqAppId     = in->app_id;
    const uint32_t targetId     = in->target_id;
    const uint32_t cmdId        = in->cmd_id;
    const uint32_t cmdBufLen    = in->cmd_buf_len;
    const uint32_t logDumpLevel = in->log_dump_level;
    const uint32_t pinCpu0      = in->pin_cpu0;
    const uint32_t inPayloadLen = in->in_payload_len;

    NTSTATUS st = EnsureTreeReadyLocked(ctx);
    if (!NT_SUCCESS(st)) {
        memset(out, 0, sizeof(*out));
        out->ntstatus = st;
        return st;
    }

    const uint32_t appId = (reqAppId != 0U) ? reqAppId : ctx->CachedAppId;
    if (appId == 0U) {
        memset(out, 0, sizeof(*out));
        out->ntstatus = STATUS_INVALID_DEVICE_STATE;
        return STATUS_INVALID_DEVICE_STATE;
    }

    uint32_t totalInner = 0U;
    if (cmdBufLen > SPFP_MAX_CMD_BUF_LEN ||
        !gf_calc_total_inner_len(cmdBufLen, logDumpLevel, &totalInner))
    {
        memset(out, 0, sizeof(*out));
        out->ntstatus = STATUS_INVALID_PARAMETER;
        return STATUS_INVALID_PARAMETER;
    }
    if (inPayloadLen > SPFP_MAX_IO_PAYLOAD ||
        inPayloadLen > (cmdBufLen - sizeof(GF_CMD_HEADER)))
    {
        memset(out, 0, sizeof(*out));
        out->ntstatus = STATUS_INVALID_PARAMETER;
        return STATUS_INVALID_PARAMETER;
    }
    if (kInnerBufOffset + totalInner > ctx->CmdBufSize) {
        memset(out, 0, sizeof(*out));
        out->ntstatus = STATUS_BUFFER_TOO_SMALL;
        return STATUS_BUFFER_TOO_SMALL;
    }

    auto* baseVa = static_cast<uint8_t*>(ctx->CmdBufVa);
    const uint64_t innerPa = ctx->CmdBufPa + kInnerBufOffset;
    auto* outerReq = reinterpret_cast<GF_QSEE_CMD_64*>(baseVa + kOuterReqOffset);
    auto* outerRsp = reinterpret_cast<GF_QSEE_CMD_64*>(baseVa + kOuterRspOffset);
    auto* innerVa  = baseVa + kInnerBufOffset;

    // Zero outer req/rsp + inner buffer (including optional 32 KiB log tail)
    memset(outerReq, 0, sizeof(*outerReq));
    memset(outerRsp, 0, sizeof(*outerRsp));
    memset(innerVa,  0, totalInner);

    const uint32_t seq = ++ctx->SeqNum;
    if (!gf_build_outer_cmd(outerReq, innerPa, cmdBufLen, seq, GetTimestampMs(), logDumpLevel)) {
        memset(out, 0, sizeof(*out));
        out->ntstatus = STATUS_INVALID_ADDRESS;
        return STATUS_INVALID_ADDRESS;
    }

    auto* hdr = reinterpret_cast<GF_CMD_HEADER*>(innerVa);
    gf_init_inner_header(hdr, targetId, cmdId);
    if (inPayloadLen > 0U) {
        // Copy payload out of in BEFORE zeroing out!
        memcpy(innerVa + sizeof(GF_CMD_HEADER), in->in_payload, inPayloadLen);
    }
    memset(out, 0, sizeof(*out));
    KeMemoryBarrier();

    QCTREE_SMC_IN smc{};
    smc.SmcId   = QSEOS_APP_SEND_DATA_SMC_ID;
    smc.ParamId = QSEOS_APP_SEND_DATA_PARAM_ID;
    smc.Args[0] = static_cast<uint64_t>(appId);
    smc.Args[1] = ctx->CmdBufPa + kOuterReqOffset;
    smc.Args[2] = sizeof(GF_QSEE_CMD_64);
    smc.Args[3] = ctx->CmdBufPa + kOuterRspOffset;
    smc.Args[4] = sizeof(GF_QSEE_CMD_64);

    QCTREE_TZOS_OUT tzOut{};
    (void)EnsureFsListenersReadyLocked(ctx);
    if (ctx->FsListenersReady) {
        st = PassThroughTzOsWithListenersLocked(ctx, &smc, pinCpu0, &tzOut);
    } else {
        st = PassThroughTzOsLocked(ctx, &smc, pinCpu0, &tzOut);
    }

    out->ntstatus     = st;
    out->seq_num      = seq;
    out->tz_result    = tzOut.Result;
    out->tz_resp_type = tzOut.ResponseType;
    out->tz_data      = tzOut.Data;

    // goodixfp64.b02::tz_app_cmd_handler writes ta_status into req+0x1C; fallback to rsp+0x1C if needed
    out->ta_status  = (outerReq->ta_status != -1 || outerRsp->ta_status == -1)
                        ? outerReq->ta_status
                        : outerRsp->ta_status;
    out->err_code   = hdr->err_code;
    out->reset_flag = hdr->reset_flag;

    const uint32_t copyOut = (cmdBufLen < SPFP_MAX_IO_PAYLOAD) ? cmdBufLen : SPFP_MAX_IO_PAYLOAD;
    memcpy(out->out_buf, innerVa, copyOut);
    out->out_len = copyOut;

    if (logDumpLevel != 0U) {
        const auto* logSrc = reinterpret_cast<const char*>(innerVa + cmdBufLen);
        uint32_t logLen = 0U;
        while (logLen < (SPFP_MAX_TA_LOG_BYTES - 1U) && logLen < GOODIX_TA_LOG_TAIL_BYTES) {
            if (logSrc[logLen] == '\0') {
                break;
            }
            out->log_buf[logLen] = logSrc[logLen];
            ++logLen;
        }
        out->log_buf[logLen] = '\0';
        out->log_len = logLen;
    }

    ctx->LastStatus = st;
    return st;
}

// Goodix uses QUP1 SE6 through TZ. A missing provider is tolerated on
// older installations. Never retain the file across a pending capture.
class Qup1LeaseGuard {
    static constexpr ULONG EPII2CSPB_LEASE_ACQUIRE =
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x9a2, METHOD_BUFFERED, FILE_ANY_ACCESS);
    static constexpr ULONG EPII2CSPB_LEASE_RELEASE =
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x9a3, METHOD_BUFFERED, FILE_ANY_ACCESS);
    HANDLE handle = nullptr;
    PFILE_OBJECT file = nullptr;

    NTSTATUS request(ULONG code) {
        ULONG wrapper = 1;
        KEVENT event;
        KeInitializeEvent(&event, NotificationEvent, FALSE);
        IO_STATUS_BLOCK io{};
        auto target = IoGetRelatedDeviceObject(file);
        auto irp = IoBuildDeviceIoControlRequest(code, target, &wrapper, sizeof(wrapper),
                                                 nullptr, 0, TRUE, &event, &io);
        if (!irp) return STATUS_INSUFFICIENT_RESOURCES;
        IoGetNextIrpStackLocation(irp)->FileObject = file;
        auto st = IoCallDriver(target, irp);
        if (st != STATUS_PENDING) return st;
        KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, nullptr);
        return io.Status;
    }
public:
    Qup1LeaseGuard(const Qup1LeaseGuard&) = delete;
    Qup1LeaseGuard& operator=(const Qup1LeaseGuard&) = delete;
    Qup1LeaseGuard() {
        if (KeGetCurrentIrql() != PASSIVE_LEVEL) return;
        UNICODE_STRING path = RTL_CONSTANT_STRING(L"\\Device\\EpiI2cSpbDiag");
        OBJECT_ATTRIBUTES attr;
        InitializeObjectAttributes(&attr, &path, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, nullptr, nullptr);
        IO_STATUS_BLOCK io{};
        HANDLE opened = nullptr;
        if (!NT_SUCCESS(ZwCreateFile(&opened, GENERIC_READ | GENERIC_WRITE, &attr, &io,
                nullptr, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_OPEN, FILE_NON_DIRECTORY_FILE, nullptr, 0))) return;
        if (NT_SUCCESS(ObReferenceObjectByHandle(opened, 0, *IoFileObjectType, KernelMode,
                                                reinterpret_cast<PVOID*>(&file), nullptr))) {
            if (NT_SUCCESS(request(EPII2CSPB_LEASE_ACQUIRE))) {
                handle = opened;
                return;
            }
            ObDereferenceObject(file);
        }
        ZwClose(opened);
    }
    ~Qup1LeaseGuard() {
        if (!handle) return;
        (void)request(EPII2CSPB_LEASE_RELEASE);
        ObDereferenceObject(file);
        ZwClose(handle);
    }
};

static NTSTATUS EvtDeviceReleaseHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesTranslated)
{
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    DEVICE_CONTEXT* ctx = GetDeviceContext(Device);
    WdfWaitLockAcquire(ctx->OpLock, nullptr);

    if (ctx->OwnsCachedApp && ctx->CachedAppId != 0U && ctx->PassThroughOpen) {
        Qup1LeaseGuard lease;
        SPFP_TA_UNLOAD_OUT uout{};
        (void)TaUnloadLocked(ctx, ctx->CachedAppId, 0U, &uout);
    }

    TeardownFsListenersLocked(ctx);

    if (ctx->CmdBufAllocated) {
        (void)MemShareFreeLocked(ctx, reinterpret_cast<uint64_t>(ctx->CmdBufVa), ctx->CmdBufCookie);
        ctx->CmdBufVa        = nullptr;
        ctx->CmdBufPa        = 0ULL;
        ctx->CmdBufSize      = 0U;
        ctx->CmdBufCookie    = 0U;
        ctx->CmdBufAllocated = FALSE;
    }

    if (ctx->PassThroughTarget) {
        WdfIoTargetClose(ctx->PassThroughTarget);
        WdfObjectDelete(ctx->PassThroughTarget);
        ctx->PassThroughTarget = nullptr;
        ctx->PassThroughOpen   = FALSE;
    }

    if (ctx->MemShareTarget) {
        WdfIoTargetClose(ctx->MemShareTarget);
        WdfObjectDelete(ctx->MemShareTarget);
        ctx->MemShareTarget = nullptr;
        ctx->MemShareOpen   = FALSE;
    }

    ctx->TaInitialized = ctx->BaseReady = FALSE;
    UnmapTlmmPages(ctx);
    WdfWaitLockRelease(ctx->OpLock);
    return STATUS_SUCCESS;
}


// Large wire buffers live in nonpaged device context. OpLock serializes their use.
static NTSTATUS Send(DEVICE_CONTEXT* c, ULONG target, ULONG cmd, ULONG length,
                     ULONG first=0, ULONG second=0, ULONG oneAt=0) {
    auto& tx = c->Tx;
    memset(&tx, 0, sizeof(tx));
    tx.target_id = target;
    tx.cmd_id = cmd;
    tx.cmd_buf_len = length;
    if (length < sizeof(GF_CMD_HEADER) || length - sizeof(GF_CMD_HEADER) > sizeof(tx.in_payload) ||
        (oneAt && (oneAt < sizeof(GF_CMD_HEADER) || oneAt >= length))) return STATUS_INVALID_PARAMETER;
    tx.in_payload_len = length - sizeof(GF_CMD_HEADER);
    memcpy(tx.in_payload, &first, 4);
    memcpy(tx.in_payload+4, &second, 4);
    if (oneAt) tx.in_payload[oneAt-sizeof(GF_CMD_HEADER)] = 1;
    if (target == GF_TARGET_BIO && cmd == GF_CMD_BIO_SET_ACTIVE_GROUP)
        memcpy(tx.in_payload+4, "/data/vendor/fpc", sizeof("/data/vendor/fpc"));
    NTSTATUS st = TaSendLocked(c, &tx, &c->Rx);
    if (!NT_SUCCESS(st) || c->Rx.tz_result || (c->Rx.ta_status && !c->Rx.err_code)) {
        c->TaInitialized = c->BaseReady = FALSE;
        return NT_SUCCESS(st) ? STATUS_IO_DEVICE_ERROR : st;
    }
    return STATUS_SUCCESS;
}

#define TRY_NT(call) do { NTSTATUS result_ = (call); if (!NT_SUCCESS(result_)) return result_; } while (0)
static NTSTATUS EnsureTaInitializedLocked(DEVICE_CONTEXT* c, bool forceReinit) {
    if (c->TaInitialized && !forceReinit) return STATUS_SUCCESS;
    c->TaInitialized = c->BaseReady = FALSE;
    TRY_NT(EnsureTreeReadyLocked(c));
    TRY_NT(DriveAllowedOutputPin(c, SPFP_GPIO_POWER, TRUE));
    SleepMs(15);
    TRY_NT(DriveAllowedOutputPin(c, SPFP_GPIO_RESET, FALSE));
    SleepMs(11);
    TRY_NT(DriveAllowedOutputPin(c, SPFP_GPIO_RESET, TRUE));
    SleepMs(10);
    SPFP_TA_LOOKUP_IN query{};
    SPFP_TA_LOOKUP_OUT found{};
    TRY_NT(TaLookupLocked(c, &query, &found));
    if (found.app_id) {
        SPFP_TA_UNLOAD_OUT unloaded{};
        TRY_NT(TaUnloadLocked(c, found.app_id, 0, &unloaded));
        if (unloaded.tz_result) return STATUS_IO_DEVICE_ERROR;
    }
    SPFP_TA_LOAD_IN load{};
    SPFP_TA_LOAD_OUT loaded{};
    constexpr wchar_t primaryPath[] = L"\\SystemRoot\\System32\\drivers\\Firmware\\GoodixFp\\goodixfp64.mbn";
    constexpr wchar_t legacyPath[]  = L"\\??\\C:\\DriverData\\goodixfp64.mbn";
    static_assert(sizeof(primaryPath) <= sizeof(load.nt_path), "primary TA path too long");
    static_assert(sizeof(legacyPath) <= sizeof(load.nt_path), "legacy TA path too long");
    memcpy(load.nt_path, primaryPath, sizeof(primaryPath));
    NTSTATUS loadSt = TaLoadLocked(c, &load, &loaded);
    if (loadSt == STATUS_OBJECT_NAME_NOT_FOUND || loadSt == STATUS_OBJECT_PATH_NOT_FOUND) {
        load = {};
        loaded = {};
        memcpy(load.nt_path, legacyPath, sizeof(legacyPath));
        loadSt = TaLoadLocked(c, &load, &loaded);
    }
    TRY_NT(loadSt);
    if (!loaded.app_id || loaded.reused_existing) return STATUS_DEVICE_NOT_READY;
    TRY_NT(EnsureFsListenersReadyLocked(c));
    struct Step { ULONG target, cmd, length, enable; };
    constexpr Step steps[] = {
        {GF_TARGET_SENSOR, GF_CMD_SENSOR_WAKEUP, 64, 0},
        {GF_TARGET_SENSOR, GF_CMD_SENSOR_PRE_DETECT, 28, 0},
        {GF_TARGET_SENSOR, GF_CMD_SENSOR_DETECT, 44, 0},
        {GF_TARGET_SENSOR, GF_CMD_SENSOR_INIT, 0x2d8, 0x2d4},
        {GF_TARGET_ALGO, GF_CMD_ALGO_INIT, 0xb4, 0x24},
        {GF_TARGET_PRODUCT_TEST, GF_CMD_TEST_UNTRUST_ENROLL_EN, 32, 0x1c},
        {GF_TARGET_BIO, GF_CMD_BIO_SET_ACTIVE_GROUP, 0x120, 0},
        {GF_TARGET_BIO, GF_CMD_BIO_CANCEL, 28, 0}
    };
    for (const auto& s : steps) {
        TRY_NT(Send(c,s.target,s.cmd,s.length,0,0,s.enable));
        if (c->Rx.err_code) return STATUS_IO_DEVICE_ERROR;
        if (s.target == GF_TARGET_ALGO) {
            ULONG calibrated;
            memcpy(&calibrated,c->Rx.out_buf+0x24,4);
            if (calibrated != 1) return STATUS_DEVICE_NOT_READY;
        }
    }
    c->TaInitialized = c->BaseReady = TRUE;
    return STATUS_SUCCESS;
}

static NTSTATUS Vendor(DEVICE_CONTEXT* c, ULONG code, SPFP_WBF_FINGER_IN in, void* buffer) {
    Qup1LeaseGuard lease;
    NTSTATUS st = EnsureTaInitializedLocked(c,false);
    if (code == IOCTL_SPFP_WBF_ENUMERATE) {
        auto& out = *static_cast<SPFP_WBF_ENUM_OUT*>(buffer);
        out = {};
        if (NT_SUCCESS(st)) st = Send(c,GF_TARGET_BIO,GF_CMD_BIO_ENUMERATE,GF_CMD_BIO_ENUMERATE_LEN);
        out.ntstatus = st;
        if (NT_SUCCESS(st)) out.gf_err = c->Rx.err_code;
        if (NT_SUCCESS(st) && !out.gf_err) {
            memcpy(&out.count,c->Rx.out_buf+0x1c,4);
            if (out.count > SPFP_WBF_MAX_ENUM_FINGERS) {
                out.count = 0;
                out.ntstatus = STATUS_DATA_ERROR;
            }
            memcpy(out.gids,c->Rx.out_buf+0x20,out.count*4);
            memcpy(out.fids,c->Rx.out_buf+0x48,out.count*4);
        }
        return STATUS_SUCCESS;
    }
    auto& out = *static_cast<SPFP_WBF_CMD_OUT*>(buffer);
    out = {};
    if (NT_SUCCESS(st)) {
        switch (code) {
        case IOCTL_SPFP_WBF_ENROLL_BEGIN:
            st = Send(c,GF_TARGET_BIO,GF_CMD_BIO_SET_ACTIVE_GROUP,0x120,in.gid);
            if (NT_SUCCESS(st) && !c->Rx.err_code) st = Send(c,GF_TARGET_BIO,GF_CMD_BIO_CANCEL,28);
            if (NT_SUCCESS(st) && !c->Rx.err_code) st = Send(c,GF_TARGET_BIO,GF_CMD_BIO_ENROLL,0x6c,in.gid);
            break;
        case IOCTL_SPFP_WBF_ENROLL_DISCARD:
            st = Send(c,GF_TARGET_BIO,GF_CMD_BIO_CANCEL,28);
            break;
        case IOCTL_SPFP_WBF_ENROLL_COMMIT:
            st = Send(c,GF_TARGET_BIO,GF_CMD_BIO_SAVE_TEMPLATES,0x24,in.gid,in.fid);
            break;
        case IOCTL_SPFP_WBF_REMOVE_FINGER:
            st = Send(c,GF_TARGET_BIO,GF_CMD_BIO_REMOVE,GF_CMD_BIO_REMOVE_LEN,in.gid,in.fid);
            break;
        default: return STATUS_INVALID_DEVICE_REQUEST;
        }
        out.gf_err = c->Rx.err_code;
        out.fid = in.fid;
    }
    out.ntstatus = st;
    return STATUS_SUCCESS;
}

// Single root device. Lock order is OpLock then StateLock. Queue cancellation
// only needs StateLock, including cancellation racing WdfRequestForwardToIoQueue.
static WDFWAITLOCK OpLock, StateLock;
static DEVICE_CONTEXT* Active;
struct Guard {
    WDFWAITLOCK lock;
    explicit Guard(WDFWAITLOCK l):lock(l) { WdfWaitLockAcquire(l,nullptr); }
    ~Guard() { WdfWaitLockRelease(lock); }
};

static void Notify(DEVICE_CONTEXT* c, ULONG feedback) {
    auto& state = c->FodState;
    state.feedback = feedback;
    ++state.seq;
    WDFREQUEST r;
    while (c->FodWaitQueue && NT_SUCCESS(WdfIoQueueRetrieveNextRequest(c->FodWaitQueue,&r))) {
        void* buf;
        NTSTATUS st = WdfRequestRetrieveOutputBuffer(r,sizeof(state),&buf,nullptr);
        if (NT_SUCCESS(st)) memcpy(buf,&state,sizeof(state));
        WdfRequestCompleteWithInformation(r,st,NT_SUCCESS(st)?sizeof(state):0);
    }
}

static void Disarm(DEVICE_CONTEXT* c) {
    c->Pending = nullptr;
    c->FodState.armed = 0;
    Notify(c,SPFP_FOD_FB_IDLE);
}

static void Canceled(WDFQUEUE q, WDFREQUEST r) {
    auto c = GetDeviceContext(WdfIoQueueGetDevice(q));
    {
        Guard guard(StateLock);
        if (c->Pending == r) Disarm(c);
    }
    WdfRequestComplete(r,STATUS_CANCELLED);
}

static void CancelCapture(DEVICE_CONTEXT* c) {
    WDFREQUEST r;
    NTSTATUS st = WdfIoQueueRetrieveNextRequest(c->CaptureQueue,&r);
    {
        Guard guard(StateLock);
        Disarm(c);
    }
    if (NT_SUCCESS(st)) WdfRequestComplete(r,STATUS_CANCELLED);
}

static NTSTATUS Arm(DEVICE_CONTEXT* c, WDFREQUEST r, WINBIO_BIR_PURPOSE purpose) {
    WDFREQUEST old;
    if (NT_SUCCESS(WdfIoQueueRetrieveNextRequest(c->CaptureQueue,&old)))
        WdfRequestComplete(old,STATUS_CANCELLED);
    {
        Guard guard(StateLock);
        c->Pending = r;
        c->CapturePurpose = purpose;
        c->FodState = {c->FodState.seq,1,purpose,0,0,0,0,0};
        Notify(c,SPFP_FOD_FB_ARMED);
    }
    NTSTATUS st = WdfRequestForwardToIoQueue(r,c->CaptureQueue);
    if (NT_SUCCESS(st)) return STATUS_PENDING;
    Guard guard(StateLock);
    if (c->Pending == r) Disarm(c);
    return st;
}

static NTSTATUS Sample(DEVICE_CONTEXT* c, WINBIO_CAPTURE_DATA* data, SPFP_FOD_TRIGGER_OUT& out) {
    const bool enroll = spfp_wbf_purpose_is_enroll(c->CapturePurpose);
    bool noEnrolledFingers = false;
    if (!enroll) {
        TRY_NT(Send(c,GF_TARGET_BIO,GF_CMD_BIO_CANCEL,28));
        if (c->Rx.err_code) return STATUS_IO_DEVICE_ERROR;
        TRY_NT(Send(c,GF_TARGET_BIO,GF_CMD_BIO_AUTHENTICATE,sizeof(GF_CMD_BIO_AUTH_REQ)));
        if (c->Rx.err_code == GF_ERROR_BAD_PARAMS) {
            noEnrolledFingers = true;
        } else if (c->Rx.err_code) {
            return STATUS_IO_DEVICE_ERROR;
        }
    }
    TRY_NT(Send(c,GF_TARGET_SENSOR,GF_CMD_SENSOR_CAPTURE_IMAGE,0x28,0,
                enroll ? GF_CAPTURE_MODE_ENROLL : GF_CAPTURE_MODE_AUTH));
    const bool failed = c->Rx.err_code != 0;
    ULONG gid = 0;
    int32_t errCode = c->Rx.err_code;
    if (!failed && enroll) {
        GF_CMD_ALGO_ENROLL_RSP rsp{};
        TRY_NT(Send(c,GF_TARGET_ALGO,GF_CMD_ALGO_ENROLL_IMAGE,sizeof(rsp)));
        memcpy(&rsp,c->Rx.out_buf,sizeof(rsp));
        gid = rsp.gid;
        out.fid = rsp.fid;
        out.samples_rem = rsp.samples_rem;
        errCode = c->Rx.err_code;
    } else if (!failed) {
        if (noEnrolledFingers) {
            out.fid = 0;
            errCode = GF_ERROR_NOT_MATCH;
        } else {
            // A 0x28-byte buffer would omit +0x2c gid and +0x30 matched_fid.
            GF_CMD_ALGO_AUTH_RSP rsp{};
            TRY_NT(Send(c,GF_TARGET_ALGO,GF_CMD_ALGO_AUTH_IMAGE,sizeof(rsp)));
            memcpy(&rsp,c->Rx.out_buf,sizeof(rsp));
            gid = rsp.gid;
            out.fid = rsp.matched_fid;
            errCode = c->Rx.err_code;
            if (errCode == GF_ERROR_BAD_PARAMS) {
                out.fid = 0;
                errCode = GF_ERROR_NOT_MATCH;
            }
        }
    }
    out.gf_err = errCode;
    FillCapture(data,c->CapturePurpose,out.gf_err,failed,gid,out.fid,out.samples_rem);
    if (!out.gf_err) {
        if (enroll) out.feedback = out.samples_rem ? SPFP_FOD_FB_OK : SPFP_FOD_FB_ENROLL_DONE;
        else out.feedback = out.fid ? SPFP_FOD_FB_MATCHED : SPFP_FOD_FB_NO_MATCH;
    } else if (!failed && !enroll && out.gf_err == GF_ERROR_NOT_MATCH) {
        out.feedback = SPFP_FOD_FB_NO_MATCH;
    }
    return STATUS_SUCCESS;
}

static void Trigger(DEVICE_CONTEXT* c, ULONG seq, SPFP_FOD_TRIGGER_OUT& out) {
    out = {};
    WDFREQUEST r;
    {
        Guard guard(StateLock);
        if (!c->FodState.armed || (seq && seq != c->FodState.seq)) return;
    }
    if (!NT_SUCCESS(WdfIoQueueRetrieveNextRequest(c->CaptureQueue,&r))) return;
    {
        Guard guard(StateLock);
        c->Pending = nullptr;
        Notify(c,SPFP_FOD_FB_CAPTURING);
    }
    void* data;
    out.feedback = SPFP_FOD_FB_RETRY;
    out.completed_capture = 1;
    NTSTATUS st = WdfRequestRetrieveOutputBuffer(r,CaptureBytes,&data,nullptr);
    if (NT_SUCCESS(st)) {
        Qup1LeaseGuard lease;
        st = Sample(c,static_cast<WINBIO_CAPTURE_DATA*>(data),out);
    }
    out.ntstatus = st;
    {
        Guard guard(StateLock);
        auto& f = c->FodState;
        f.armed = 0;
        f.last_err = out.gf_err;
        f.samples_rem = out.samples_rem;
        f.matched_fid = out.fid;
        Notify(c,out.feedback);
    }
    WdfRequestCompleteWithInformation(r,st,NT_SUCCESS(st)?CaptureBytes:0);
}

static NTSTATUS Control(WDFQUEUE q, WDFREQUEST r, ULONG code, size_t& info) {
    void *input, *output;
    if (code == IOCTL_SPFP_FOD_GET_STATE || code == IOCTL_SPFP_FOD_WAIT_STATE) {
        Guard guard(StateLock);
        auto c = Active;
        if (!c || c->Control != WdfIoQueueGetDevice(q)) return STATUS_DEVICE_REMOVED;
        TRY_NT(WdfRequestRetrieveOutputBuffer(r,sizeof(SPFP_FOD_STATE),&output,nullptr));
        if (code == IOCTL_SPFP_FOD_WAIT_STATE) {
            TRY_NT(WdfRequestRetrieveInputBuffer(r,sizeof(SPFP_FOD_WAIT_IN),&input,nullptr));
            if (static_cast<SPFP_FOD_WAIT_IN*>(input)->last_seen_seq == c->FodState.seq) {
                TRY_NT(WdfRequestForwardToIoQueue(r,c->FodWaitQueue));
                return STATUS_PENDING;
            }
        }
        memcpy(output,&c->FodState,sizeof(c->FodState));
        info = sizeof(c->FodState);
        return STATUS_SUCCESS;
    }
    Guard guard(OpLock);
    auto c = Active;
    if (!c || c->Control != WdfIoQueueGetDevice(q)) return STATUS_DEVICE_REMOVED;
    if (code == IOCTL_SPFP_FOD_CANCEL) {
        CancelCapture(c);
        return STATUS_SUCCESS;
    }
    if (code != IOCTL_SPFP_FOD_TRIGGER) return STATUS_INVALID_DEVICE_REQUEST;
    TRY_NT(WdfRequestRetrieveInputBuffer(r,sizeof(SPFP_FOD_TRIGGER_IN),&input,nullptr));
    auto in = *static_cast<SPFP_FOD_TRIGGER_IN*>(input);
    if (in.flags) return STATUS_INVALID_PARAMETER;
    TRY_NT(WdfRequestRetrieveOutputBuffer(r,sizeof(SPFP_FOD_TRIGGER_OUT),&output,nullptr));
    Trigger(c,in.seq,*static_cast<SPFP_FOD_TRIGGER_OUT*>(output));
    info = sizeof(SPFP_FOD_TRIGGER_OUT);
    return STATUS_SUCCESS;
}

static void ControlIo(WDFQUEUE q,WDFREQUEST r,size_t,size_t,ULONG code) {
    size_t info = 0;
    NTSTATUS st = Control(q,r,code,info);
    if (st != STATUS_PENDING) WdfRequestCompleteWithInformation(r,st,info);
}
static NTSTATUS Dispatch(DEVICE_CONTEXT* c,WDFREQUEST r,size_t n,ULONG code,size_t& info) {
    ULONG need;
    void *buf, *input;
    switch (code) {
    case IOCTL_BIOMETRIC_GET_ATTRIBUTES: need = sizeof(WINBIO_SENSOR_ATTRIBUTES); break;
    case IOCTL_BIOMETRIC_RESET: need = sizeof(WINBIO_BLANK_PAYLOAD); break;
    case IOCTL_BIOMETRIC_CALIBRATE: need = sizeof(WINBIO_CALIBRATION_INFO); break;
    case IOCTL_BIOMETRIC_GET_SENSOR_STATUS: need = sizeof(WINBIO_DIAGNOSTICS); break;
    case IOCTL_BIOMETRIC_CAPTURE_DATA: need = CaptureBytes; break;
    case IOCTL_SPFP_WBF_ENROLL_BEGIN:
    case IOCTL_SPFP_WBF_ENROLL_COMMIT:
    case IOCTL_SPFP_WBF_ENROLL_DISCARD:
    case IOCTL_SPFP_WBF_REMOVE_FINGER:
    case IOCTL_SPFP_WBF_ENUMERATE: {
        SPFP_WBF_FINGER_IN in{};
        size_t len = 0;
        if (code == IOCTL_SPFP_WBF_ENROLL_BEGIN) len = sizeof(SPFP_WBF_GID_IN);
        if (code == IOCTL_SPFP_WBF_ENROLL_COMMIT || code == IOCTL_SPFP_WBF_REMOVE_FINGER) len = sizeof(in);
        if (len) {
            TRY_NT(WdfRequestRetrieveInputBuffer(r,len,&input,nullptr));
            memcpy(&in,input,len);
        }
        need = code == IOCTL_SPFP_WBF_ENUMERATE ? sizeof(SPFP_WBF_ENUM_OUT) : sizeof(SPFP_WBF_CMD_OUT);
        TRY_NT(WdfRequestRetrieveOutputBuffer(r,need,&buf,nullptr));
        Guard guard(OpLock);
        info = need;
        return Vendor(c,code,in,buf);
    }
    default: return STATUS_INVALID_DEVICE_REQUEST;
    }
    if (n < 4) return STATUS_BUFFER_TOO_SMALL;
    TRY_NT(WdfRequestRetrieveOutputBuffer(r,4,&buf,nullptr));
    Probe probe = CheckSize(n,need,buf,info);
    if (probe != Probe::Full) return probe == Probe::Size ? STATUS_SUCCESS : STATUS_BUFFER_TOO_SMALL;
    if (code == IOCTL_BIOMETRIC_CAPTURE_DATA) {
        TRY_NT(WdfRequestRetrieveInputBuffer(r,sizeof(WINBIO_CAPTURE_PARAMETERS),&input,nullptr));
        auto purpose = static_cast<WINBIO_CAPTURE_PARAMETERS*>(input)->Purpose;
        Guard guard(OpLock);
        if (!c->TaInitialized) {
            Qup1LeaseGuard lease;
            TRY_NT(EnsureTaInitializedLocked(c,false));
        }
        return Arm(c,r,purpose);
    }
    memset(buf,0,need);
    info = need;
    if (code == IOCTL_BIOMETRIC_GET_ATTRIBUTES) {
        auto& a = *static_cast<WINBIO_SENSOR_ATTRIBUTES*>(buf);
        a.PayloadSize = need;
        a.WinBioHresult = S_OK;
        a.WinBioVersion = {WINBIO_WBDI_MAJOR_VERSION,WINBIO_WBDI_MINOR_VERSION};
        a.SensorType = WINBIO_TYPE_FINGERPRINT;
        a.SensorSubType = WINBIO_FP_SENSOR_SUBTYPE_TOUCH;
        a.Capabilities = WINBIO_CAPABILITY_SENSOR;
        constexpr wchar_t maker[] = L"Nothing / spacewar-woa";
        constexpr wchar_t model[] = L"Goodix GW9578 UDFPS";
        constexpr wchar_t serial[] = L"GW9578-SPACEWAR-01";
        memcpy(a.ManufacturerName,maker,sizeof(maker));
        memcpy(a.ModelName,model,sizeof(model));
        memcpy(a.SerialNumber,serial,sizeof(serial));
        a.FirmwareVersion = {1,0};
        a.SupportedFormatEntries = 1;
        a.SupportedFormat[0] = {WINBIO_ANSI_381_FORMAT_OWNER,WINBIO_ANSI_381_FORMAT_TYPE};
        return STATUS_SUCCESS;
    }
    Guard guard(OpLock);
    if (code == IOCTL_BIOMETRIC_RESET) CancelCapture(c);
    Qup1LeaseGuard lease;
    NTSTATUS st = EnsureTaInitializedLocked(c,false);
    if (code == IOCTL_BIOMETRIC_RESET) {
        if (NT_SUCCESS(st)) st = Send(c,GF_TARGET_BIO,GF_CMD_BIO_CANCEL,28);
        *static_cast<WINBIO_BLANK_PAYLOAD*>(buf) = {need,NT_SUCCESS(st) && !c->Rx.err_code ? S_OK : E_FAIL};
    } else if (code == IOCTL_BIOMETRIC_CALIBRATE) {
        auto& a = *static_cast<WINBIO_CALIBRATION_INFO*>(buf);
        a.PayloadSize = need;
        a.WinBioHresult = c->BaseReady ? S_OK : E_FAIL;
    } else {
        auto& a = *static_cast<WINBIO_DIAGNOSTICS*>(buf);
        a.PayloadSize = need;
        a.WinBioHresult = S_OK;
        a.SensorStatus = c->BaseReady ? WINBIO_SENSOR_READY : WINBIO_SENSOR_FAILURE;
    }
    return STATUS_SUCCESS;
}

static void DeviceIo(WDFQUEUE q,WDFREQUEST r,size_t n,size_t,ULONG code) {
    size_t info = 0;
    NTSTATUS st = Dispatch(GetDeviceContext(WdfIoQueueGetDevice(q)),r,n,code,info);
    if (st != STATUS_PENDING) WdfRequestCompleteWithInformation(r,st,info);
}

static NTSTATUS Prepare(WDFDEVICE device,WDFCMRESLIST,WDFCMRESLIST) {
    Guard guard(OpLock);
    return InitTlmmPages(GetDeviceContext(device));
}

static NTSTATUS LeaveD0(WDFDEVICE device,WDF_POWER_DEVICE_STATE) {
    Guard guard(OpLock);
    auto c = GetDeviceContext(device);
    CancelCapture(c);
    if (c->TlmmMapped) {
        (void)DriveAllowedOutputPin(c, SPFP_GPIO_RESET, FALSE);
        (void)DriveAllowedOutputPin(c, SPFP_GPIO_POWER, FALSE);
    }
    c->BaseReady = c->TaInitialized = FALSE;
    return STATUS_SUCCESS;
}

static NTSTATUS Queues(WDFDEVICE device, WDFQUEUE* manual, bool control) {
    WDF_OBJECT_ATTRIBUTES attr;
    WDF_OBJECT_ATTRIBUTES_INIT(&attr);
    attr.ExecutionLevel = WdfExecutionLevelPassive;
    WDF_IO_QUEUE_CONFIG cfg;
    WDF_IO_QUEUE_CONFIG_INIT(&cfg,WdfIoQueueDispatchManual);
    cfg.PowerManaged = WdfFalse;
    if (!control) cfg.EvtIoCanceledOnQueue = Canceled;
    TRY_NT(WdfIoQueueCreate(device,&cfg,&attr,manual));
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&cfg,WdfIoQueueDispatchParallel);
    cfg.EvtIoDeviceControl = control ? ControlIo : DeviceIo;
    if (control) cfg.PowerManaged = WdfFalse;
    return WdfIoQueueCreate(device,&cfg,&attr,nullptr);
}

static void Cleanup(WDFOBJECT obj) {
    auto c = GetDeviceContext(static_cast<WDFDEVICE>(obj));
    WDFDEVICE control;
    {
        Guard op(OpLock);
        Guard state(StateLock);
        if (Active == c) Active = nullptr;
        control = c->Control;
        c->Control = nullptr;
        c->FodWaitQueue = nullptr;
    }
    if (control) WdfObjectDelete(control);
}

static NTSTATUS Add(WDFDRIVER driver,PWDFDEVICE_INIT init) {
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = Prepare;
    pnp.EvtDeviceReleaseHardware = EvtDeviceReleaseHardware;
    pnp.EvtDeviceD0Exit = LeaveD0;
    WdfDeviceInitSetPnpPowerEventCallbacks(init,&pnp);
    WdfDeviceInitSetDeviceType(init,FILE_DEVICE_BIOMETRIC);
    WdfDeviceInitSetExclusive(init,TRUE);
    WDF_OBJECT_ATTRIBUTES attr;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attr,DEVICE_CONTEXT);
    attr.ExecutionLevel = WdfExecutionLevelPassive;
    attr.EvtCleanupCallback = Cleanup;
    WDFDEVICE device;
    TRY_NT(WdfDeviceCreate(&init,&attr,&device));
    auto c = GetDeviceContext(device);
    c->Device = device;
    c->OpLock = OpLock;
    TRY_NT(WdfDeviceCreateDeviceInterface(device,&GUID_DEVINTERFACE_BIOMETRIC_READER,nullptr));
    TRY_NT(Queues(device,&c->CaptureQueue,false));

    DECLARE_CONST_UNICODE_STRING(name,SPFP_FOD_CTRL_DEVICE_NAME);
    DECLARE_CONST_UNICODE_STRING(link,SPFP_FOD_CTRL_DOS_NAME);
    auto ci = WdfControlDeviceInitAllocate(driver,&SDDL_DEVOBJ_SYS_ALL_ADM_ALL);
    if (!ci) return STATUS_INSUFFICIENT_RESOURCES;
    WdfDeviceInitSetExclusive(ci,FALSE);
    WdfDeviceInitSetDeviceType(ci,FILE_DEVICE_SPFP_FOD);
    NTSTATUS st = WdfDeviceInitAssignName(ci,&name);
    if (NT_SUCCESS(st)) st = WdfDeviceCreate(&ci,WDF_NO_OBJECT_ATTRIBUTES,&c->Control);
    if (ci) WdfDeviceInitFree(ci);
    if (!NT_SUCCESS(st)) return st;
    TRY_NT(Queues(c->Control,&c->FodWaitQueue,true));
    TRY_NT(WdfDeviceCreateSymbolicLink(c->Control,&link));
    {
        Guard op(OpLock);
        Guard state(StateLock);
        Active = c;
    }
    WdfControlFinishInitializing(c->Control);
    return STATUS_SUCCESS;
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT obj,PUNICODE_STRING path) {
    WDF_DRIVER_CONFIG config;
    WDF_DRIVER_CONFIG_INIT(&config,Add);
    config.DriverPoolTag = kPoolTag;
    TRY_NT(WdfDriverCreate(obj,path,WDF_NO_OBJECT_ATTRIBUTES,&config,WDF_NO_HANDLE));
    TRY_NT(WdfWaitLockCreate(WDF_NO_OBJECT_ATTRIBUTES,&OpLock));
    return WdfWaitLockCreate(WDF_NO_OBJECT_ATTRIBUTES,&StateLock);
}
#endif

