// SPDX-License-Identifier: MIT
//
// driver.cxx - SpacewarFpBridge.sys (Stage 0 KMDF 1.31 ARM64 bridge for Nothing Phone (1)).
//
// Capabilities:
//   1. Direct TLMM MMIO for ONLY the 3 AP-owned fingerprint GPIOs (3 separate 4 KiB pages):
//        - GPIO 2  (0x0F102000): fp-gpio-power (Output HIGH=ON, LOW=OFF)
//        - GPIO 34 (0x0F122000): fp-gpio-irq   (Input only, rising-edge)
//        - GPIO 61 (0x0F13D000): fp-gpio-reset (Output, active-low 11 ms pulse)
//      NEVER maps SPI14 (0x00A98000) or TZ-reserved GPIO 56..59!
//   2. Kernel-mode client to live QcTrEE.sys PassThroughService ({AE865C08}) and
//      MemShareService ({EB3C7242}) via IOCTL_TR_EXECUTE_FUNCTION (0x00568004).
//   3. Enforces < 4 GiB physical addressing for Goodix goodixfp64.mbn & GF_QSEE_CMD_64.
//   4. Admin/SYSTEM-only device ACL (SDDL_DEVOBJ_SYS_ALL_ADM_ALL), Demand-Start, zero FP.

#include <ntddk.h>
#include <wdf.h>
#include <wdmsec.h>
#include <initguid.h>
#include <stdint.h>
#include <string.h>

#include "../common/gf_wire.h"
#include "../common/qctree_abi.h"
#include "../common/tlmm_fp.h"
#include "../common/spacewar_fp_ioctl.h"
#include "qsee_fs_listeners.hxx"

static constexpr uint32_t kCmdBufAllocSize   = 0x20000U; // 128 KiB (< 4 GiB SMB)
static constexpr uint32_t kOuterReqOffset    = 0x0000U;  // 64 B (page 0)
static constexpr uint32_t kOuterRspOffset    = 0x0040U;  // 64 B (page 0)
static constexpr uint32_t kInnerBufOffset    = 0x1000U;  // Separate 4 KiB-aligned page (qsee_register_shared_buffer rejects overlap with req/rsp page!)
static constexpr uint32_t kMaxMbnFileSize    = 20U * 1024U * 1024U;
static constexpr uint32_t kMinMbnFileSize    = 4096U;
static constexpr ULONG    kPoolTag           = 'pFpS';

struct DEVICE_CONTEXT {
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

    // Optional 16 KiB < 4 GiB QSEE TZ log ring buffer (0x32000106)
    PVOID            TzLogVa;
    uint64_t         TzLogPa;
    uint32_t         TzLogSize;
    uint32_t         TzLogCookie;
    BOOLEAN          TzLogRegistered;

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

static void SleepMs(uint32_t ms) {
    if (ms == 0U) {
        return;
    }
    LARGE_INTEGER interval{};
    interval.QuadPart = -10000LL * static_cast<LONGLONG>(ms);
    KeDelayExecutionThread(KernelMode, FALSE, &interval);
}

static uint64_t GetTimestampMs() {
    LARGE_INTEGER t{};
    KeQuerySystemTimePrecise(&t);
    return static_cast<uint64_t>(t.QuadPart) / 10000ULL;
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

static void SnapshotPin(uint32_t pin, volatile ULONG* page, SPFP_PIN_SNAPSHOT* out) {
    memset(out, 0, sizeof(*out));
    out->pin = pin;
    if (!page) {
        return;
    }
    const uint32_t ctl = READ_REGISTER_ULONG(const_cast<ULONG*>(page));
    const uint32_t io  = READ_REGISTER_ULONG(const_cast<ULONG*>(page + 1));
    out->ctl     = ctl;
    out->io      = io;
    out->oe      = (ctl & SPFP_TLMM_CTL_OE) ? 1U : 0U;
    out->mux     = (ctl & SPFP_TLMM_CTL_MUX_MASK) >> 2U;
    out->in_val  = (io & SPFP_TLMM_IO_IN) ? 1U : 0U;
    out->out_val = (io & SPFP_TLMM_IO_OUT) ? 1U : 0U;
}

static void ReadGccQup1S6ReadOnly(SPFP_GCC_QUP1_S6_RO* out) {
    memset(out, 0, sizeof(*out));
    auto mapRo = [](uint64_t phys) -> const volatile ULONG* {
        PHYSICAL_ADDRESS pa{};
        pa.QuadPart = static_cast<LONGLONG>(phys);
        return static_cast<const volatile ULONG*>(
            MmMapIoSpaceEx(pa, PAGE_SIZE, PAGE_READONLY | PAGE_NOCACHE));
    };
    const volatile ULONG* votePage = mapRo(0x00152000ULL);
    const volatile ULONG* qup1Page = mapRo(0x00118000ULL);
    const volatile ULONG* corePage = mapRo(0x00123000ULL);
    if (votePage && qup1Page && corePage) {
        out->valid        = 1U;
        out->vote0        = READ_REGISTER_ULONG(const_cast<ULONG*>(votePage + (0x000U / 4U)));
        out->vote2        = READ_REGISTER_ULONG(const_cast<ULONG*>(votePage + (0x008U / 4U)));
        out->qup1_m_ahb   = READ_REGISTER_ULONG(const_cast<ULONG*>(qup1Page + (0x004U / 4U)));
        out->qup1_s_ahb   = READ_REGISTER_ULONG(const_cast<ULONG*>(qup1Page + (0x008U / 4U)));
        out->s6_cbcr      = READ_REGISTER_ULONG(const_cast<ULONG*>(qup1Page + (0x72CU / 4U)));
        out->s6_cmd_rcgr  = READ_REGISTER_ULONG(const_cast<ULONG*>(qup1Page + (0x730U / 4U)));
        out->s6_cfg_rcgr  = READ_REGISTER_ULONG(const_cast<ULONG*>(qup1Page + (0x734U / 4U)));
        out->s6_dfs_stat  = READ_REGISTER_ULONG(const_cast<ULONG*>(qup1Page + (0x744U / 4U)));
        out->qup1_core    = READ_REGISTER_ULONG(const_cast<ULONG*>(corePage + (0x138U / 4U)));
        out->qup1_core_2x = READ_REGISTER_ULONG(const_cast<ULONG*>(corePage + (0x140U / 4U)));
    }
    if (corePage) MmUnmapIoSpace(const_cast<ULONG*>(corePage), PAGE_SIZE);
    if (qup1Page) MmUnmapIoSpace(const_cast<ULONG*>(qup1Page), PAGE_SIZE);
    if (votePage) MmUnmapIoSpace(const_cast<ULONG*>(votePage), PAGE_SIZE);
}

static void CaptureGpioState(DEVICE_CONTEXT* ctx, SPFP_GPIO_STATE* out) {
    memset(out, 0, sizeof(*out));
    out->tlmm_mapped = ctx->TlmmMapped ? 1U : 0U;
    SnapshotPin(SPFP_GPIO_POWER, ctx->GpioPowerPage, &out->power);
    SnapshotPin(SPFP_GPIO_RESET, ctx->GpioResetPage, &out->reset);
    SnapshotPin(SPFP_GPIO_IRQ,   ctx->GpioIrqPage,   &out->irq);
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

// ============================================================================
// WDF IOCTL Dispatcher & Lifecycle Callbacks
// ============================================================================

static VOID EvtIoDeviceControl(
    _In_ WDFQUEUE   Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t     OutputBufferLength,
    _In_ size_t     InputBufferLength,
    _In_ ULONG      IoControlCode)
{
    UNREFERENCED_PARAMETER(OutputBufferLength);
    UNREFERENCED_PARAMETER(InputBufferLength);

    DEVICE_CONTEXT* ctx = GetDeviceContext(WdfIoQueueGetDevice(Queue));
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    size_t bytesReturned = 0;

    WdfWaitLockAcquire(ctx->OpLock, nullptr);

    switch (IoControlCode) {
    case IOCTL_SPFP_GET_STATUS: {
        SPFP_STATUS* out = nullptr;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr);
        if (NT_SUCCESS(status)) {
            memset(out, 0, sizeof(*out));
            out->abi_version       = SPFP_ABI_VERSION;
            out->tlmm_mapped       = ctx->TlmmMapped ? 1U : 0U;
            out->passthrough_open  = ctx->PassThroughOpen ? 1U : 0U;
            out->memshare_open     = ctx->MemShareOpen ? 1U : 0U;
            out->cmd_buf_allocated = ctx->CmdBufAllocated ? 1U : 0U;
            out->cmd_buf_size      = ctx->CmdBufSize;
            out->cmd_buf_phys_addr = ctx->CmdBufPa;
            out->cached_app_id     = ctx->CachedAppId;
            out->owns_cached_app   = ctx->OwnsCachedApp ? 1U : 0U;
            out->seq_num           = ctx->SeqNum;
            out->last_ntstatus     = ctx->LastStatus;
            CaptureGpioState(ctx, &out->gpio);
            ReadGccQup1S6ReadOnly(&out->gcc);
            out->fs_listeners_ready     = ctx->FsListenersReady ? 1U : 0U;
            out->fs0a_calls             = ctx->Fs.Fs0aCalls;
            out->gpfs7000_calls         = ctx->Fs.Gpfs7000Calls;
            out->unknown_listener_calls = ctx->Fs.UnknownListenerCalls;
            out->last_listener_id       = ctx->Fs.LastListenerId;
            out->last_fs_cmd_id         = ctx->Fs.LastCmdId;
            memcpy(out->last_fs_path, ctx->Fs.LastPath, sizeof(out->last_fs_path));
            bytesReturned = sizeof(*out);
        }
        break;
    }

    case IOCTL_SPFP_GPIO_STATE: {
        SPFP_GPIO_STATE* out = nullptr;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr);
        if (NT_SUCCESS(status)) {
            CaptureGpioState(ctx, out);
            bytesReturned = sizeof(*out);
        }
        break;
    }

    case IOCTL_SPFP_GPIO_POWER: {
        SPFP_GPIO_POWER_IN* in = nullptr;
        SPFP_GPIO_STATE* out   = nullptr;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), reinterpret_cast<PVOID*>(&in), nullptr);
        if (NT_SUCCESS(status)) {
            status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr);
        }
        if (NT_SUCCESS(status)) {
            const SPFP_GPIO_POWER_IN reqIn = *in;
            status = DriveAllowedOutputPin(ctx, SPFP_GPIO_POWER, reqIn.enable ? TRUE : FALSE);
            if (NT_SUCCESS(status)) {
                uint32_t settle = reqIn.settle_ms;
                if (settle > 500U) {
                    settle = 500U;
                }
                SleepMs(settle);
            }
            CaptureGpioState(ctx, out);
            bytesReturned = sizeof(*out);
        }
        break;
    }

    case IOCTL_SPFP_GPIO_RESET: {
        SPFP_GPIO_RESET_IN* in = nullptr;
        SPFP_GPIO_STATE* out   = nullptr;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), reinterpret_cast<PVOID*>(&in), nullptr);
        if (NT_SUCCESS(status)) {
            status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr);
        }
        if (NT_SUCCESS(status)) {
            const SPFP_GPIO_RESET_IN reqIn = *in;
            uint32_t lowMs  = (reqIn.low_ms == 0U) ? SPFP_RESET_DEFAULT_LOW_MS : reqIn.low_ms;
            uint32_t highMs = reqIn.post_high_ms;
            if (lowMs > SPFP_RESET_MAX_LOW_MS) {
                lowMs = SPFP_RESET_MAX_LOW_MS;
            }
            if (highMs > SPFP_RESET_MAX_HIGH_MS) {
                highMs = SPFP_RESET_MAX_HIGH_MS;
            }
            status = DriveAllowedOutputPin(ctx, SPFP_GPIO_RESET, FALSE);
            if (NT_SUCCESS(status)) {
                SleepMs(lowMs);
                status = DriveAllowedOutputPin(ctx, SPFP_GPIO_RESET, TRUE);
                if (NT_SUCCESS(status)) {
                    SleepMs(highMs);
                }
            }
            CaptureGpioState(ctx, out);
            bytesReturned = sizeof(*out);
        }
        break;
    }

    case IOCTL_SPFP_TA_LOOKUP: {
        SPFP_TA_LOOKUP_IN* in   = nullptr;
        SPFP_TA_LOOKUP_OUT* out = nullptr;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), reinterpret_cast<PVOID*>(&in), nullptr);
        if (NT_SUCCESS(status)) {
            status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr);
        }
        if (NT_SUCCESS(status)) {
            (void)TaLookupLocked(ctx, in, out);
            status = STATUS_SUCCESS; // detailed ntstatus & tz fields returned in out struct
            bytesReturned = sizeof(*out);
        }
        break;
    }

    case IOCTL_SPFP_TA_LOAD: {
        SPFP_TA_LOAD_IN* in   = nullptr;
        SPFP_TA_LOAD_OUT* out = nullptr;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), reinterpret_cast<PVOID*>(&in), nullptr);
        if (NT_SUCCESS(status)) {
            status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr);
        }
        if (NT_SUCCESS(status)) {
            (void)TaLoadLocked(ctx, in, out);
            status = STATUS_SUCCESS;
            bytesReturned = sizeof(*out);
        }
        break;
    }

    case IOCTL_SPFP_TA_UNLOAD: {
        SPFP_TA_UNLOAD_IN* in   = nullptr;
        SPFP_TA_UNLOAD_OUT* out = nullptr;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), reinterpret_cast<PVOID*>(&in), nullptr);
        if (NT_SUCCESS(status)) {
            status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr);
        }
        if (NT_SUCCESS(status)) {
            const SPFP_TA_UNLOAD_IN reqIn = *in;
            (void)TaUnloadLocked(ctx, reqIn.app_id, reqIn.pin_cpu0, out);
            status = STATUS_SUCCESS;
            bytesReturned = sizeof(*out);
        }
        break;
    }

    case IOCTL_SPFP_TA_SEND: {
        SPFP_TA_SEND_IN* in   = nullptr;
        SPFP_TA_SEND_OUT* out = nullptr;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), reinterpret_cast<PVOID*>(&in), nullptr);
        if (NT_SUCCESS(status)) {
            status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr);
        }
        if (NT_SUCCESS(status)) {
            (void)TaSendLocked(ctx, in, out);
            status = STATUS_SUCCESS;
            bytesReturned = sizeof(*out);
        }
        break;
    }

    case IOCTL_SPFP_TZ_LOG_REG: {
        SPFP_TZ_LOG_REG_OUT* out = nullptr;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr);
        if (NT_SUCCESS(status)) {
            memset(out, 0, sizeof(*out));
            NTSTATUS st = EnsureTreeReadyLocked(ctx);
            if (NT_SUCCESS(st) && !ctx->TzLogRegistered) {
                QCTREE_MEMSHARE_ALLOC_OUT alloc{};
                st = MemShareAllocLocked(ctx, 0x4000U, &alloc);
                if (NT_SUCCESS(st)) {
                    ctx->TzLogVa     = reinterpret_cast<PVOID>(alloc.VirtualAddress);
                    ctx->TzLogPa     = alloc.PhysicalAddress;
                    ctx->TzLogSize   = 0x4000U;
                    ctx->TzLogCookie = alloc.Cookie;
                    memset(ctx->TzLogVa, 0, 0x4000U);
                    KeMemoryBarrier();

                    QCTREE_SMC_IN smc{};
                    smc.SmcId   = QSEOS_REG_LOG_BUF_SMC_ID;
                    smc.ParamId = QSEOS_REG_LOG_BUF_PARAM_ID;
                    smc.Args[0] = ctx->TzLogPa;
                    smc.Args[1] = ctx->TzLogSize;
                    QCTREE_TZOS_OUT tzOut{};
                    st = PassThroughTzOsLocked(ctx, &smc, 0U, &tzOut);
                    out->tz_result    = tzOut.Result;
                    out->tz_resp_type = tzOut.ResponseType;
                    out->tz_data      = tzOut.Data;
                    if (NT_SUCCESS(st) && tzOut.Result == 0ULL) {
                        ctx->TzLogRegistered = TRUE;
                    }
                }
            }
            out->ntstatus      = st;
            out->buf_size      = ctx->TzLogSize;
            out->buf_phys_addr = ctx->TzLogPa;
            status = STATUS_SUCCESS;
            bytesReturned = sizeof(*out);
        }
        break;
    }

    case IOCTL_SPFP_TZ_LOG_READ: {
        SPFP_TZ_LOG_READ_OUT* out = nullptr;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr);
        if (NT_SUCCESS(status)) {
            memset(out, 0, sizeof(*out));
            if (!ctx->TzLogVa) {
                out->ntstatus = STATUS_INVALID_DEVICE_STATE;
            } else {
                KeMemoryBarrier();
                const uint32_t copyLen = (ctx->TzLogSize < SPFP_MAX_TA_LOG_BYTES) ? ctx->TzLogSize : SPFP_MAX_TA_LOG_BYTES;
                memcpy(out->data, ctx->TzLogVa, copyLen);
                out->bytes_copied = copyLen;
                out->ntstatus = STATUS_SUCCESS;
            }
            status = STATUS_SUCCESS;
            bytesReturned = sizeof(*out);
        }
        break;
    }

    case IOCTL_SPFP_PROBE_LISTENER: {
        SPFP_PROBE_LISTENER_IN* in   = nullptr;
        SPFP_PROBE_LISTENER_OUT* out = nullptr;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), reinterpret_cast<PVOID*>(&in), nullptr);
        if (NT_SUCCESS(status)) {
            status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr);
        }
        if (NT_SUCCESS(status)) {
            const SPFP_PROBE_LISTENER_IN reqIn = *in;
            memset(out, 0, sizeof(*out));
            NTSTATUS st = EnsureTreeReadyLocked(ctx);
            if (!NT_SUCCESS(st)) {
                out->ntstatus_feat = st;
                out->ntstatus_reg  = st;
            } else {
                // 1. SIP TZ_INFO_GET_FEATURE_VERSION (0x02000603)
                QCTREE_SMC_IN featSmc{};
                featSmc.SmcId   = TZ_INFO_GET_FEATURE_VER_SMC_ID;
                featSmc.ParamId = TZ_INFO_GET_FEATURE_VER_PARAM_ID;
                featSmc.Args[0] = static_cast<uint64_t>(reqIn.listener_id);
                QCTREE_SIP_OUT sipOut{};
                out->ntstatus_feat = PassThroughSipLocked(ctx, &featSmc, 0U, &sipOut);
                for (int i = 0; i < 4; ++i) {
                    out->feat_res[i] = sipOut.Results[i];
                }

                // 2. Optional live TZ registration probe via 0x32000206 + immediate 0x32000202 cleanup
                if (reqIn.do_reg_probe != 0U) {
                    QCTREE_MEMSHARE_ALLOC_OUT alloc{};
                    NTSTATUS ast = MemShareAllocLocked(ctx, 0x1000U, &alloc);
                    if (!NT_SUCCESS(ast)) {
                        out->ntstatus_reg = ast;
                    } else {
                        out->probe_pa = alloc.PhysicalAddress;
                        memset(reinterpret_cast<PVOID>(alloc.VirtualAddress), 0, 0x1000U);
                        KeMemoryBarrier();

                        QCTREE_SMC_IN regSmc{};
                        regSmc.SmcId   = QSEOS_LISTENER_REG_SMC_ID;
                        regSmc.ParamId = QSEOS_LISTENER_REG_PARAM_ID;
                        regSmc.Args[0] = static_cast<uint64_t>(reqIn.listener_id);
                        regSmc.Args[1] = alloc.PhysicalAddress;
                        regSmc.Args[2] = 0x1000ULL;
                        QCTREE_TZOS_OUT regOut{};
                        out->ntstatus_reg    = PassThroughTzOsLocked(ctx, &regSmc, 0U, &regOut);
                        out->reg_tz_result   = regOut.Result;
                        out->reg_tz_resp_type = regOut.ResponseType;
                        out->reg_tz_data     = regOut.Data;

                        // If registration succeeded (meaning listener was NOT registered in TZ!), deregister immediately!
                        if (NT_SUCCESS(out->ntstatus_reg) && regOut.Result == 0ULL) {
                            QCTREE_SMC_IN deregSmc{};
                            deregSmc.SmcId   = QSEOS_LISTENER_DEREG_SMC_ID;
                            deregSmc.ParamId = QSEOS_LISTENER_DEREG_PARAM_ID;
                            deregSmc.Args[0] = static_cast<uint64_t>(reqIn.listener_id);
                            QCTREE_TZOS_OUT deregOut{};
                            out->did_dereg        = 1U;
                            out->ntstatus_dereg   = PassThroughTzOsLocked(ctx, &deregSmc, 0U, &deregOut);
                            out->dereg_tz_result  = deregOut.Result;
                            out->dereg_tz_resp_type = deregOut.ResponseType;
                            out->dereg_tz_data    = deregOut.Data;
                        }

                        (void)MemShareFreeLocked(ctx, alloc.VirtualAddress, alloc.Cookie);
                    }
                }
            }
            status = STATUS_SUCCESS;
            bytesReturned = sizeof(*out);
        }
        break;
    }

    case IOCTL_SPFP_TEST_FS_TRIGGER: {
        SPFP_TEST_FS_TRIGGER_OUT* out = nullptr;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr);
        if (NT_SUCCESS(status)) {
            memset(out, 0, sizeof(*out));
            NTSTATUS st = EnsureTreeReadyLocked(ctx);
            if (!NT_SUCCESS(st) || ctx->CachedAppId == 0U) {
                out->ntstatus = NT_SUCCESS(st) ? STATUS_INVALID_DEVICE_STATE : st;
            } else {
                QCTREE_MEMSHARE_ALLOC_OUT a0a{};
                QCTREE_MEMSHARE_ALLOC_OUT a7000{};
                NTSTATUS s1 = MemShareAllocLocked(ctx, 0x5000U, &a0a);
                NTSTATUS s2 = MemShareAllocLocked(ctx, 0x1000U, &a7000);
                BOOLEAN reg0a = FALSE;
                BOOLEAN reg7000 = FALSE;

                if (NT_SUCCESS(s1) && NT_SUCCESS(s2)) {
                    out->pa_0a   = a0a.PhysicalAddress;
                    out->pa_7000 = a7000.PhysicalAddress;
                    memset(reinterpret_cast<PVOID>(a0a.VirtualAddress), 0, 0x5000U);
                    memset(reinterpret_cast<PVOID>(a7000.VirtualAddress), 0, 0x1000U);
                    KeMemoryBarrier();

                    QCTREE_SMC_IN r1{};
                    r1.SmcId   = QSEOS_LISTENER_REG_SMC_ID;
                    r1.ParamId = QSEOS_LISTENER_REG_PARAM_ID;
                    r1.Args[0] = 0x0AULL;
                    r1.Args[1] = a0a.PhysicalAddress;
                    r1.Args[2] = 0x5000ULL;
                    QCTREE_TZOS_OUT ro1{};
                    out->reg_0a_nt     = PassThroughTzOsLocked(ctx, &r1, 0U, &ro1);
                    out->reg_0a_tz_res = ro1.Result;
                    if (NT_SUCCESS(out->reg_0a_nt) && ro1.Result == 0ULL) {
                        reg0a = TRUE;
                    }

                    QCTREE_SMC_IN r2{};
                    r2.SmcId   = QSEOS_LISTENER_REG_SMC_ID;
                    r2.ParamId = QSEOS_LISTENER_REG_PARAM_ID;
                    r2.Args[0] = 0x7000ULL;
                    r2.Args[1] = a7000.PhysicalAddress;
                    r2.Args[2] = 0x1000ULL;
                    QCTREE_TZOS_OUT ro2{};
                    out->reg_7000_nt     = PassThroughTzOsLocked(ctx, &r2, 0U, &ro2);
                    out->reg_7000_tz_res = ro2.Result;
                    if (NT_SUCCESS(out->reg_7000_nt) && ro2.Result == 0ULL) {
                        reg7000 = TRUE;
                    }

                    // Send ALGO_INIT (1001, 0, len=0xB4, +0x24=1) while 0x0A & 0x7000 are registered!
                    auto* sendIn = static_cast<SPFP_TA_SEND_IN*>(
                        ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(SPFP_TA_SEND_IN), kPoolTag));
                    auto* sendOut = static_cast<SPFP_TA_SEND_OUT*>(
                        ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(SPFP_TA_SEND_OUT), kPoolTag));
                    if (sendIn && sendOut) {
                        memset(sendIn, 0, sizeof(*sendIn));
                        sendIn->target_id      = GF_TARGET_ALGO;
                        sendIn->cmd_id         = GF_CMD_ALGO_INIT;
                        sendIn->cmd_buf_len    = 0xB4U;
                        sendIn->in_payload_len = 0xB4U - sizeof(GF_CMD_HEADER);
                        uint32_t loadCali = 1U;
                        memcpy(sendIn->in_payload + (0x24U - sizeof(GF_CMD_HEADER)), &loadCali, sizeof(loadCali));
                        out->ntstatus    = TaSendLocked(ctx, sendIn, sendOut);
                        out->ta_status   = sendOut->ta_status;
                        out->ta_err_code = sendOut->err_code;
                        if (sendOut->out_len >= 0x28U) {
                            memcpy(&out->base_ready, sendOut->out_buf + 0x24U, sizeof(uint32_t));
                        }
                    } else {
                        out->ntstatus = STATUS_INSUFFICIENT_RESOURCES;
                    }
                    if (sendIn)  ExFreePoolWithTag(sendIn, kPoolTag);
                    if (sendOut) ExFreePoolWithTag(sendOut, kPoolTag);

                    KeMemoryBarrier();
                    const auto* b0a   = reinterpret_cast<const uint8_t*>(a0a.VirtualAddress);
                    const auto* b7000 = reinterpret_cast<const uint8_t*>(a7000.VirtualAddress);
                    for (uint32_t i = 0; i < 0x5000U; ++i) {
                        if (b0a[i] != 0U) ++out->nonzero_0a;
                    }
                    for (uint32_t i = 0; i < 0x1000U; ++i) {
                        if (b7000[i] != 0U) ++out->nonzero_7000;
                    }
                    memcpy(out->buf_0a_head, b0a, sizeof(out->buf_0a_head));
                    memcpy(out->buf_7000_head, b7000, sizeof(out->buf_7000_head));
                } else {
                    out->ntstatus = !NT_SUCCESS(s1) ? s1 : s2;
                }

                // Always deregister & free cleanly!
                if (reg7000) {
                    QCTREE_SMC_IN d{};
                    d.SmcId   = QSEOS_LISTENER_DEREG_SMC_ID;
                    d.ParamId = QSEOS_LISTENER_DEREG_PARAM_ID;
                    d.Args[0] = 0x7000ULL;
                    QCTREE_TZOS_OUT dro{};
                    (void)PassThroughTzOsLocked(ctx, &d, 0U, &dro);
                }
                if (reg0a) {
                    QCTREE_SMC_IN d{};
                    d.SmcId   = QSEOS_LISTENER_DEREG_SMC_ID;
                    d.ParamId = QSEOS_LISTENER_DEREG_PARAM_ID;
                    d.Args[0] = 0x0AULL;
                    QCTREE_TZOS_OUT dro{};
                    (void)PassThroughTzOsLocked(ctx, &d, 0U, &dro);
                }
                if (NT_SUCCESS(s2)) (void)MemShareFreeLocked(ctx, a7000.VirtualAddress, a7000.Cookie);
                if (NT_SUCCESS(s1)) (void)MemShareFreeLocked(ctx, a0a.VirtualAddress, a0a.Cookie);
            }
            status = STATUS_SUCCESS;
            bytesReturned = sizeof(*out);
        }
        break;
    }

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    WdfWaitLockRelease(ctx->OpLock);
    WdfRequestCompleteWithInformation(Request, status, bytesReturned);
}

static NTSTATUS EvtDevicePrepareHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated)
{
    UNREFERENCED_PARAMETER(ResourcesRaw);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    DEVICE_CONTEXT* ctx = GetDeviceContext(Device);
    WdfWaitLockAcquire(ctx->OpLock, nullptr);

    NTSTATUS st = InitTlmmPages(ctx);
    if (NT_SUCCESS(st)) {
        // Best-effort open QcTrEE now; if not ready yet, lazily retried on first TA IOCTL
        (void)EnsureTreeReadyLocked(ctx);
    }

    WdfWaitLockRelease(ctx->OpLock);
    return st;
}

static NTSTATUS EvtDeviceReleaseHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesTranslated)
{
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    DEVICE_CONTEXT* ctx = GetDeviceContext(Device);
    WdfWaitLockAcquire(ctx->OpLock, nullptr);

    if (ctx->OwnsCachedApp && ctx->CachedAppId != 0U && ctx->PassThroughOpen) {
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

    UnmapTlmmPages(ctx);
    WdfWaitLockRelease(ctx->OpLock);
    return STATUS_SUCCESS;
}

static NTSTATUS EvtDriverDeviceAdd(
    _In_ WDFDRIVER       Driver,
    _Inout_ PWDFDEVICE_INIT DeviceInit)
{
    UNREFERENCED_PARAMETER(Driver);

    DECLARE_CONST_UNICODE_STRING(devName, SPFP_DEVICE_NAME);
    DECLARE_CONST_UNICODE_STRING(dosName, SPFP_DOS_NAME);

    NTSTATUS st = WdfDeviceInitAssignName(DeviceInit, &devName);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    st = WdfDeviceInitAssignSDDLString(DeviceInit, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    WDF_PNPPOWER_EVENT_CALLBACKS pnp{};
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = EvtDevicePrepareHardware;
    pnp.EvtDeviceReleaseHardware = EvtDeviceReleaseHardware;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    WDF_OBJECT_ATTRIBUTES devAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&devAttr, DEVICE_CONTEXT);

    WDFDEVICE device = nullptr;
    st = WdfDeviceCreate(&DeviceInit, &devAttr, &device);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    DEVICE_CONTEXT* ctx = GetDeviceContext(device);
    memset(ctx, 0, sizeof(*ctx));
    ctx->Device = device;

    WDF_OBJECT_ATTRIBUTES lockAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT(&lockAttr);
    lockAttr.ParentObject = device;
    st = WdfWaitLockCreate(&lockAttr, &ctx->OpLock);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    st = WdfDeviceCreateSymbolicLink(device, &dosName);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    WDF_IO_QUEUE_CONFIG qCfg{};
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchSequential);
    qCfg.EvtIoDeviceControl = EvtIoDeviceControl;

    WDF_OBJECT_ATTRIBUTES qAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT(&qAttr);
    qAttr.ExecutionLevel = WdfExecutionLevelPassive;

    WDFQUEUE queue = nullptr;
    st = WdfIoQueueCreate(device, &qCfg, &qAttr, &queue);
    return st;
}

extern "C" NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath)
{
    WDF_DRIVER_CONFIG cfg{};
    WDF_DRIVER_CONFIG_INIT(&cfg, EvtDriverDeviceAdd);
    cfg.DriverPoolTag = kPoolTag;
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
