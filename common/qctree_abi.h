#pragma once
// SPDX-License-Identifier: MIT
//
// qctree_abi.h - Verified SM7325 QcTrEE.sys (TrEE miniport) kernel ABI.
// Grounded in ARM64 disassembly of QcTrEE.sys and WDK 10.0.28000.0 shared/trustedrt.h.

#include <stddef.h>
#include <stdint.h>

#ifdef _KERNEL_MODE
#include <ntddk.h>
#include <trustedrt.h>
#else
// Portable host-test mirror of WDK shared/trustedrt.h
#ifndef FILE_DEVICE_TRUST_ENV
#define FILE_DEVICE_TRUST_ENV 0x00000056U
#endif
#ifndef TRUSTED_RUNTIME_INTERFACE_VERSION_1
#define TRUSTED_RUNTIME_INTERFACE_VERSION_1 1U
#define TRUSTED_RUNTIME_INTERFACE_VERSION   TRUSTED_RUNTIME_INTERFACE_VERSION_1
#endif
typedef struct _SPFP_TR_SERVICE_REQUEST_MIRROR {
    uint32_t InterfaceVersion;
    uint32_t ServiceMajorVersion;
    uint32_t ServiceMinorVersion;
    uint32_t FunctionCode;
    uint64_t InputBuffer;
    uint64_t InputBufferSize;
    uint64_t OutputBuffer;
    uint64_t OutputBufferSize;
} SPFP_TR_SERVICE_REQUEST_MIRROR;

typedef struct _SPFP_TR_SERVICE_REQUEST_RESPONSE_MIRROR {
    uint32_t InterfaceVersion;
    uint32_t _pad;
    uint64_t BytesWritten;
} SPFP_TR_SERVICE_REQUEST_RESPONSE_MIRROR;
#endif

// Optional FunctionCode bit 15: pins executing thread to CPU 0 inside QcTrEE.sys
#define QCTREE_FUNC_PIN_CPU0            0x00008000UL

// Verified IOCTL numbers (matching WDK shared/trustedrt.h)
#define QCTREE_IOCTL_SERVICE_QUERY      0x00560000UL
#define QCTREE_IOCTL_EXECUTE_FUNCTION   0x00568004UL

#ifdef _KERNEL_MODE
// {AE865C08-4A07-404D-BE51-D9A0465E23E5} - PassThroughService (Enabled=1, KM-only)
DEFINE_GUID(GUID_QCTREE_PASSTHROUGH_SERVICE,
    0xAE865C08, 0x4A07, 0x404D, 0xBE, 0x51, 0xD9, 0xA0, 0x46, 0x5E, 0x23, 0xE5);

// {EB3C7242-1B1A-4D51-AB55-F268F018F860} - MemShareService (Enabled=1, KM-only)
DEFINE_GUID(GUID_QCTREE_MEMSHARE_SERVICE,
    0xEB3C7242, 0x1B1A, 0x4D51, 0xAB, 0x55, 0xF2, 0x68, 0xF0, 0x18, 0xF8, 0x60);

// {2A51AA84-2DFF-468C-9629-B50103B969D9} - Biometric OEM SecureApp (SDDL: BA/SY/UD)
DEFINE_GUID(GUID_QCTREE_BIOMETRIC_OEM_SERVICE,
    0x2A51AA84, 0x2DFF, 0x468C, 0x96, 0x29, 0xB5, 0x01, 0x03, 0xB9, 0x69, 0xD9);
#endif

// PassThroughService FunctionCodes (dispatch table @ 0x140056520)
enum {
    QCTREE_PASSTHROUGH_SIP_SYSCALL  = 0U, // In: 0x58, Out: 0x20
    QCTREE_PASSTHROUGH_TZOS_SYSCALL = 1U, // In: 0x58, Out: 0x18
};

// MemShareService FunctionCodes (dispatch table @ 0x1400565E0)
enum {
    QCTREE_MEMSHARE_ALLOC             = 0U, // In: 0x04, Out: 0x18
    QCTREE_MEMSHARE_FREE              = 1U, // In: 0x10, Out: 0x04
    QCTREE_MEMSHARE_SHMBRIDGE_CREATE  = 2U, // In: 0x30, Out: 0x10
    QCTREE_MEMSHARE_SHMBRIDGE_DELETE  = 3U, // In: 0x08, Out: 0x04
};

// Qualcomm SCM argument types & ParamId helpers
#define QCOM_SCM_VAL    0U
#define QCOM_SCM_RO     1U
#define QCOM_SCM_RW     2U
#define QCOM_SCM_BUFVAL 3U

#define QCOM_SCM_PARAM_ID_1(t0) \
    (1U | ((t0) << 4))
#define QCOM_SCM_PARAM_ID_2(t0, t1) \
    (2U | ((t0) << 4) | ((t1) << 6))
#define QCOM_SCM_PARAM_ID_3(t0, t1, t2) \
    (3U | ((t0) << 4) | ((t1) << 6) | ((t2) << 8))
#define QCOM_SCM_PARAM_ID_5(t0, t1, t2, t3, t4) \
    (5U | ((t0) << 4) | ((t1) << 6) | ((t2) << 8) | ((t3) << 10) | ((t4) << 12))

// Verified QSEE / TZOS SMC IDs & ParamIds
#define QSEOS_APP_START_SMC_ID          0x32000101U
#define QSEOS_APP_START_PARAM_ID        QCOM_SCM_PARAM_ID_3(QCOM_SCM_VAL, QCOM_SCM_VAL, QCOM_SCM_VAL) // 0x003

#define QSEOS_APP_SHUTDOWN_SMC_ID       0x32000102U
#define QSEOS_APP_SHUTDOWN_PARAM_ID     QCOM_SCM_PARAM_ID_1(QCOM_SCM_VAL)                             // 0x001

#define QSEOS_APP_LOOKUP_SMC_ID         0x32000103U
#define QSEOS_APP_LOOKUP_PARAM_ID       QCOM_SCM_PARAM_ID_2(QCOM_SCM_RW, QCOM_SCM_VAL)                // 0x022

#define QSEOS_REG_LOG_BUF_SMC_ID        0x32000106U
#define QSEOS_REG_LOG_BUF_PARAM_ID      QCOM_SCM_PARAM_ID_2(QCOM_SCM_RW, QCOM_SCM_VAL)                // 0x022

#define QSEOS_LISTENER_REG_SMC_ID       0x32000206U
#define QSEOS_LISTENER_REG_PARAM_ID     QCOM_SCM_PARAM_ID_3(QCOM_SCM_VAL, QCOM_SCM_RW, QCOM_SCM_VAL)  // 0x083

#define QSEOS_LISTENER_DEREG_SMC_ID     0x32000202U
#define QSEOS_LISTENER_DEREG_PARAM_ID   QCOM_SCM_PARAM_ID_1(QCOM_SCM_VAL)                             // 0x001

#define QSEOS_LISTENER_RSP_SMC_ID       0x32000203U
#define QSEOS_LISTENER_RSP_PARAM_ID     QCOM_SCM_PARAM_ID_2(QCOM_SCM_VAL, QCOM_SCM_VAL)               // 0x002

#define QSEOS_RESULT_INCOMPLETE         1ULL

#define TZ_INFO_GET_FEATURE_VER_SMC_ID   0x02000603U
#define TZ_INFO_GET_FEATURE_VER_PARAM_ID QCOM_SCM_PARAM_ID_1(QCOM_SCM_VAL)                            // 0x001

#define QSEOS_APP_SEND_DATA_SMC_ID      0x30000001U
#define QSEOS_APP_SEND_DATA_PARAM_ID    QCOM_SCM_PARAM_ID_5(QCOM_SCM_VAL, QCOM_SCM_RW, QCOM_SCM_VAL, QCOM_SCM_RW, QCOM_SCM_VAL) // 0x885

#define QSEOS_RESP_APP_ID               0x0000EE01ULL

#define QCOM_VMID_HLOS                  3U
#define QCOM_PERM_R                     4U
#define QCOM_PERM_W                     2U
#define QCOM_PERM_RW                    6U

#pragma pack(push, 1)
typedef struct _QCTREE_SMC_IN {
    uint32_t SmcId;      // +0x00
    uint32_t ParamId;    // +0x04
    uint64_t Args[10];   // +0x08..+0x57
} QCTREE_SMC_IN;

typedef struct _QCTREE_SIP_OUT {
    uint64_t Results[4]; // +0x00..+0x1F
} QCTREE_SIP_OUT;

typedef struct _QCTREE_TZOS_OUT {
    uint64_t Result;       // +0x00 (0 = success)
    uint64_t ResponseType; // +0x08 (0xEE01 = QSEOS_RESULT_SUCCESS / app_id)
    uint64_t Data;         // +0x10 (app_id on start/lookup)
} QCTREE_TZOS_OUT;

typedef struct _QCTREE_MEMSHARE_ALLOC_IN {
    uint32_t Size;             // +0x00 (> 0)
} QCTREE_MEMSHARE_ALLOC_IN;

typedef struct _QCTREE_MEMSHARE_ALLOC_OUT {
    uint64_t VirtualAddress;   // +0x00 (non-cached kernel VA in QcTrEE SMB)
    uint32_t AllocatedSize;    // +0x08
    uint32_t Cookie;           // +0x0C (RtlRandomEx ownership token, required for Free)
    uint64_t PhysicalAddress;  // +0x10 (guaranteed <= 0xFFFFFFFF, in boot SHM bridge)
} QCTREE_MEMSHARE_ALLOC_OUT;

typedef struct _QCTREE_MEMSHARE_FREE_IN {
    uint64_t VirtualAddress;   // +0x00
    uint32_t Cookie;           // +0x08 (must match Alloc Cookie!)
    uint32_t Reserved;         // +0x0C (0)
} QCTREE_MEMSHARE_FREE_IN;

typedef struct _QCTREE_VMID_PERM {
    uint32_t Vmid;             // +0x00 (QCOM_VMID_HLOS = 3)
    uint32_t Perm;             // +0x04 (QCOM_PERM_RW = 6)
} QCTREE_VMID_PERM;

typedef struct _QCTREE_SHMBRIDGE_CREATE_IN {
    uint64_t PhysAddr;         // +0x00 (4 KiB aligned)
    uint64_t DestPhysAddr;     // +0x08 (0 -> defaults to PhysAddr; else 4 KiB aligned)
    uint32_t Size;             // +0x10 (4 KiB aligned)
    uint32_t NumVmids;         // +0x14 (1..4)
    uint64_t VmidPermArrayPtr; // +0x18 (kernel pointer to QCTREE_VMID_PERM[NumVmids])
    uint32_t Flags;            // +0x20 (0 for standard HLOS RW)
    uint32_t Reserved0;        // +0x24
    uint64_t Reserved1;        // +0x28
} QCTREE_SHMBRIDGE_CREATE_IN;

typedef struct _QCTREE_SHMBRIDGE_CREATE_OUT {
    int32_t  Status;           // +0x00 (NTSTATUS)
    uint32_t Reserved;         // +0x04
    uint64_t BridgeHandle;     // +0x08
} QCTREE_SHMBRIDGE_CREATE_OUT;

typedef struct _QCTREE_SHMBRIDGE_DELETE_IN {
    uint64_t BridgeHandle;     // +0x00
} QCTREE_SHMBRIDGE_DELETE_IN;
#pragma pack(pop)

#ifdef __cplusplus
#ifdef _KERNEL_MODE
static_assert(sizeof(TR_SERVICE_REQUEST)          == 0x30, "TR_SERVICE_REQUEST size");
static_assert(sizeof(TR_SERVICE_REQUEST_RESPONSE) == 0x10, "TR_SERVICE_REQUEST_RESPONSE size");
static_assert(IOCTL_TR_EXECUTE_FUNCTION == QCTREE_IOCTL_EXECUTE_FUNCTION, "IOCTL_TR_EXECUTE_FUNCTION");
#else
static_assert(sizeof(SPFP_TR_SERVICE_REQUEST_MIRROR)          == 0x30, "TR_SERVICE_REQUEST mirror size");
static_assert(sizeof(SPFP_TR_SERVICE_REQUEST_RESPONSE_MIRROR) == 0x10, "TR_SERVICE_REQUEST_RESPONSE mirror size");
#endif
static_assert(sizeof(QCTREE_SMC_IN)               == 0x58, "QCTREE_SMC_IN size");
static_assert(sizeof(QCTREE_SIP_OUT)              == 0x20, "QCTREE_SIP_OUT size");
static_assert(sizeof(QCTREE_TZOS_OUT)             == 0x18, "QCTREE_TZOS_OUT size");
static_assert(sizeof(QCTREE_MEMSHARE_ALLOC_IN)    == 0x04, "QCTREE_MEMSHARE_ALLOC_IN size");
static_assert(sizeof(QCTREE_MEMSHARE_ALLOC_OUT)   == 0x18, "QCTREE_MEMSHARE_ALLOC_OUT size");
static_assert(sizeof(QCTREE_MEMSHARE_FREE_IN)     == 0x10, "QCTREE_MEMSHARE_FREE_IN size");
static_assert(sizeof(QCTREE_VMID_PERM)            == 0x08, "QCTREE_VMID_PERM size");
static_assert(sizeof(QCTREE_SHMBRIDGE_CREATE_IN)  == 0x30, "QCTREE_SHMBRIDGE_CREATE_IN size");
static_assert(sizeof(QCTREE_SHMBRIDGE_CREATE_OUT) == 0x10, "QCTREE_SHMBRIDGE_CREATE_OUT size");
static_assert(sizeof(QCTREE_SHMBRIDGE_DELETE_IN)  == 0x08, "QCTREE_SHMBRIDGE_DELETE_IN size");
static_assert(QSEOS_APP_START_PARAM_ID            == 0x003U, "APP_START ParamId");
static_assert(QSEOS_APP_SHUTDOWN_PARAM_ID         == 0x001U, "APP_SHUTDOWN ParamId");
static_assert(QSEOS_APP_LOOKUP_PARAM_ID           == 0x022U, "APP_LOOKUP ParamId");
static_assert(QSEOS_APP_SEND_DATA_PARAM_ID        == 0x885U, "APP_SEND_DATA ParamId");
#endif
