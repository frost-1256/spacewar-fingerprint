#pragma once
// SPDX-License-Identifier: MIT
//
// spacewar_wbf_abi.h - Locked shared contract between:
//   1. SpacewarFpWbdi.sys        (WBDI Biometric KMDF driver + FOD control device)
//   2. SpacewarEngineAdapter.dll (WBF Engine Adapter plug-in for WbioSrvc)
//   3. SpacewarFodOverlay.exe    (LocalSystem FOD overlay service for Default & Winlogon desktops)

#include <stddef.h>
#include <stdint.h>

#ifdef _KERNEL_MODE
#include <ntddk.h>
#include <winbio_types.h>
#include <winbio_ioctl.h>
#elif defined(_WIN32)
#include <windows.h>
#include <winioctl.h>
#include <winbio_types.h>
#include <winbio_ioctl.h>
#endif

// ============================================================================
// Shared Identifiers & Constants
// ============================================================================

#define SPFP_WBF_ABI_VERSION          1U
#define SPFP_WBF_SAMPLE_MAGIC         0x50465053U // 'SPFP'
#define SPFP_WBF_TEMPLATE_MAGIC       0x54504653U // 'SFPT'
#define SPFP_WBF_MAX_ENUM_FINGERS     10U

// WBF Database GUID registered in SpacewarFpWbdi.inf & WbioSrvc\Databases
#define SPFP_WBF_DATABASE_GUID_WSTR   L"{7C4A8E10-9F5B-4B6D-8E2A-314159265359}"

// Control device exposed by SpacewarFpWbdi.sys for SpacewarFodOverlay.exe
// (Non-exclusive, SDDL_DEVOBJ_SYS_ALL_ADM_ALL so WbioSrvc's exclusive WBDI handle never conflicts)
#define SPFP_FOD_CTRL_DEVICE_NAME     L"\\Device\\SpacewarFpFodCtrl"
#define SPFP_FOD_CTRL_DOS_NAME        L"\\DosDevices\\SpacewarFpFodCtrl"
#define SPFP_FOD_CTRL_USER_PATH       L"\\\\.\\SpacewarFpFodCtrl"

#define FILE_DEVICE_SPFP_FOD          0x8F11U

#define IOCTL_SPFP_FOD_WAIT_STATE \
    CTL_CODE(FILE_DEVICE_SPFP_FOD, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_SPFP_FOD_TRIGGER \
    CTL_CODE(FILE_DEVICE_SPFP_FOD, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_SPFP_FOD_CANCEL \
    CTL_CODE(FILE_DEVICE_SPFP_FOD, 0x802, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_SPFP_FOD_GET_STATE \
    CTL_CODE(FILE_DEVICE_SPFP_FOD, 0x803, METHOD_BUFFERED, FILE_READ_ACCESS)

// Vendor IOCTLs exposed on the WBDI PnP FDO (callable via Pipeline->EngineHandle)
#define IOCTL_SPFP_WBF_ENROLL_BEGIN \
    CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPFP_WBF_ENROLL_COMMIT \
    CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPFP_WBF_ENROLL_DISCARD \
    CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPFP_WBF_REMOVE_FINGER \
    CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPFP_WBF_ENUMERATE \
    CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)

// Goodix GW9578 remove command size (0x78 = 120 B, verified at goodixfp64.mbn 0x32a0)
#define GF_CMD_BIO_REMOVE_LEN         0x78U
#define GF_CMD_BIO_ENUMERATE_LEN      0x70U

// FOD Overlay visual feedback states
enum SPFP_FOD_FEEDBACK : uint32_t {
    SPFP_FOD_FB_IDLE        = 0U,
    SPFP_FOD_FB_ARMED       = 1U,
    SPFP_FOD_FB_CAPTURING   = 2U,
    SPFP_FOD_FB_OK          = 3U,
    SPFP_FOD_FB_RETRY       = 4U,
    SPFP_FOD_FB_NO_MATCH    = 5U,
    SPFP_FOD_FB_MATCHED     = 6U,
    SPFP_FOD_FB_ENROLL_DONE = 7U,
};

// Sample payload flags
#define SPFP_SAMPLE_FLAG_ENROLL       0x00000001U
#define SPFP_SAMPLE_FLAG_AUTH         0x00000002U

// ============================================================================
// Wire Structs
// ============================================================================

#pragma pack(push, 4)

typedef struct _SPFP_FOD_WAIT_IN {
    uint32_t last_seen_seq;
} SPFP_FOD_WAIT_IN;

typedef struct _SPFP_FOD_STATE {
    uint32_t seq;
    uint32_t armed;       // 1 = WBDI IOCTL_BIOMETRIC_CAPTURE_DATA is pending
    uint32_t purpose;     // WINBIO_BIR_PURPOSE (0x01=VERIFY, 0x02=IDENTIFY, 0x04/0x08/0x10=ENROLL)
    uint32_t feedback;    // SPFP_FOD_FEEDBACK
    int32_t  last_err;    // Goodix TA err_code from last capture
    uint32_t samples_rem; // remaining samples in enroll (0..20)
    uint32_t matched_fid; // non-zero on match / enroll
    uint32_t reserved;
} SPFP_FOD_STATE;

typedef struct _SPFP_FOD_TRIGGER_IN {
    uint32_t seq;         // must match current armed seq (0 = accept any armed capture)
    uint32_t flags;       // reserved (0)
} SPFP_FOD_TRIGGER_IN;

typedef struct _SPFP_FOD_TRIGGER_OUT {
    int32_t  ntstatus;
    int32_t  gf_err;
    uint32_t feedback;    // SPFP_FOD_FEEDBACK
    uint32_t fid;
    uint32_t samples_rem;
    uint32_t completed_capture; // 1 = completed a pending WBDI capture request
} SPFP_FOD_TRIGGER_OUT;

typedef struct _SPFP_WBF_GID_IN {
    uint32_t gid;
} SPFP_WBF_GID_IN;

typedef struct _SPFP_WBF_FINGER_IN {
    uint32_t gid;
    uint32_t fid;
} SPFP_WBF_FINGER_IN;

typedef struct _SPFP_WBF_CMD_OUT {
    int32_t  ntstatus;
    int32_t  gf_err;
    uint32_t fid;
    uint32_t extra;
} SPFP_WBF_CMD_OUT;

typedef struct _SPFP_WBF_ENUM_OUT {
    int32_t  ntstatus;
    int32_t  gf_err;
    uint32_t count;
    uint32_t reserved;
    uint32_t gids[SPFP_WBF_MAX_ENUM_FINGERS];
    uint32_t fids[SPFP_WBF_MAX_ENUM_FINGERS];
} SPFP_WBF_ENUM_OUT;

// Placed in StandardDataBlock of WINBIO_BIR produced by IOCTL_BIOMETRIC_CAPTURE_DATA
typedef struct _SPFP_WBF_SAMPLE_PAYLOAD {
    uint32_t magic;       // SPFP_WBF_SAMPLE_MAGIC
    uint32_t version;     // SPFP_WBF_ABI_VERSION
    uint32_t purpose;     // WINBIO_BIR_PURPOSE
    int32_t  gf_err;      // Goodix TA err_code (0 = GF_SUCCESS)
    uint32_t gid;         // Goodix group ID (0)
    uint32_t fid;         // enrolling fid or matched fid (0 if no match)
    uint32_t samples_rem; // enroll samples remaining (0..20)
    uint32_t flags;       // SPFP_SAMPLE_FLAG_*
} SPFP_WBF_SAMPLE_PAYLOAD;

// Stored inside Microsoft WinBioStorageAdapter.dll TemplateBlob (16 bytes)
typedef struct _SPFP_WBF_TEMPLATE_BLOB {
    uint32_t magic;       // SPFP_WBF_TEMPLATE_MAGIC
    uint32_t version;     // SPFP_WBF_ABI_VERSION
    uint32_t gid;         // Goodix group ID (0)
    uint32_t fid;         // Goodix TA finger ID
} SPFP_WBF_TEMPLATE_BLOB;

#pragma pack(pop)

#if defined(_KERNEL_MODE) || defined(_WIN32)
typedef struct _SPFP_WBF_BIR_PACKET {
    WINBIO_BIR              bir;
    WINBIO_BIR_HEADER       hdr;
    SPFP_WBF_SAMPLE_PAYLOAD sample;
} SPFP_WBF_BIR_PACKET;

static inline bool spfp_wbf_purpose_is_enroll(WINBIO_BIR_PURPOSE p) {
    return (p == WINBIO_PURPOSE_ENROLL ||
            p == WINBIO_PURPOSE_ENROLL_FOR_VERIFICATION ||
            p == WINBIO_PURPOSE_ENROLL_FOR_IDENTIFICATION);
}

static inline void spfp_wbf_init_bir_packet(
    SPFP_WBF_BIR_PACKET* pkt,
    WINBIO_BIR_PURPOSE purpose,
    int32_t gf_err,
    uint32_t gid,
    uint32_t fid,
    uint32_t samples_rem)
{
    memset(pkt, 0, sizeof(*pkt));

    pkt->bir.HeaderBlock.Offset       = static_cast<ULONG>(offsetof(SPFP_WBF_BIR_PACKET, hdr));
    pkt->bir.HeaderBlock.Size         = static_cast<ULONG>(sizeof(WINBIO_BIR_HEADER));
    pkt->bir.StandardDataBlock.Offset = static_cast<ULONG>(offsetof(SPFP_WBF_BIR_PACKET, sample));
    pkt->bir.StandardDataBlock.Size   = static_cast<ULONG>(sizeof(SPFP_WBF_SAMPLE_PAYLOAD));

    pkt->hdr.ValidFields =
        WINBIO_BIR_FIELD_BIOMETRIC_SUBTYPE |
        WINBIO_BIR_FIELD_BIOMETRIC_PURPOSE |
        WINBIO_BIR_FIELD_QUALITY;
    pkt->hdr.HeaderVersion       = WINBIO_CBEFF_HEADER_VERSION;
    pkt->hdr.PatronHeaderVersion = WINBIO_PATRON_HEADER_VERSION;
    pkt->hdr.DataFlags           = WINBIO_DATA_FLAG_RAW;
    pkt->hdr.Type                = WINBIO_TYPE_FINGERPRINT;
    pkt->hdr.Subtype             = WINBIO_SUBTYPE_NO_INFORMATION;
    pkt->hdr.Purpose             = purpose;
    pkt->hdr.DataQuality         = (gf_err == 0) ? 90 : 10;
    pkt->hdr.BiometricDataFormat.Owner = WINBIO_ANSI_381_FORMAT_OWNER;
    pkt->hdr.BiometricDataFormat.Type  = WINBIO_ANSI_381_FORMAT_TYPE;

    pkt->sample.magic       = SPFP_WBF_SAMPLE_MAGIC;
    pkt->sample.version     = SPFP_WBF_ABI_VERSION;
    pkt->sample.purpose     = static_cast<uint32_t>(purpose);
    pkt->sample.gf_err      = gf_err;
    pkt->sample.gid         = gid;
    pkt->sample.fid         = fid;
    pkt->sample.samples_rem = samples_rem;
    pkt->sample.flags       = spfp_wbf_purpose_is_enroll(purpose)
                                ? SPFP_SAMPLE_FLAG_ENROLL
                                : SPFP_SAMPLE_FLAG_AUTH;
}

static inline WINBIO_REJECT_DETAIL spfp_wbf_gf_err_to_reject_detail(int32_t gf_err) {
    switch (gf_err) {
        case 1013: return WINBIO_FP_TOO_SHORT;      // GF_ERROR_ACQUIRED_PARTIAL
        case 1014: return WINBIO_FP_POOR_QUALITY;   // GF_ERROR_ACQUIRED_IMAGER_DIRTY
        case 1047: return WINBIO_FP_TOO_SKEWED;     // GF_ERROR_DUPLICATE_AREA
        case 1054: return WINBIO_FP_TOO_FAST;       // GF_ERROR_INVALID_FINGER_PRESS
        default:   return WINBIO_FP_POOR_QUALITY;
    }
}
#endif

#ifdef __cplusplus
static_assert(sizeof(SPFP_WBF_SAMPLE_PAYLOAD) == 32, "SPFP_WBF_SAMPLE_PAYLOAD size");
static_assert(sizeof(SPFP_WBF_TEMPLATE_BLOB)  == 16, "SPFP_WBF_TEMPLATE_BLOB size");
#endif
