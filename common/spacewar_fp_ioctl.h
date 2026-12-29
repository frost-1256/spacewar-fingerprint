#pragma once
// SPDX-License-Identifier: MIT
//
// spacewar_fp_ioctl.h - Shared IOCTL contract between SpacewarFpBridge.sys and user-mode tools.

#include <stdint.h>

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#include <winioctl.h>
#endif

#define SPFP_DEVICE_NAME        L"\\Device\\SpacewarFpBridge"
#define SPFP_DOS_NAME           L"\\DosDevices\\SpacewarFpBridge"
#define SPFP_USER_PATH          L"\\\\.\\SpacewarFpBridge"

#define SPFP_ABI_VERSION        1U
#define FILE_DEVICE_SPFP        0x8F10U

#define IOCTL_SPFP_GET_STATUS \
    CTL_CODE(FILE_DEVICE_SPFP, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_SPFP_GPIO_POWER \
    CTL_CODE(FILE_DEVICE_SPFP, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_SPFP_GPIO_RESET \
    CTL_CODE(FILE_DEVICE_SPFP, 0x802, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_SPFP_GPIO_STATE \
    CTL_CODE(FILE_DEVICE_SPFP, 0x803, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_SPFP_TA_LOOKUP \
    CTL_CODE(FILE_DEVICE_SPFP, 0x804, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_SPFP_TA_LOAD \
    CTL_CODE(FILE_DEVICE_SPFP, 0x805, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_SPFP_TA_UNLOAD \
    CTL_CODE(FILE_DEVICE_SPFP, 0x806, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_SPFP_TA_SEND \
    CTL_CODE(FILE_DEVICE_SPFP, 0x807, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_SPFP_TZ_LOG_REG \
    CTL_CODE(FILE_DEVICE_SPFP, 0x808, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_SPFP_TZ_LOG_READ \
    CTL_CODE(FILE_DEVICE_SPFP, 0x809, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_SPFP_PROBE_LISTENER \
    CTL_CODE(FILE_DEVICE_SPFP, 0x80A, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_SPFP_TEST_FS_TRIGGER \
    CTL_CODE(FILE_DEVICE_SPFP, 0x80B, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#define SPFP_MAX_IO_PAYLOAD     4096U
#define SPFP_MAX_TA_LOG_BYTES   8192U
#define SPFP_MAX_CMD_BUF_LEN    65536U
#define SPFP_MAX_PATH_CHARS     260U

#pragma pack(push, 4)
typedef struct _SPFP_PIN_SNAPSHOT {
    uint32_t pin;
    uint32_t ctl;
    uint32_t io;
    uint32_t oe;
    uint32_t mux;
    uint32_t in_val;
    uint32_t out_val;
} SPFP_PIN_SNAPSHOT;

typedef struct _SPFP_GPIO_STATE {
    uint32_t          tlmm_mapped;
    SPFP_PIN_SNAPSHOT power; // GPIO 2
    SPFP_PIN_SNAPSHOT reset; // GPIO 61
    SPFP_PIN_SNAPSHOT irq;   // GPIO 34
} SPFP_GPIO_STATE;

typedef struct _SPFP_GCC_QUP1_S6_RO {
    uint32_t valid;
    uint32_t vote0;        // 0x00152000 (bit 13 = 0x2000 is gcc_qupv3_wrap1_s6_clk)
    uint32_t vote2;        // 0x00152008 (bits 18..21 = 0x3C0000 is QUP1 wrapper)
    uint32_t qup1_m_ahb;   // 0x00118004
    uint32_t qup1_s_ahb;   // 0x00118008
    uint32_t qup1_core;    // 0x00123138
    uint32_t qup1_core_2x; // 0x00123140
    uint32_t s6_cbcr;      // 0x0011872C (bit 31 = CLK_OFF)
    uint32_t s6_cmd_rcgr;  // 0x00118730 (bit 31 = ROOT_OFF)
    uint32_t s6_cfg_rcgr;  // 0x00118734
    uint32_t s6_dfs_stat;  // 0x00118744
} SPFP_GCC_QUP1_S6_RO;

typedef struct _SPFP_STATUS {
    uint32_t            abi_version;
    uint32_t            tlmm_mapped;
    uint32_t            passthrough_open;
    uint32_t            memshare_open;
    uint32_t            cmd_buf_allocated;
    uint32_t            cmd_buf_size;
    uint64_t            cmd_buf_phys_addr;
    uint32_t            cached_app_id;
    uint32_t            owns_cached_app;
    uint32_t            seq_num;
    int32_t             last_ntstatus;
    SPFP_GPIO_STATE     gpio;
    SPFP_GCC_QUP1_S6_RO gcc;
    uint32_t            fs_listeners_ready;
    uint32_t            fs0a_calls;
    uint32_t            gpfs7000_calls;
    uint32_t            unknown_listener_calls;
    uint32_t            last_listener_id;
    uint32_t            last_fs_cmd_id;
    char                last_fs_path[128];
} SPFP_STATUS;

typedef struct _SPFP_GPIO_POWER_IN {
    uint32_t enable;       // 0 = LOW (off), non-zero = HIGH (on)
    uint32_t settle_ms;    // optional post-write delay (clamped to 0..500 ms)
} SPFP_GPIO_POWER_IN;

typedef struct _SPFP_GPIO_RESET_IN {
    uint32_t low_ms;       // 0 -> default 11 ms (clamped 1..200 ms)
    uint32_t post_high_ms; // 0 -> default 10 ms (clamped 0..500 ms)
} SPFP_GPIO_RESET_IN;

typedef struct _SPFP_TA_LOOKUP_IN {
    char     app_name[64]; // empty -> "fingerprint"
    uint32_t pin_cpu0;     // non-zero -> OR QCTREE_FUNC_PIN_CPU0
} SPFP_TA_LOOKUP_IN;

typedef struct _SPFP_TA_LOOKUP_OUT {
    int32_t  ntstatus;
    uint32_t app_id;
    uint64_t tz_result;
    uint64_t tz_resp_type;
    uint64_t tz_data;
} SPFP_TA_LOOKUP_OUT;

typedef struct _SPFP_TA_LOAD_IN {
    uint16_t nt_path[SPFP_MAX_PATH_CHARS]; // e.g. L"\\??\\C:\\DriverData\\goodixfp64.mbn"
    uint32_t pin_cpu0;
    uint32_t reuse_if_loaded;              // non-zero -> lookup "fingerprint" first
} SPFP_TA_LOAD_IN;

typedef struct _SPFP_TA_LOAD_OUT {
    int32_t  ntstatus;
    uint32_t app_id;
    uint32_t file_size;
    uint32_t used_shmbridge_fallback;
    uint32_t reused_existing;
    uint32_t reserved;
    uint64_t img_phys_addr;
    uint64_t tz_result;
    uint64_t tz_resp_type;
    uint64_t tz_data;
} SPFP_TA_LOAD_OUT;

typedef struct _SPFP_TA_UNLOAD_IN {
    uint32_t app_id;       // 0 -> use cached_app_id
    uint32_t pin_cpu0;
} SPFP_TA_UNLOAD_IN;

typedef struct _SPFP_TA_UNLOAD_OUT {
    int32_t  ntstatus;
    uint32_t unloaded_app_id;
    uint64_t tz_result;
    uint64_t tz_resp_type;
    uint64_t tz_data;
} SPFP_TA_UNLOAD_OUT;

typedef struct _SPFP_TA_SEND_IN {
    uint32_t app_id;                       // 0 -> use cached_app_id
    uint32_t target_id;                    // e.g. 1003 (TEST), 1002 (SENSOR)
    uint32_t cmd_id;                       // e.g. 7 (GET_VERSION), 1 (DETECT_SENSOR)
    uint32_t cmd_buf_len;                  // total inner struct size (>= 28, <= 65536)
    uint32_t log_dump_level;               // 0 = off; non-zero captures TA internal log tail
    uint32_t pin_cpu0;                     // non-zero -> OR QCTREE_FUNC_PIN_CPU0
    uint32_t in_payload_len;               // bytes copied at +0x1C (<= SPFP_MAX_IO_PAYLOAD - 28)
    uint32_t reserved;
    uint8_t  in_payload[SPFP_MAX_IO_PAYLOAD];
} SPFP_TA_SEND_IN;

typedef struct _SPFP_TA_SEND_OUT {
    int32_t  ntstatus;
    int32_t  ta_status;                    // GF_QSEE_CMD_64.ta_status (+0x1C)
    int32_t  err_code;                     // GF_CMD_HEADER.err_code (+0x0C)
    uint32_t reset_flag;                   // GF_CMD_HEADER.reset_flag (+0x00)
    uint32_t seq_num;
    uint32_t out_len;                      // bytes copied into out_buf (<= SPFP_MAX_IO_PAYLOAD)
    uint32_t log_len;                      // bytes copied into log_buf (<= SPFP_MAX_TA_LOG_BYTES)
    uint32_t reserved;
    uint64_t tz_result;
    uint64_t tz_resp_type;
    uint64_t tz_data;
    uint8_t  out_buf[SPFP_MAX_IO_PAYLOAD]; // starts with 28-byte GF_CMD_HEADER + payload
    char     log_buf[SPFP_MAX_TA_LOG_BYTES];
} SPFP_TA_SEND_OUT;
typedef struct _SPFP_TZ_LOG_REG_OUT {
    int32_t  ntstatus;
    uint32_t buf_size;
    uint64_t buf_phys_addr;
    uint64_t tz_result;
    uint64_t tz_resp_type;
    uint64_t tz_data;
} SPFP_TZ_LOG_REG_OUT;

typedef struct _SPFP_TZ_LOG_READ_OUT {
    int32_t  ntstatus;
    uint32_t bytes_copied;
    uint8_t  data[SPFP_MAX_TA_LOG_BYTES];
} SPFP_TZ_LOG_READ_OUT;

typedef struct _SPFP_PROBE_LISTENER_IN {
    uint32_t listener_id;  // e.g. 0x0A, 0x7000, 0x7099
    uint32_t do_reg_probe; // non-zero -> attempt 0x32000206 & immediately 0x32000202 if it succeeded
} SPFP_PROBE_LISTENER_IN;

typedef struct _SPFP_PROBE_LISTENER_OUT {
    int32_t  ntstatus_feat;
    int32_t  ntstatus_reg;
    int32_t  ntstatus_dereg;
    uint32_t did_dereg;
    uint64_t probe_pa;
    uint64_t feat_res[4];
    uint64_t reg_tz_result;
    uint64_t reg_tz_resp_type;
    uint64_t reg_tz_data;
    uint64_t dereg_tz_result;
    uint64_t dereg_tz_resp_type;
    uint64_t dereg_tz_data;
} SPFP_PROBE_LISTENER_OUT;

typedef struct _SPFP_TEST_FS_TRIGGER_OUT {
    int32_t  ntstatus;
    int32_t  reg_0a_nt;
    int32_t  reg_7000_nt;
    int32_t  ta_err_code;
    int32_t  ta_status;
    uint32_t base_ready;
    uint64_t reg_0a_tz_res;
    uint64_t reg_7000_tz_res;
    uint64_t pa_0a;
    uint64_t pa_7000;
    uint32_t nonzero_0a;
    uint32_t nonzero_7000;
    uint8_t  buf_0a_head[256];
    uint8_t  buf_7000_head[256];
} SPFP_TEST_FS_TRIGGER_OUT;
#pragma pack(pop)
