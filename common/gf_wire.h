#pragma once
// SPDX-License-Identifier: MIT
//
// gf_wire.h - Pure C/C++ Goodix GW9578 (goodixfp64) QSEECom outer & inner wire codec.
// Grounded in ARM64 disassembly of goodixfp64.b02 and libgf_hal.so + live HW verification.
// Zero WDK dependencies so host ASan unit tests, KMDF driver, and CLI/FOD tools share exact structs.

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GOODIX_TA_APP_NAME              "fingerprint"
#define GOODIX_TA_APP_NAME_LEN          11U
#define GOODIX_TA_UNIFIED_MBN_SIZE      13410637U  // Exact reassembled goodixfp64.{mdt,b00..b07}
#define GOODIX_TA_LOG_TAIL_BYTES        0x8000U    // 32 KiB tail required when log_dump_level != 0
#define GOODIX_TA_MIN_OUTER_LEN         0x28U      // tz_app_cmd_handler checks req_len > 0x27
#define GOODIX_TA_OUTER_CMD_LEN         0x40U      // Standard 64-byte QSEECom control block

// Spacewar (Nothing Phone 1) RM692E5 UDFPS geometry (1080x2400 portrait)
#define SPFP_FOD_CENTER_X               540
#define SPFP_FOD_CENTER_Y               2170
#define SPFP_FOD_RADIUS                 94

// Target IDs verified from goodixfp64 GOT/dispatch table (0xC952C0..0xC95338)
enum {
    GF_TARGET_BIO           = 1000U, // fpcore (0x3E8)
    GF_TARGET_ALGO          = 1001U, // Shenzhen algo (0x3E9)
    GF_TARGET_SENSOR        = 1002U, // GW9578 sensor / SPI14 (0x3EA)
    GF_TARGET_PRODUCT_TEST  = 1003U, // Factory / GET_VERSION / UNTRUST_ENROLL (0x3EB)
    GF_TARGET_DUMP          = 1004U, // Dump/diagnostic module (0x3EC)
    GF_TARGET_EXT           = 1012U, // Auxiliary module (0x3F4)
};

// Command IDs under GF_TARGET_SENSOR (1002)
enum {
    GF_CMD_SENSOR_PRE_DETECT        = 0U,  // min len = 0x1C (28 B)
    GF_CMD_SENSOR_DETECT            = 1U,  // min len = 0x2C (44 B); writes 16 B gf_sensor_info @ +0x1C
    GF_CMD_SENSOR_INIT              = 2U,  // min len = 0x70 (112 B)
    GF_CMD_SENSOR_CAPTURE_IMAGE     = 3U,  // len = 0x28 (40 B): +0x1C=flag, +0x20=mode (1=enroll, 2=auth)
    GF_CMD_SENSOR_GET_IRQ_TYPE      = 5U,
    GF_CMD_SENSOR_SLEEP             = 8U,  // calls gf_spi_close
    GF_CMD_SENSOR_WAKEUP            = 9U,  // min len = 0x20 (32 B); calls gf_spi_open(14)
    GF_CMD_SENSOR_STOP_CAPTURE      = 11U,
    GF_CMD_SENSOR_RESET             = 13U,
    GF_CMD_SENSOR_SET_EXPO          = 14U,
};

// Capture modes for GF_CMD_SENSOR_CAPTURE_IMAGE (1002, 3)
enum {
    GF_CAPTURE_MODE_ENROLL          = 1,
    GF_CAPTURE_MODE_AUTH            = 2,
};

// Command IDs under GF_TARGET_ALGO (1001)
enum {
    GF_CMD_ALGO_INIT                = 0U,  // len = 512
    GF_CMD_ALGO_ENROLL_IMAGE        = 1U,  // len = 0x30 (48 B)
    GF_CMD_ALGO_AUTH_IMAGE          = 2U,  // len = 0x9C (156 B)
};

// Command IDs under GF_TARGET_PRODUCT_TEST (1003)
enum {
    GF_CMD_TEST_UNTRUST_ENROLL_EN   = 3U,  // len = 0x20 (32 B): +0x1C = uint32_t enable (1=bypass HAT)
    GF_CMD_TEST_GET_VERSION         = 7U,  // min len = 0x298 (664 B); works after SENSOR_INIT + ALGO_INIT
    GF_CMD_TEST_GET_CONFIG          = 9U,
    GF_CMD_TEST_GET_SENSOR_INFO     = 16U,
    GF_CMD_TEST_FACTORY_INIT        = 19U,
    GF_CMD_TEST_FACTORY_EXIT        = 20U,
};

// Command IDs under GF_TARGET_BIO (1000)
enum {
    GF_CMD_BIO_SET_ACTIVE_GROUP     = 0U,  // len = 0x120 (288 B): +0x1C=gid, +0x20=path[256]
    GF_CMD_BIO_AUTHENTICATE         = 1U,  // len = 0x30  (48 B):  +0x1C=gid, +0x20=op_id
    GF_CMD_BIO_PRE_ENROLL           = 2U,
    GF_CMD_BIO_ENROLL               = 3U,  // len = 0x6C  (108 B): +0x1C=gid, +0x20=0, +0x21=hat[69]
    GF_CMD_BIO_POST_ENROLL          = 4U,
    GF_CMD_BIO_GET_AUTH_ID          = 5U,
    GF_CMD_BIO_REMOVE               = 6U,
    GF_CMD_BIO_ENUMERATE            = 7U,  // len = 0x70  (112 B)
    GF_CMD_BIO_CANCEL               = 8U,  // len = 0x1C  (28 B)
    GF_CMD_BIO_SAVE_TEMPLATES       = 9U,  // len = 0x24  (36 B):  +0x1C=gid, +0x20=fid
};

// Exact Goodix TA error codes (verified directly from goodixfp64.b02 error table @ 0x653038)
enum {
    GF_SUCCESS                      = 0,
    GF_ERROR_MODULE_NOT_INITED      = 1003, // 0x3EB
    GF_ERROR_BAD_PARAMS             = 1004, // 0x3EC
    GF_ERROR_NO_SPACE               = 1005, // 0x3ED
    GF_ERROR_MEMORY_COPY_FAILED     = 1006, // 0x3EE
    GF_ERROR_REACH_FINGERS_UPLIMIT  = 1007, // 0x3EF
    GF_ERROR_NOT_MATCH              = 1008, // 0x3F0
    GF_ERROR_CANCELED               = 1009, // 0x3F1
    GF_ERROR_TIMEOUT                = 1010, // 0x3F2
    GF_ERROR_PREPROCESS_FAILED      = 1011, // 0x3F3
    GF_ERROR_GENERIC                = 1012, // 0x3F4
    GF_ERROR_ACQUIRED_PARTIAL       = 1013, // 0x3F5
    GF_ERROR_ACQUIRED_IMAGER_DIRTY  = 1014, // 0x3F6
    GF_ERROR_DUPLICATE_FINGER       = 1015, // 0x3F7
    GF_ERROR_INVALID_DATA           = 1024, // 0x400
    GF_ERROR_SPI_TRANSFER_ERROR     = 1025, // 0x401
    GF_ERROR_SPI_GENERAL_ERROR      = 1026, // 0x402
    GF_ERROR_SPI_IRQ_HANDLE         = 1027, // 0x403
    GF_ERROR_CHIP_ID_NOT_CORRECT    = 1043, // 0x413
    GF_ERROR_DUPLICATE_AREA         = 1047, // 0x417
    GF_ERROR_INVALID_FINGER_PRESS   = 1054, // 0x41E
    GF_ERROR_INVALID_BASE           = 1060, // 0x424
    GF_ERROR_FINGER_NOT_LEAVE       = 1067, // 0x42B
    GF_ERROR_TOO_UNDER_SATURATED    = 1085, // 0x43D
    GF_ERROR_TOO_OVER_SATURATED     = 1086, // 0x43E
    GF_ERROR_FAILED_AND_RETRY       = 1112, // 0x458
};

// Outer 64-byte QSEECom request/response struct (in-place on req buffer!).
#pragma pack(push, 1)
typedef struct _GF_QSEE_CMD_64 {
    uint32_t cmd_buf_phys_addr;   // +0x00: IN  - 32-bit PA (< 4 GiB!) of inner GF_CMD_HEADER buffer
    uint32_t cmd_buf_len;         // +0x04: IN  - byte length of inner GF command struct (>= 0x1C)
    uint32_t seq_num;             // +0x08: IN  - monotonic call sequence number (1, 2, 3...)
    uint32_t reserved_0c;         // +0x0C: IN  - 0
    uint64_t timestamp_ms;        // +0x10: IN  - millisecond timestamp
    uint32_t log_dump_level;      // +0x18: IN  - 0 = off; non-zero requires +0x8000 B tail in SMB!
    int32_t  ta_status;           // +0x1C: OUT - written by TA (0 = GF_SUCCESS)
    uint32_t dsp_buf_phys_addr;   // +0x20: IN  - optional DSP carveout PA (0 if unused)
    uint32_t dsp_buf_size;        // +0x24: IN  - optional DSP carveout size (0 if unused)
    uint8_t  reserved_28[0x18];   // +0x28..0x3F: zero
} GF_QSEE_CMD_64;

// Inner 28-byte Goodix command header at cmd_buf_phys_addr.
typedef struct _GF_CMD_HEADER {
    uint8_t  reset_flag;          // +0x00: OUT - non-zero requests host GPIO 61 hardware reset
    uint8_t  pad[3];              // +0x01..0x03
    uint32_t target_id;           // +0x04: IN  - GF_TARGET_* (1000..1004, 1012)
    uint32_t cmd_id;              // +0x08: IN  - per-target command enum
    int32_t  err_code;            // +0x0C: OUT - gf_error (0 = GF_SUCCESS)
    uint32_t reserved[3];         // +0x10..0x1B
} GF_CMD_HEADER;

// Target 1002, Cmd 1 (GF_CMD_SENSOR_DETECT) = 0x2C (44 B)
typedef struct _GF_CMD_DETECT_SENSOR {
    GF_CMD_HEADER header;         // +0x00..0x1B
    uint32_t      sensor_id;      // +0x1C
    uint32_t      chip_type;      // +0x20 (9 = GW9578 Shenzhen)
    uint32_t      width;          // +0x24 (224 = 0xE0)
    uint32_t      height;         // +0x28 (192 = 0xC0)
} GF_CMD_DETECT_SENSOR;

// Target 1002, Cmd 3 (GF_CMD_SENSOR_CAPTURE_IMAGE) = 0x28 (40 B)
typedef struct _GF_CMD_CAPTURE_IMAGE {
    GF_CMD_HEADER header;         // +0x00..0x1B
    uint32_t      flag;           // +0x1C (0 for enroll; retry_count for auth)
    int32_t       mode;           // +0x20 (1 = enroll, 2 = auth)
    uint32_t      reserved_24;    // +0x24
} GF_CMD_CAPTURE_IMAGE;

// Target 1003, Cmd 3 (GF_CMD_TEST_UNTRUST_ENROLL_EN) = 0x20 (32 B)
typedef struct _GF_CMD_UNTRUST_ENABLE {
    GF_CMD_HEADER header;         // +0x00..0x1B
    uint32_t      enable;         // +0x1C (1 = disable HAT check)
} GF_CMD_UNTRUST_ENABLE;

// Target 1000, Cmd 0 (GF_CMD_BIO_SET_ACTIVE_GROUP) = 0x120 (288 B)
typedef struct _GF_CMD_SET_ACTIVE_GROUP {
    GF_CMD_HEADER header;         // +0x00..0x1B
    uint32_t      gid;            // +0x1C
    char          path[256];      // +0x20..0x11F
} GF_CMD_SET_ACTIVE_GROUP;

// Target 1000, Cmd 3 (GF_CMD_BIO_ENROLL) = 0x6C (108 B)
typedef struct _GF_CMD_BIO_ENROLL_REQ {
    GF_CMD_HEADER header;         // +0x00..0x1B
    uint32_t      gid;            // +0x1C
    uint8_t       hat_flag;       // +0x20 (0)
    uint8_t       hat[69];        // +0x21..0x65 (zeros when untrusted enroll enabled)
    uint8_t       pad_66[6];      // +0x66..0x6B
} GF_CMD_BIO_ENROLL_REQ;

// Target 1000, Cmd 1 (GF_CMD_BIO_AUTHENTICATE) = 0x30 (48 B)
typedef struct _GF_CMD_BIO_AUTH_REQ {
    GF_CMD_HEADER header;         // +0x00..0x1B
    uint32_t      gid;            // +0x1C
    uint64_t      operation_id;   // +0x20
    uint64_t      reserved_28;    // +0x28
} GF_CMD_BIO_AUTH_REQ;

// Target 1001, Cmd 1 (GF_CMD_ALGO_ENROLL_IMAGE) = 0x30 (48 B)
typedef struct _GF_CMD_ALGO_ENROLL_RSP {
    GF_CMD_HEADER header;         // +0x00..0x1B
    uint32_t      gid;            // +0x1C
    uint32_t      fid;            // +0x20
    uint32_t      reserved_24;    // +0x24
    uint16_t      samples_rem;    // +0x28 (counts down to 0 when complete!)
    uint16_t      reserved_2a;    // +0x2A
    uint32_t      reserved_2c;    // +0x2C
} GF_CMD_ALGO_ENROLL_RSP;

// Target 1001, Cmd 2 (GF_CMD_ALGO_AUTH_IMAGE) = 0x9C (156 B)
typedef struct _GF_CMD_ALGO_AUTH_RSP {
    GF_CMD_HEADER header;         // +0x00..0x1B
    uint8_t       meta_1c[16];    // +0x1C..0x2B (temp/light/quality)
    uint32_t      gid;            // +0x2C
    uint32_t      matched_fid;    // +0x30
    uint8_t       rest_34[0x68];  // +0x34..0x9B (HAT, study flag, scores)
} GF_CMD_ALGO_AUTH_RSP;

// Target 1000, Cmd 9 (GF_CMD_BIO_SAVE_TEMPLATES) = 0x24 (36 B)
typedef struct _GF_CMD_SAVE_TEMPLATES {
    GF_CMD_HEADER header;         // +0x00..0x1B
    uint32_t      gid;            // +0x1C
    uint32_t      fid;            // +0x20
} GF_CMD_SAVE_TEMPLATES;
#pragma pack(pop)

#ifdef __cplusplus
static_assert(sizeof(GF_QSEE_CMD_64)          == 0x40,  "GF_QSEE_CMD_64 must be 64 bytes");
static_assert(offsetof(GF_QSEE_CMD_64, cmd_buf_phys_addr) == 0x00, "cmd_buf_phys_addr offset");
static_assert(offsetof(GF_QSEE_CMD_64, cmd_buf_len)       == 0x04, "cmd_buf_len offset");
static_assert(offsetof(GF_QSEE_CMD_64, seq_num)           == 0x08, "seq_num offset");
static_assert(offsetof(GF_QSEE_CMD_64, timestamp_ms)      == 0x10, "timestamp_ms offset");
static_assert(offsetof(GF_QSEE_CMD_64, log_dump_level)    == 0x18, "log_dump_level offset");
static_assert(offsetof(GF_QSEE_CMD_64, ta_status)         == 0x1C, "ta_status offset");
static_assert(offsetof(GF_QSEE_CMD_64, dsp_buf_phys_addr) == 0x20, "dsp_buf_phys_addr offset");
static_assert(offsetof(GF_QSEE_CMD_64, dsp_buf_size)      == 0x24, "dsp_buf_size offset");

static_assert(sizeof(GF_CMD_HEADER)           == 0x1C,  "GF_CMD_HEADER must be 28 bytes");
static_assert(offsetof(GF_CMD_HEADER, reset_flag) == 0x00, "reset_flag offset");
static_assert(offsetof(GF_CMD_HEADER, target_id)  == 0x04, "target_id offset");
static_assert(offsetof(GF_CMD_HEADER, cmd_id)     == 0x08, "cmd_id offset");
static_assert(offsetof(GF_CMD_HEADER, err_code)   == 0x0C, "err_code offset");

static_assert(sizeof(GF_CMD_DETECT_SENSOR)    == 0x2C,  "GF_CMD_DETECT_SENSOR must be 44 bytes");
static_assert(sizeof(GF_CMD_CAPTURE_IMAGE)    == 0x28,  "GF_CMD_CAPTURE_IMAGE must be 40 bytes");
static_assert(sizeof(GF_CMD_UNTRUST_ENABLE)   == 0x20,  "GF_CMD_UNTRUST_ENABLE must be 32 bytes");
static_assert(sizeof(GF_CMD_SET_ACTIVE_GROUP) == 0x120, "GF_CMD_SET_ACTIVE_GROUP must be 288 bytes");
static_assert(sizeof(GF_CMD_BIO_ENROLL_REQ)   == 0x6C,  "GF_CMD_BIO_ENROLL_REQ must be 108 bytes");
static_assert(sizeof(GF_CMD_BIO_AUTH_REQ)     == 0x30,  "GF_CMD_BIO_AUTH_REQ must be 48 bytes");
static_assert(sizeof(GF_CMD_ALGO_ENROLL_RSP)  == 0x30,  "GF_CMD_ALGO_ENROLL_RSP must be 48 bytes");
static_assert(offsetof(GF_CMD_ALGO_ENROLL_RSP, samples_rem) == 0x28, "samples_rem offset");
static_assert(sizeof(GF_CMD_ALGO_AUTH_RSP)    == 0x9C,  "GF_CMD_ALGO_AUTH_RSP must be 156 bytes");
static_assert(offsetof(GF_CMD_ALGO_AUTH_RSP, gid)         == 0x2C, "auth gid offset");
static_assert(offsetof(GF_CMD_ALGO_AUTH_RSP, matched_fid) == 0x30, "auth matched_fid offset");
static_assert(sizeof(GF_CMD_SAVE_TEMPLATES)   == 0x24,  "GF_CMD_SAVE_TEMPLATES must be 36 bytes");
#endif

static inline int gf_pa_range_is_below_4gib(uint64_t phys_addr, uint64_t length) {
    if (phys_addr == 0ULL || length == 0ULL) {
        return 0;
    }
    if (phys_addr > 0xFFFFFFFFULL) {
        return 0;
    }
    if (length > 0x100000000ULL - phys_addr) {
        return 0;
    }
    return 1;
}

static inline int gf_calc_total_inner_len(
    uint32_t cmd_buf_len,
    uint32_t log_dump_level,
    uint32_t* total_len_out)
{
    if (!total_len_out || cmd_buf_len < sizeof(GF_CMD_HEADER)) {
        return 0;
    }
    uint32_t extra = (log_dump_level != 0U) ? GOODIX_TA_LOG_TAIL_BYTES : 0U;
    if (cmd_buf_len > UINT32_MAX - extra) {
        return 0;
    }
    *total_len_out = cmd_buf_len + extra;
    return 1;
}

static inline int gf_build_outer_cmd(
    GF_QSEE_CMD_64* outer,
    uint64_t inner_phys_addr,
    uint32_t cmd_buf_len,
    uint32_t seq_num,
    uint64_t timestamp_ms,
    uint32_t log_dump_level)
{
    uint32_t total_inner = 0;
    if (!outer) {
        return 0;
    }
    if (!gf_calc_total_inner_len(cmd_buf_len, log_dump_level, &total_inner)) {
        return 0;
    }
    if (!gf_pa_range_is_below_4gib(inner_phys_addr, total_inner)) {
        return 0;
    }
    memset(outer, 0, sizeof(*outer));
    outer->cmd_buf_phys_addr = (uint32_t)inner_phys_addr;
    outer->cmd_buf_len       = cmd_buf_len;
    outer->seq_num           = seq_num;
    outer->timestamp_ms      = timestamp_ms;
    outer->log_dump_level    = log_dump_level;
    outer->ta_status         = -1;
    return 1;
}

static inline void gf_init_inner_header(
    GF_CMD_HEADER* hdr,
    uint32_t target_id,
    uint32_t cmd_id)
{
    memset(hdr, 0, sizeof(*hdr));
    hdr->target_id = target_id;
    hdr->cmd_id    = cmd_id;
    hdr->err_code  = -1;
}

static inline int spfp_fod_hit_test(int x, int y) {
    int64_t dx = (int64_t)x - (int64_t)SPFP_FOD_CENTER_X;
    int64_t dy = (int64_t)y - (int64_t)SPFP_FOD_CENTER_Y;
    return (dx * dx + dy * dy <= (int64_t)SPFP_FOD_RADIUS * (int64_t)SPFP_FOD_RADIUS) ? 1 : 0;
}

static inline const char* gf_error_name(int32_t err) {
    switch (err) {
        case GF_SUCCESS:                     return "GF_SUCCESS";
        case GF_ERROR_MODULE_NOT_INITED:     return "GF_ERROR_MODULE_NOT_INITED";
        case GF_ERROR_BAD_PARAMS:            return "GF_ERROR_BAD_PARAMS";
        case GF_ERROR_NO_SPACE:              return "GF_ERROR_NO_SPACE";
        case GF_ERROR_MEMORY_COPY_FAILED:    return "GF_ERROR_MEMORY_COPY_FAILED";
        case GF_ERROR_REACH_FINGERS_UPLIMIT: return "GF_ERROR_REACH_FINGERS_UPLIMIT";
        case GF_ERROR_NOT_MATCH:             return "GF_ERROR_NOT_MATCH";
        case GF_ERROR_CANCELED:              return "GF_ERROR_CANCELED";
        case GF_ERROR_TIMEOUT:               return "GF_ERROR_TIMEOUT";
        case GF_ERROR_PREPROCESS_FAILED:     return "GF_ERROR_PREPROCESS_FAILED";
        case GF_ERROR_GENERIC:               return "GF_ERROR_GENERIC";
        case GF_ERROR_ACQUIRED_PARTIAL:      return "GF_ERROR_ACQUIRED_PARTIAL";
        case GF_ERROR_ACQUIRED_IMAGER_DIRTY: return "GF_ERROR_ACQUIRED_IMAGER_DIRTY";
        case GF_ERROR_DUPLICATE_FINGER:      return "GF_ERROR_DUPLICATE_FINGER";
        case GF_ERROR_INVALID_DATA:          return "GF_ERROR_INVALID_DATA";
        case GF_ERROR_SPI_TRANSFER_ERROR:    return "GF_ERROR_SPI_TRANSFER_ERROR";
        case GF_ERROR_SPI_GENERAL_ERROR:     return "GF_ERROR_SPI_GENERAL_ERROR";
        case GF_ERROR_SPI_IRQ_HANDLE:        return "GF_ERROR_SPI_IRQ_HANDLE";
        case GF_ERROR_CHIP_ID_NOT_CORRECT:   return "GF_ERROR_CHIP_ID_NOT_CORRECT";
        case GF_ERROR_DUPLICATE_AREA:        return "GF_ERROR_DUPLICATE_AREA";
        case GF_ERROR_INVALID_FINGER_PRESS:  return "GF_ERROR_INVALID_FINGER_PRESS";
        case GF_ERROR_INVALID_BASE:          return "GF_ERROR_INVALID_BASE";
        case GF_ERROR_FINGER_NOT_LEAVE:      return "GF_ERROR_FINGER_NOT_LEAVE";
        case GF_ERROR_TOO_UNDER_SATURATED:   return "GF_ERROR_TOO_UNDER_SATURATED";
        case GF_ERROR_TOO_OVER_SATURATED:    return "GF_ERROR_TOO_OVER_SATURATED";
        case GF_ERROR_FAILED_AND_RETRY:      return "GF_ERROR_FAILED_AND_RETRY";
        default:                             return "GF_ERROR_UNKNOWN";
    }
}

#ifdef __cplusplus
}
#endif
