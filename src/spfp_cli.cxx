// SPDX-License-Identifier: MIT
//
// spfp_cli.cxx - Stage 0/1 diagnostic CLI for SpacewarFpBridge.sys (\\.\SpacewarFpBridge).

#include <windows.h>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>

#include "../common/gf_wire.h"
#include "../common/spacewar_fp_ioctl.h"

static HANDLE OpenBridge() {
    HANDLE h = CreateFileW(
        SPFP_USER_PATH,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        std::fprintf(stderr, "ERROR: CreateFile(%ls) failed: win32=%lu\n",
                     SPFP_USER_PATH, GetLastError());
    }
    return h;
}

static void PrintPin(const char* label, const SPFP_PIN_SNAPSHOT& p) {
    std::printf("  %-5s GPIO%-2u: CTL=0x%08X IO=0x%08X (mux=%u oe=%u out=%u in=%u)\n",
                label, p.pin, p.ctl, p.io, p.mux, p.oe, p.out_val, p.in_val);
}

static void PrintGpioState(const SPFP_GPIO_STATE& g) {
    std::printf("TLMM mapped: %u\n", g.tlmm_mapped);
    PrintPin("PWR", g.power);
    PrintPin("RST", g.reset);
    PrintPin("IRQ", g.irq);
}

static void HexDump(const uint8_t* data, uint32_t len, uint32_t maxBytes) {
    const uint32_t n = (len < maxBytes) ? len : maxBytes;
    for (uint32_t i = 0; i < n; i += 16) {
        std::printf("  %04X: ", i);
        for (uint32_t j = 0; j < 16; ++j) {
            if (i + j < n) {
                std::printf("%02X ", data[i + j]);
            } else {
                std::printf("   ");
            }
        }
        std::printf(" |");
        for (uint32_t j = 0; j < 16 && (i + j) < n; ++j) {
            unsigned char c = data[i + j];
            std::printf("%c", (c >= 0x20 && c <= 0x7E) ? static_cast<char>(c) : '.');
        }
        std::printf("|\n");
    }
}

static void PrintPrintableStrings(const uint8_t* data, uint32_t len) {
    uint32_t i = 0;
    while (i < len) {
        while (i < len && !(data[i] >= 0x20 && data[i] <= 0x7E)) {
            ++i;
        }
        uint32_t start = i;
        while (i < len && (data[i] >= 0x20 && data[i] <= 0x7E)) {
            ++i;
        }
        if (i - start >= 4U) {
            std::printf("  [+0x%03X] \"%.*s\"\n",
                        start,
                        static_cast<int>(i - start),
                        reinterpret_cast<const char*>(data + start));
        }
    }
}

static bool SendTaCommandEx(
    HANDLE h,
    uint32_t targetId,
    uint32_t cmdId,
    uint32_t cmdBufLen,
    const void* payload,
    uint32_t payloadLen,
    uint32_t logLevel,
    uint32_t pinCpu0,
    SPFP_TA_SEND_OUT* out)
{
    auto in = std::make_unique<SPFP_TA_SEND_IN>();
    std::memset(in.get(), 0, sizeof(*in));
    in->target_id      = targetId;
    in->cmd_id         = cmdId;
    in->cmd_buf_len    = cmdBufLen;
    in->log_dump_level = logLevel;
    in->pin_cpu0       = pinCpu0;
    if (payload && payloadLen > 0U && payloadLen <= SPFP_MAX_IO_PAYLOAD) {
        in->in_payload_len = payloadLen;
        std::memcpy(in->in_payload, payload, payloadLen);
    }

    DWORD bytes = 0;
    if (!DeviceIoControl(h, IOCTL_SPFP_TA_SEND, in.get(), sizeof(*in), out, sizeof(*out), &bytes, nullptr)) {
        std::fprintf(stderr, "ERROR: IOCTL_SPFP_TA_SEND failed: win32=%lu\n", GetLastError());
        return false;
    }

    std::printf("TA_SEND(target=%u, cmd=%u, len=%u, seq=%u):\n",
                targetId, cmdId, cmdBufLen, out->seq_num);
    std::printf("  ntstatus=0x%08X tz_result=0x%llX tz_resp=0x%llX tz_data=0x%llX\n",
                static_cast<uint32_t>(out->ntstatus),
                static_cast<unsigned long long>(out->tz_result),
                static_cast<unsigned long long>(out->tz_resp_type),
                static_cast<unsigned long long>(out->tz_data));
    std::printf("  ta_status=%d (%s) err_code=%d (%s) reset_flag=%u out_len=%u\n",
                out->ta_status, gf_error_name(out->ta_status),
                out->err_code,  gf_error_name(out->err_code),
                out->reset_flag, out->out_len);
    return true;
}

static bool SendTaCommand(
    HANDLE h,
    uint32_t targetId,
    uint32_t cmdId,
    uint32_t cmdBufLen,
    uint32_t logLevel,
    uint32_t pinCpu0,
    SPFP_TA_SEND_OUT* out)
{
    return SendTaCommandEx(h, targetId, cmdId, cmdBufLen, nullptr, 0U, logLevel, pinCpu0, out);
}

static bool RunFullInit(HANDLE h, const wchar_t* mbnPath, uint32_t logLevel, uint32_t pinCpu0) {
    DWORD bytes = 0;
    // 1. Power ON + Reset
    SPFP_GPIO_POWER_IN pwr{ 1U, 15U };
    SPFP_GPIO_STATE g{};
    if (!DeviceIoControl(h, IOCTL_SPFP_GPIO_POWER, &pwr, sizeof(pwr), &g, sizeof(g), &bytes, nullptr)) {
        std::fprintf(stderr, "ERROR: GPIO_POWER failed\n");
        return false;
    }
    SPFP_GPIO_RESET_IN rst{ 11U, 10U };
    if (!DeviceIoControl(h, IOCTL_SPFP_GPIO_RESET, &rst, sizeof(rst), &g, sizeof(g), &bytes, nullptr)) {
        std::fprintf(stderr, "ERROR: GPIO_RESET failed\n");
        return false;
    }
    // 2. Load (or reuse) TA
    SPFP_TA_LOAD_IN ld{};
    ld.pin_cpu0        = pinCpu0;
    ld.reuse_if_loaded = 1U;
    wchar_t ntPath[SPFP_MAX_PATH_CHARS]{};
    if (wcsncmp(mbnPath, L"\\??\\", 4) == 0 || wcsncmp(mbnPath, L"\\SystemRoot\\", 12) == 0) {
        swprintf_s(ntPath, L"%ls", mbnPath);
    } else {
        swprintf_s(ntPath, L"\\??\\%ls", mbnPath);
    }
    std::memcpy(ld.nt_path, ntPath, sizeof(ld.nt_path));
    SPFP_TA_LOAD_OUT ldOut{};
    if (!DeviceIoControl(h, IOCTL_SPFP_TA_LOAD, &ld, sizeof(ld), &ldOut, sizeof(ldOut), &bytes, nullptr) || ldOut.app_id == 0U) {
        std::fprintf(stderr, "ERROR: TA_LOAD failed ntstatus=0x%08X tz=0x%llX\n",
                     static_cast<uint32_t>(ldOut.ntstatus), static_cast<unsigned long long>(ldOut.tz_result));
        return false;
    }
    std::printf("TA ready: app_id=%u (reused=%u)\n", ldOut.app_id, ldOut.reused_existing);

    auto out = std::make_unique<SPFP_TA_SEND_OUT>();
    // 3. WAKEUP / SPI_OPEN (1002, 9)
    if (!SendTaCommand(h, GF_TARGET_SENSOR, GF_CMD_SENSOR_WAKEUP, 64U, logLevel, pinCpu0, out.get()) || out->err_code != 0) return false;
    // 4. PRE_DETECT (1002, 0) + DETECT_SENSOR (1002, 1)
    if (!SendTaCommand(h, GF_TARGET_SENSOR, GF_CMD_SENSOR_PRE_DETECT, sizeof(GF_CMD_HEADER), logLevel, pinCpu0, out.get()) || out->err_code != 0) return false;
    if (!SendTaCommand(h, GF_TARGET_SENSOR, GF_CMD_SENSOR_DETECT, sizeof(GF_CMD_DETECT_SENSOR), logLevel, pinCpu0, out.get()) || out->err_code != 0) return false;
    const auto* det = reinterpret_cast<const GF_CMD_DETECT_SENSOR*>(out->out_buf);
    std::printf("Detected GW9578: chip_type=%u, %ux%u\n", det->chip_type, det->width, det->height);
    // 5. SENSOR_INIT (1002, 2, len=0x2D8, +0x2D4=1) + ALGO_INIT (1001, 0, len=0xB4, +0x24=1)
    uint8_t sensorInitPayload[0x2D8 - sizeof(GF_CMD_HEADER)]{};
    sensorInitPayload[0x2D4 - sizeof(GF_CMD_HEADER)] = 1U; // isDeviceUnlocked = 1 (matches SZSensor::init)
    if (!SendTaCommandEx(h, GF_TARGET_SENSOR, GF_CMD_SENSOR_INIT, 0x2D8U, sensorInitPayload, sizeof(sensorInitPayload), logLevel, pinCpu0, out.get()) || out->err_code != 0) return false;

    uint8_t algoInitPayload[0xB4 - sizeof(GF_CMD_HEADER)]{};
    uint32_t loadCali = 1U;
    std::memcpy(algoInitPayload + (0x24U - sizeof(GF_CMD_HEADER)), &loadCali, sizeof(loadCali));
    if (!SendTaCommandEx(h, GF_TARGET_ALGO, GF_CMD_ALGO_INIT, 0xB4U, algoInitPayload, sizeof(algoInitPayload), logLevel, pinCpu0, out.get()) || out->err_code != 0) return false;
    uint32_t spmtOut = 0U;
    std::memcpy(&spmtOut, out->out_buf + 0x24U, sizeof(spmtOut));
    std::printf("ALGO_INIT returned +0x24=%u (spmt/base_ready)\n", spmtOut);
    HexDump(out->out_buf, out->out_len, 0x60U);
    // 6. Enable untrusted enroll (1003, 3, enable=1)
    uint32_t enable = 1U;
    if (!SendTaCommandEx(h, GF_TARGET_PRODUCT_TEST, GF_CMD_TEST_UNTRUST_ENROLL_EN, sizeof(GF_CMD_UNTRUST_ENABLE), &enable, sizeof(enable), logLevel, pinCpu0, out.get()) || out->err_code != 0) {
        std::printf("WARN: UNTRUST_ENROLL_EN returned err=%d\n", out->err_code);
    }
    return true;
}

static void Usage() {
    std::printf(
        "spfp-cli - Nothing Phone (1) Stage 0/1 Fingerprint Bridge CLI\n"
        "Usage:\n"
        "  spfp-cli status | gpio-state | gpio-power <0|1> | gpio-reset [low] [high]\n"
        "  spfp-cli ta-lookup [name] | ta-load <mbn> | ta-unload [id]\n"
        "  spfp-cli ta-init [mbn=C:\\DriverData\\goodixfp64.mbn]\n"
        "  spfp-cli ta-version | ta-detect | ta-untrust <0|1>\n"
        "  spfp-cli ta-group [gid=0] [path=/data/vendor/fpc]\n"
        "  spfp-cli ta-enroll-start [gid=0] | ta-auth-start [gid=0]\n"
        "  spfp-cli ta-capture [mode=1(enroll)|2(auth)] [flag=0]\n"
        "  spfp-cli ta-enroll-img | ta-auth-img | ta-save <gid> <fid> | ta-enum | ta-cancel\n"
        "  spfp-cli ta-raw <target_id> <cmd_id> [len=256]\n"
        "  spfp-cli probe-listeners | probe-listener <id_hex_or_dec>\n"
    );
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        Usage();
        return 1;
    }

    uint32_t pinCpu0  = 0U;
    uint32_t logLevel = 0U;
    uint32_t reuse    = 1U;
    for (int i = 2; i < argc; ++i) {
        if (_wcsicmp(argv[i], L"--cpu0") == 0) {
            pinCpu0 = 1U;
        } else if (_wcsicmp(argv[i], L"--log") == 0) {
            logLevel = 3U;
        } else if (_wcsicmp(argv[i], L"--no-reuse") == 0) {
            reuse = 0U;
        }
    }

    HANDLE h = OpenBridge();
    if (h == INVALID_HANDLE_VALUE) {
        return 2;
    }

    int rc = 0;
    DWORD bytes = 0;

    if (_wcsicmp(argv[1], L"status") == 0) {
        SPFP_STATUS st{};
        if (!DeviceIoControl(h, IOCTL_SPFP_GET_STATUS, nullptr, 0, &st, sizeof(st), &bytes, nullptr)) {
            std::fprintf(stderr, "ERROR: GET_STATUS failed: win32=%lu\n", GetLastError());
            rc = 3;
        } else {
            std::printf("SpacewarFpBridge ABI v%u\n", st.abi_version);
            std::printf("  PassThrough=%u MemShare=%u CmdBuf=%u (PA=0x%08llX, size=%u)\n",
                        st.passthrough_open, st.memshare_open, st.cmd_buf_allocated,
                        static_cast<unsigned long long>(st.cmd_buf_phys_addr), st.cmd_buf_size);
            std::printf("  CachedAppId=%u (owned=%u) Seq=%u LastNtStatus=0x%08X\n",
                        st.cached_app_id, st.owns_cached_app, st.seq_num,
                        static_cast<uint32_t>(st.last_ntstatus));
            std::printf("  FsListeners=%u (0x0A=%u, 0x7000=%u, unk=%u, last=0x%X/0x%X '%s')\n",
                        st.fs_listeners_ready, st.fs0a_calls, st.gpfs7000_calls,
                        st.unknown_listener_calls, st.last_listener_id, st.last_fs_cmd_id,
                        st.last_fs_path);
            PrintGpioState(st.gpio);
            if (st.gcc.valid) {
                std::printf("GCC QUP1/SE6 (read-only):\n");
                std::printf("  VOTE0=0x%08X (s6_b13=%u) VOTE2=0x%08X (qup1_wrap=0x%X)\n",
                            st.gcc.vote0, (st.gcc.vote0 >> 13) & 1U,
                            st.gcc.vote2, (st.gcc.vote2 >> 18) & 0xFU);
                std::printf("  QUP1: m_ahb=0x%08X s_ahb=0x%08X core=0x%08X core_2x=0x%08X\n",
                            st.gcc.qup1_m_ahb, st.gcc.qup1_s_ahb, st.gcc.qup1_core, st.gcc.qup1_core_2x);
                std::printf("  SE6 : cbcr=0x%08X (off=%u) cmd=0x%08X (root_off=%u) cfg=0x%08X dfs=0x%08X\n",
                            st.gcc.s6_cbcr, (st.gcc.s6_cbcr >> 31) & 1U,
                            st.gcc.s6_cmd_rcgr, (st.gcc.s6_cmd_rcgr >> 31) & 1U,
                            st.gcc.s6_cfg_rcgr, st.gcc.s6_dfs_stat);
            }
        }
    } else if (_wcsicmp(argv[1], L"gpio-state") == 0) {
        SPFP_GPIO_STATE g{};
        if (!DeviceIoControl(h, IOCTL_SPFP_GPIO_STATE, nullptr, 0, &g, sizeof(g), &bytes, nullptr)) rc = 3;
        else PrintGpioState(g);
    } else if (_wcsicmp(argv[1], L"gpio-power") == 0) {
        SPFP_GPIO_POWER_IN in{ (argc >= 3 && _wtoi(argv[2]) != 0) ? 1U : 0U,
                               (argc >= 4 && argv[3][0] != L'-') ? static_cast<uint32_t>(_wtoi(argv[3])) : 10U };
        SPFP_GPIO_STATE g{};
        if (!DeviceIoControl(h, IOCTL_SPFP_GPIO_POWER, &in, sizeof(in), &g, sizeof(g), &bytes, nullptr)) rc = 3;
        else { std::printf("GPIO 2 (PWR) = %u\n", in.enable); PrintGpioState(g); }
    } else if (_wcsicmp(argv[1], L"gpio-reset") == 0) {
        SPFP_GPIO_RESET_IN in{ (argc >= 3 && argv[2][0] != L'-') ? static_cast<uint32_t>(_wtoi(argv[2])) : 11U,
                               (argc >= 4 && argv[3][0] != L'-') ? static_cast<uint32_t>(_wtoi(argv[3])) : 10U };
        SPFP_GPIO_STATE g{};
        if (!DeviceIoControl(h, IOCTL_SPFP_GPIO_RESET, &in, sizeof(in), &g, sizeof(g), &bytes, nullptr)) rc = 3;
        else { std::printf("GPIO 61 (RST) pulsed %u/%u ms\n", in.low_ms, in.post_high_ms); PrintGpioState(g); }
    } else if (_wcsicmp(argv[1], L"ta-init") == 0) {
        const wchar_t* path = (argc >= 3 && argv[2][0] != L'-') ? argv[2] : L"C:\\DriverData\\goodixfp64.mbn";
        rc = RunFullInit(h, path, logLevel, pinCpu0) ? 0 : 5;
    } else if (_wcsicmp(argv[1], L"ta-lookup") == 0) {
        SPFP_TA_LOOKUP_IN in{};
        in.pin_cpu0 = pinCpu0;
        if (argc >= 3 && argv[2][0] != L'-') {
            WideCharToMultiByte(CP_ACP, 0, argv[2], -1, in.app_name, sizeof(in.app_name) - 1, nullptr, nullptr);
        } else {
            strcpy_s(in.app_name, sizeof(in.app_name), GOODIX_TA_APP_NAME);
        }
        SPFP_TA_LOOKUP_OUT out{};
        if (!DeviceIoControl(h, IOCTL_SPFP_TA_LOOKUP, &in, sizeof(in), &out, sizeof(out), &bytes, nullptr)) rc = 3;
        else std::printf("TA_LOOKUP('%s'): ntstatus=0x%08X tz_result=0x%llX tz_resp=0x%llX app_id=%u\n",
                         in.app_name, static_cast<uint32_t>(out.ntstatus),
                         static_cast<unsigned long long>(out.tz_result),
                         static_cast<unsigned long long>(out.tz_resp_type), out.app_id);
    } else if (_wcsicmp(argv[1], L"ta-load") == 0) {
        const wchar_t* path = (argc >= 3 && argv[2][0] != L'-') ? argv[2] : L"C:\\DriverData\\goodixfp64.mbn";
        SPFP_TA_LOAD_IN in{};
        in.pin_cpu0 = pinCpu0;
        in.reuse_if_loaded = reuse;
        wchar_t ntPath[SPFP_MAX_PATH_CHARS]{};
        if (wcsncmp(path, L"\\??\\", 4) == 0 || wcsncmp(path, L"\\SystemRoot\\", 12) == 0) swprintf_s(ntPath, L"%ls", path);
        else swprintf_s(ntPath, L"\\??\\%ls", path);
        std::memcpy(in.nt_path, ntPath, sizeof(in.nt_path));
        SPFP_TA_LOAD_OUT out{};
        if (!DeviceIoControl(h, IOCTL_SPFP_TA_LOAD, &in, sizeof(in), &out, sizeof(out), &bytes, nullptr)) rc = 3;
        else {
            std::printf("TA_LOAD: ntstatus=0x%08X app_id=%u size=%u reused=%u fb=%u pa=0x%08llX tz=0x%llX/0x%llX\n",
                        static_cast<uint32_t>(out.ntstatus), out.app_id, out.file_size, out.reused_existing,
                        out.used_shmbridge_fallback, static_cast<unsigned long long>(out.img_phys_addr),
                        static_cast<unsigned long long>(out.tz_result), static_cast<unsigned long long>(out.tz_resp_type));
            if (out.app_id == 0U) rc = 4;
        }
    } else if (_wcsicmp(argv[1], L"ta-unload") == 0) {
        SPFP_TA_UNLOAD_IN in{ (argc >= 3 && argv[2][0] != L'-') ? static_cast<uint32_t>(_wtoi(argv[2])) : 0U, pinCpu0 };
        SPFP_TA_UNLOAD_OUT out{};
        if (!DeviceIoControl(h, IOCTL_SPFP_TA_UNLOAD, &in, sizeof(in), &out, sizeof(out), &bytes, nullptr)) rc = 3;
        else std::printf("TA_UNLOAD(app_id=%u): ntstatus=0x%08X tz=0x%llX/0x%llX\n",
                         out.unloaded_app_id, static_cast<uint32_t>(out.ntstatus),
                         static_cast<unsigned long long>(out.tz_result), static_cast<unsigned long long>(out.tz_resp_type));
    } else if (_wcsicmp(argv[1], L"ta-version") == 0) {
        auto out = std::make_unique<SPFP_TA_SEND_OUT>();
        if (!SendTaCommand(h, GF_TARGET_PRODUCT_TEST, GF_CMD_TEST_GET_VERSION, 1024U, logLevel, pinCpu0, out.get())) rc = 3;
        else {
            PrintPrintableStrings(out->out_buf + sizeof(GF_CMD_HEADER), out->out_len - sizeof(GF_CMD_HEADER));
            if (out->err_code != 0) rc = 5;
        }
    } else if (_wcsicmp(argv[1], L"ta-detect") == 0) {
        auto out = std::make_unique<SPFP_TA_SEND_OUT>();
        (void)SendTaCommand(h, GF_TARGET_SENSOR, GF_CMD_SENSOR_WAKEUP, 64U, logLevel, pinCpu0, out.get());
        (void)SendTaCommand(h, GF_TARGET_SENSOR, GF_CMD_SENSOR_PRE_DETECT, sizeof(GF_CMD_HEADER), logLevel, pinCpu0, out.get());
        if (!SendTaCommand(h, GF_TARGET_SENSOR, GF_CMD_SENSOR_DETECT, sizeof(GF_CMD_DETECT_SENSOR), logLevel, pinCpu0, out.get())) rc = 3;
        else {
            const auto* det = reinterpret_cast<const GF_CMD_DETECT_SENSOR*>(out->out_buf);
            std::printf("GW9578 sensor_info: id=%u chip_type=%u %ux%u\n", det->sensor_id, det->chip_type, det->width, det->height);
            if (out->err_code != 0) rc = 5;
        }
    } else if (_wcsicmp(argv[1], L"ta-untrust") == 0) {
        uint32_t en = (argc >= 3 && _wtoi(argv[2]) == 0) ? 0U : 1U;
        auto out = std::make_unique<SPFP_TA_SEND_OUT>();
        if (!SendTaCommandEx(h, GF_TARGET_PRODUCT_TEST, GF_CMD_TEST_UNTRUST_ENROLL_EN, sizeof(GF_CMD_UNTRUST_ENABLE), &en, sizeof(en), logLevel, pinCpu0, out.get())) rc = 3;
        else if (out->err_code != 0) rc = 5;
    } else if (_wcsicmp(argv[1], L"ta-group") == 0) {
        struct { uint32_t gid; char path[256]; } p{};
        p.gid = (argc >= 3 && argv[2][0] != L'-') ? static_cast<uint32_t>(_wtoi(argv[2])) : 0U;
        if (argc >= 4 && argv[3][0] != L'-') {
            WideCharToMultiByte(CP_ACP, 0, argv[3], -1, p.path, sizeof(p.path) - 1, nullptr, nullptr);
        } else {
            strcpy_s(p.path, sizeof(p.path), "/data/vendor/fpc");
        }
        auto out = std::make_unique<SPFP_TA_SEND_OUT>();
        if (!SendTaCommandEx(h, GF_TARGET_BIO, GF_CMD_BIO_SET_ACTIVE_GROUP, sizeof(GF_CMD_SET_ACTIVE_GROUP), &p, sizeof(p), logLevel, pinCpu0, out.get())) rc = 3;
        else if (out->err_code != 0) rc = 5;
    } else if (_wcsicmp(argv[1], L"ta-enroll-start") == 0) {
        struct { uint32_t gid; uint8_t hat_flag; uint8_t hat[69]; uint8_t pad[6]; } p{};
        p.gid = (argc >= 3 && argv[2][0] != L'-') ? static_cast<uint32_t>(_wtoi(argv[2])) : 0U;
        auto out = std::make_unique<SPFP_TA_SEND_OUT>();
        if (!SendTaCommandEx(h, GF_TARGET_BIO, GF_CMD_BIO_ENROLL, sizeof(GF_CMD_BIO_ENROLL_REQ), &p, sizeof(p), logLevel, pinCpu0, out.get())) rc = 3;
        else if (out->err_code != 0) rc = 5;
    } else if (_wcsicmp(argv[1], L"ta-auth-start") == 0) {
#pragma pack(push, 1)
        struct { uint32_t gid; uint64_t op_id; uint64_t res; } p{};
#pragma pack(pop)
        p.gid = (argc >= 3 && argv[2][0] != L'-') ? static_cast<uint32_t>(_wtoi(argv[2])) : 0U;
        auto out = std::make_unique<SPFP_TA_SEND_OUT>();
        if (!SendTaCommandEx(h, GF_TARGET_BIO, GF_CMD_BIO_AUTHENTICATE, sizeof(GF_CMD_BIO_AUTH_REQ), &p, sizeof(p), logLevel, pinCpu0, out.get())) rc = 3;
        else if (out->err_code != 0) rc = 5;
    } else if (_wcsicmp(argv[1], L"ta-capture") == 0) {
        struct { uint32_t flag; int32_t mode; uint32_t res; } p{};
        p.mode = (argc >= 3 && argv[2][0] != L'-') ? _wtoi(argv[2]) : GF_CAPTURE_MODE_ENROLL;
        p.flag = (argc >= 4 && argv[3][0] != L'-') ? static_cast<uint32_t>(_wtoi(argv[3])) : 0U;
        auto out = std::make_unique<SPFP_TA_SEND_OUT>();
        if (!SendTaCommandEx(h, GF_TARGET_SENSOR, GF_CMD_SENSOR_CAPTURE_IMAGE, sizeof(GF_CMD_CAPTURE_IMAGE), &p, sizeof(p), logLevel, pinCpu0, out.get())) rc = 3;
        else {
            HexDump(out->out_buf, out->out_len, sizeof(GF_CMD_CAPTURE_IMAGE));
            if (out->err_code != 0) rc = 5;
        }
    } else if (_wcsicmp(argv[1], L"ta-enroll-img") == 0) {
        auto out = std::make_unique<SPFP_TA_SEND_OUT>();
        if (!SendTaCommand(h, GF_TARGET_ALGO, GF_CMD_ALGO_ENROLL_IMAGE, sizeof(GF_CMD_ALGO_ENROLL_RSP), logLevel, pinCpu0, out.get())) rc = 3;
        else {
            const auto* r = reinterpret_cast<const GF_CMD_ALGO_ENROLL_RSP*>(out->out_buf);
            std::printf("ENROLL_IMG: gid=%u fid=%u samples_remaining=%u\n", r->gid, r->fid, r->samples_rem);
            HexDump(out->out_buf, out->out_len, sizeof(GF_CMD_ALGO_ENROLL_RSP));
            if (out->err_code != 0) rc = 5;
        }
    } else if (_wcsicmp(argv[1], L"ta-auth-img") == 0) {
        auto out = std::make_unique<SPFP_TA_SEND_OUT>();
        if (!SendTaCommand(h, GF_TARGET_ALGO, GF_CMD_ALGO_AUTH_IMAGE, sizeof(GF_CMD_ALGO_AUTH_RSP), logLevel, pinCpu0, out.get())) rc = 3;
        else {
            const auto* r = reinterpret_cast<const GF_CMD_ALGO_AUTH_RSP*>(out->out_buf);
            std::printf("AUTH_IMG: gid=%u matched_fid=%u\n", r->gid, r->matched_fid);
            HexDump(out->out_buf, out->out_len, sizeof(GF_CMD_ALGO_AUTH_RSP));
            if (out->err_code != 0) rc = 5;
        }
    } else if (_wcsicmp(argv[1], L"ta-save") == 0 && argc >= 4) {
        struct { uint32_t gid; uint32_t fid; } p{ static_cast<uint32_t>(_wtoi(argv[2])), static_cast<uint32_t>(_wtoi(argv[3])) };
        auto out = std::make_unique<SPFP_TA_SEND_OUT>();
        if (!SendTaCommandEx(h, GF_TARGET_BIO, GF_CMD_BIO_SAVE_TEMPLATES, sizeof(GF_CMD_SAVE_TEMPLATES), &p, sizeof(p), logLevel, pinCpu0, out.get())) rc = 3;
        else if (out->err_code != 0) rc = 5;
    } else if (_wcsicmp(argv[1], L"ta-enum") == 0) {
        auto out = std::make_unique<SPFP_TA_SEND_OUT>();
        if (!SendTaCommand(h, GF_TARGET_BIO, GF_CMD_BIO_ENUMERATE, 0x70U, logLevel, pinCpu0, out.get())) rc = 3;
        else HexDump(out->out_buf, out->out_len, 0x70U);
    } else if (_wcsicmp(argv[1], L"ta-cancel") == 0) {
        auto out = std::make_unique<SPFP_TA_SEND_OUT>();
        if (!SendTaCommand(h, GF_TARGET_BIO, GF_CMD_BIO_CANCEL, sizeof(GF_CMD_HEADER), logLevel, pinCpu0, out.get())) rc = 3;
    } else if (_wcsicmp(argv[1], L"probe-listeners") == 0 || (_wcsicmp(argv[1], L"probe-listener") == 0 && argc >= 3)) {
        uint32_t ids[4]{ 0x7099U, 0x0AU, 0x7000U, 0xC000U };
        int count = 4;
        if (_wcsicmp(argv[1], L"probe-listener") == 0) {
            ids[0] = static_cast<uint32_t>(wcstoul(argv[2], nullptr, 0));
            count = 1;
        }
        for (int i = 0; i < count; ++i) {
            SPFP_PROBE_LISTENER_IN in{ ids[i], 1U };
            SPFP_PROBE_LISTENER_OUT out{};
            if (!DeviceIoControl(h, IOCTL_SPFP_PROBE_LISTENER, &in, sizeof(in), &out, sizeof(out), &bytes, nullptr)) {
                std::fprintf(stderr, "ERROR: PROBE_LISTENER(0x%X) failed: win32=%lu\n", ids[i], GetLastError());
                rc = 3;
            } else {
                std::printf("LISTENER 0x%04X:\n", ids[i]);
                std::printf("  feat(0x02000603): nt=0x%08X res=[0x%llX, 0x%llX, 0x%llX, 0x%llX]\n",
                            static_cast<uint32_t>(out.ntstatus_feat),
                            static_cast<unsigned long long>(out.feat_res[0]),
                            static_cast<unsigned long long>(out.feat_res[1]),
                            static_cast<unsigned long long>(out.feat_res[2]),
                            static_cast<unsigned long long>(out.feat_res[3]));
                std::printf("  reg (0x32000206): nt=0x%08X pa=0x%08llX tz_res=0x%llX resp=0x%llX data=0x%llX -> %s\n",
                            static_cast<uint32_t>(out.ntstatus_reg),
                            static_cast<unsigned long long>(out.probe_pa),
                            static_cast<unsigned long long>(out.reg_tz_result),
                            static_cast<unsigned long long>(out.reg_tz_resp_type),
                            static_cast<unsigned long long>(out.reg_tz_data),
                            (out.ntstatus_reg == 0 && out.reg_tz_result == 0ULL) ? "WAS_NOT_REGISTERED (deregistered)" : "ALREADY_REGISTERED_OR_REJECTED");
                if (out.did_dereg) {
                    std::printf("  dereg(0x32000202): nt=0x%08X tz_res=0x%llX resp=0x%llX data=0x%llX\n",
                                static_cast<uint32_t>(out.ntstatus_dereg),
                                static_cast<unsigned long long>(out.dereg_tz_result),
                                static_cast<unsigned long long>(out.dereg_tz_resp_type),
                                static_cast<unsigned long long>(out.dereg_tz_data));
                }
            }
        }
    } else if (_wcsicmp(argv[1], L"test-fs-trigger") == 0) {
        SPFP_TEST_FS_TRIGGER_OUT out{};
        if (!DeviceIoControl(h, IOCTL_SPFP_TEST_FS_TRIGGER, nullptr, 0, &out, sizeof(out), &bytes, nullptr)) {
            std::fprintf(stderr, "ERROR: TEST_FS_TRIGGER failed: win32=%lu\n", GetLastError());
            rc = 3;
        } else {
            std::printf("TEST_FS_TRIGGER: nt=0x%08X reg0A=(nt=0x%08X tz=0x%llX pa=0x%llX) reg7000=(nt=0x%08X tz=0x%llX pa=0x%llX)\n",
                        static_cast<uint32_t>(out.ntstatus),
                        static_cast<uint32_t>(out.reg_0a_nt), static_cast<unsigned long long>(out.reg_0a_tz_res), static_cast<unsigned long long>(out.pa_0a),
                        static_cast<uint32_t>(out.reg_7000_nt), static_cast<unsigned long long>(out.reg_7000_tz_res), static_cast<unsigned long long>(out.pa_7000));
            std::printf("  ALGO_INIT: ta_status=%d err_code=%d base_ready=%u\n",
                        out.ta_status, out.ta_err_code, out.base_ready);
            std::printf("  nonzero bytes: 0x0A=%u, 0x7000=%u\n", out.nonzero_0a, out.nonzero_7000);
            if (out.nonzero_0a > 0U) {
                std::printf("--- 0x0A buffer head ---\n");
                HexDump(out.buf_0a_head, sizeof(out.buf_0a_head), 256U);
            }
            if (out.nonzero_7000 > 0U) {
                std::printf("--- 0x7000 buffer head ---\n");
                HexDump(out.buf_7000_head, sizeof(out.buf_7000_head), 256U);
            }
        }
    } else if (_wcsicmp(argv[1], L"ta-raw") == 0 && argc >= 4) {
        uint32_t targetId = static_cast<uint32_t>(_wtoi(argv[2]));
        uint32_t cmdId    = static_cast<uint32_t>(_wtoi(argv[3]));
        uint32_t len      = (argc >= 5 && argv[4][0] != L'-') ? static_cast<uint32_t>(_wtoi(argv[4])) : 256U;
        auto out = std::make_unique<SPFP_TA_SEND_OUT>();
        if (!SendTaCommand(h, targetId, cmdId, len, logLevel, pinCpu0, out.get())) rc = 3;
        else {
            HexDump(out->out_buf, out->out_len, 256U);
            PrintPrintableStrings(out->out_buf + sizeof(GF_CMD_HEADER),
                                  (out->out_len > sizeof(GF_CMD_HEADER)) ? (out->out_len - sizeof(GF_CMD_HEADER)) : 0U);
        }
    } else {
        Usage();
        rc = 1;
    }

    CloseHandle(h);
    return rc;
}
