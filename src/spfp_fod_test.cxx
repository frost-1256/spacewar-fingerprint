// SPDX-License-Identifier: MIT
//
// spfp_fod_test.cxx - Stage 1 interactive UDFPS optical capture / enroll / auth test window.
// Uses native WM_POINTERDOWN / WM_POINTERUP (0 ms latency, zero Windows press-and-hold ring)
// with a high-contrast illumination circle at Spacewar's exact GW9578 coordinates (540, 2170, r=94).

#include <windows.h>
#include <share.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>

#include "../common/gf_wire.h"
#include "../common/spacewar_fp_ioctl.h"

enum class Mode { Enroll, Auth };

static constexpr UINT_PTR kTimerCaptureDelay = 1;
static constexpr UINT     kSettleDelayMs     = 60;

static HANDLE   g_bridge      = INVALID_HANDLE_VALUE;
static Mode     g_mode        = Mode::Enroll;
static bool     g_busy        = false;
static bool     g_ready       = false;
static bool     g_fingerDown  = false;
static bool     g_waitLift    = false;
static int      g_colorMode   = 0; // 0 = #FFFFFF White, 1 = #00FF00 Green, 2 = #00FFFF Cyan
static uint32_t g_lastFid     = 0;
static uint32_t g_remSamples  = 20;
static COLORREF g_ringColor   = RGB(255, 255, 255);
static wchar_t  g_statusLine[256] = L"Initializing GW9578...";
static wchar_t  g_detailLine[256] = L"Hold finger firmly on circle -> lift after flash";
static FILE*    g_logFile     = nullptr;

static void LogMsg(const char* fmt, ...) {
    if (!g_logFile) {
        g_logFile = _fsopen("C:\\Temp\\spfp-stage0\\fod_test.log", "a", _SH_DENYNO);
    }
    if (!g_logFile) return;
    SYSTEMTIME st{};
    GetLocalTime(&st);
    std::fprintf(g_logFile, "[%02u:%02u:%02u.%03u] ", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    va_list ap;
    va_start(ap, fmt);
    std::vfprintf(g_logFile, fmt, ap);
    va_end(ap);
    std::fprintf(g_logFile, "\n");
    std::fflush(g_logFile);
}

static void DisableTouchFeedback(HWND hwnd) {
    using PfnSetWindowFeedbackSetting = BOOL(WINAPI*)(HWND, FEEDBACK_TYPE, DWORD, UINT32, const VOID*);
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (!u32) return;
    auto fn = reinterpret_cast<PfnSetWindowFeedbackSetting>(
        GetProcAddress(u32, "SetWindowFeedbackSetting"));
    if (!fn) return;
    BOOL disable = FALSE;
    const FEEDBACK_TYPE types[] = {
        FEEDBACK_TOUCH_CONTACTVISUALIZATION,
        FEEDBACK_TOUCH_TAP,
        FEEDBACK_TOUCH_DOUBLETAP,
        FEEDBACK_TOUCH_PRESSANDHOLD,
        FEEDBACK_TOUCH_RIGHTTAP,
        FEEDBACK_GESTURE_PRESSANDTAP
    };
    for (FEEDBACK_TYPE t : types) {
        fn(hwnd, t, 0, sizeof(disable), &disable);
    }
}

static bool SendTa(
    uint32_t targetId,
    uint32_t cmdId,
    uint32_t cmdBufLen,
    const void* payload,
    uint32_t payloadLen,
    SPFP_TA_SEND_OUT* out)
{
    auto in = std::make_unique<SPFP_TA_SEND_IN>();
    std::memset(in.get(), 0, sizeof(*in));
    in->target_id   = targetId;
    in->cmd_id      = cmdId;
    in->cmd_buf_len = cmdBufLen;
    if (payload && payloadLen > 0U && payloadLen <= SPFP_MAX_IO_PAYLOAD) {
        in->in_payload_len = payloadLen;
        std::memcpy(in->in_payload, payload, payloadLen);
    }
    DWORD bytes = 0;
    if (!DeviceIoControl(g_bridge, IOCTL_SPFP_TA_SEND, in.get(), sizeof(*in), out, sizeof(*out), &bytes, nullptr)) {
        LogMsg("IOCTL_SPFP_TA_SEND(%u,%u) win32=%lu", targetId, cmdId, GetLastError());
        return false;
    }
    LogMsg("TA(%u,%u) nt=0x%08X ta=%d err=%d (%s) rst=%u",
           targetId, cmdId, static_cast<uint32_t>(out->ntstatus),
           out->ta_status, out->err_code, gf_error_name(out->err_code), out->reset_flag);
    return (out->ntstatus == 0 && out->tz_result == 0);
}

static void StartModeSession(Mode m) {
    g_mode = m;
    g_waitLift = false;
    auto out = std::make_unique<SPFP_TA_SEND_OUT>();
    SendTa(GF_TARGET_BIO, GF_CMD_BIO_CANCEL, sizeof(GF_CMD_HEADER), nullptr, 0U, out.get());
    if (m == Mode::Enroll) {
        g_remSamples = 20;
        g_ringColor  = RGB(255, 255, 255);
#pragma pack(push, 1)
        struct { uint32_t gid; uint8_t hat_flag; uint8_t hat[69]; uint8_t pad[6]; } p{};
#pragma pack(pop)
        static_assert(sizeof(p) == sizeof(GF_CMD_BIO_ENROLL_REQ) - sizeof(GF_CMD_HEADER), "enroll payload");
        SendTa(GF_TARGET_BIO, GF_CMD_BIO_ENROLL, sizeof(GF_CMD_BIO_ENROLL_REQ), &p, sizeof(p), out.get());
        swprintf_s(g_statusLine, L"ENROLL MODE (0 / 20) [start=%d]", out->err_code);
        swprintf_s(g_detailLine, L"Press & hold finger flat on circle, lift when green");
    } else {
        g_ringColor = RGB(120, 200, 255);
#pragma pack(push, 1)
        struct { uint32_t gid; uint64_t op_id; uint64_t res; } p{};
#pragma pack(pop)
        static_assert(sizeof(p) == sizeof(GF_CMD_BIO_AUTH_REQ) - sizeof(GF_CMD_HEADER), "auth payload");
        SendTa(GF_TARGET_BIO, GF_CMD_BIO_AUTHENTICATE, sizeof(GF_CMD_BIO_AUTH_REQ), &p, sizeof(p), out.get());
        swprintf_s(g_statusLine, L"AUTH MODE [start=%d] - Place finger on circle", out->err_code);
        swprintf_s(g_detailLine, L"Test enrolled finger (MATCHED) vs another finger (NO MATCH)");
    }
}

static bool InitFingerprint() {
    g_bridge = CreateFileW(SPFP_USER_PATH, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (g_bridge == INVALID_HANDLE_VALUE) {
        swprintf_s(g_statusLine, L"ERROR: Cannot open %ls (win32=%lu)", SPFP_USER_PATH, GetLastError());
        LogMsg("Open bridge failed win32=%lu", GetLastError());
        return false;
    }

    DWORD bytes = 0;
    // Unload any previous TA instance so SENSOR_INIT / ALGO_INIT always start cleanly
    SPFP_TA_UNLOAD_IN uin{ 0U, 0U };
    SPFP_TA_UNLOAD_OUT uout{};
    DeviceIoControl(g_bridge, IOCTL_SPFP_TA_UNLOAD, &uin, sizeof(uin), &uout, sizeof(uout), &bytes, nullptr);

    SPFP_GPIO_POWER_IN pwr{ 1U, 15U };
    SPFP_GPIO_RESET_IN rst{ 11U, 10U };
    SPFP_GPIO_STATE g{};
    DeviceIoControl(g_bridge, IOCTL_SPFP_GPIO_POWER, &pwr, sizeof(pwr), &g, sizeof(g), &bytes, nullptr);
    DeviceIoControl(g_bridge, IOCTL_SPFP_GPIO_RESET, &rst, sizeof(rst), &g, sizeof(g), &bytes, nullptr);

    SPFP_TA_LOAD_IN ld{};
    ld.reuse_if_loaded = 0U;
    const wchar_t* ntPath = L"\\??\\C:\\DriverData\\goodixfp64.mbn";
    wcscpy_s(reinterpret_cast<wchar_t*>(ld.nt_path), SPFP_MAX_PATH_CHARS, ntPath);
    SPFP_TA_LOAD_OUT ldOut{};
    if (!DeviceIoControl(g_bridge, IOCTL_SPFP_TA_LOAD, &ld, sizeof(ld), &ldOut, sizeof(ldOut), &bytes, nullptr) || ldOut.app_id == 0U) {
        swprintf_s(g_statusLine, L"ERROR: TA load failed (nt=0x%08X)", static_cast<uint32_t>(ldOut.ntstatus));
        return false;
    }
    LogMsg("TA loaded app_id=%u reused=%u", ldOut.app_id, ldOut.reused_existing);

    auto out = std::make_unique<SPFP_TA_SEND_OUT>();
    SendTa(GF_TARGET_SENSOR, GF_CMD_SENSOR_WAKEUP, 64U, nullptr, 0U, out.get());
    SendTa(GF_TARGET_SENSOR, GF_CMD_SENSOR_PRE_DETECT, sizeof(GF_CMD_HEADER), nullptr, 0U, out.get());
    if (!SendTa(GF_TARGET_SENSOR, GF_CMD_SENSOR_DETECT, sizeof(GF_CMD_DETECT_SENSOR), nullptr, 0U, out.get()) || out->err_code != 0) {
        swprintf_s(g_statusLine, L"ERROR: DETECT_SENSOR failed (err=%d)", out->err_code);
        return false;
    }
    uint8_t sensorInitPayload[0x2D8 - sizeof(GF_CMD_HEADER)]{};
    sensorInitPayload[0x2D4 - sizeof(GF_CMD_HEADER)] = 1U;
    if (!SendTa(GF_TARGET_SENSOR, GF_CMD_SENSOR_INIT, 0x2D8U, sensorInitPayload, sizeof(sensorInitPayload), out.get()) || out->err_code != 0) {
        swprintf_s(g_statusLine, L"ERROR: SENSOR_INIT failed (err=%d)", out->err_code);
        return false;
    }
    uint8_t algoInitPayload[0xB4 - sizeof(GF_CMD_HEADER)]{};
    uint32_t loadCali = 1U;
    std::memcpy(algoInitPayload + (0x24U - sizeof(GF_CMD_HEADER)), &loadCali, sizeof(loadCali));
    if (!SendTa(GF_TARGET_ALGO, GF_CMD_ALGO_INIT, 0xB4U, algoInitPayload, sizeof(algoInitPayload), out.get()) || out->err_code != 0) {
        swprintf_s(g_statusLine, L"ERROR: ALGO_INIT failed (err=%d)", out->err_code);
        return false;
    }
    uint32_t spmtOut = 0U;
    std::memcpy(&spmtOut, out->out_buf + 0x24U, sizeof(spmtOut));
    LogMsg("ALGO_INIT +0x24=%u", spmtOut);

    uint32_t en = 1U;
    SendTa(GF_TARGET_PRODUCT_TEST, GF_CMD_TEST_UNTRUST_ENROLL_EN, sizeof(GF_CMD_UNTRUST_ENABLE), &en, sizeof(en), out.get());

#pragma pack(push, 1)
    struct { uint32_t gid; char path[256]; } grp{};
#pragma pack(pop)
    grp.gid = 0U;
    strcpy_s(grp.path, sizeof(grp.path), "/data/vendor/fpc");
    SendTa(GF_TARGET_BIO, GF_CMD_BIO_SET_ACTIVE_GROUP, sizeof(GF_CMD_SET_ACTIVE_GROUP), &grp, sizeof(grp), out.get());

    g_ready = true;
    StartModeSession(g_mode);
    return true;
}

static void RunCaptureNow(HWND hwnd) {
    if (!g_ready || g_busy) return;
    g_busy = true;
    g_waitLift = true;
    InvalidateRect(hwnd, nullptr, FALSE);
    UpdateWindow(hwnd);

    DWORD t0 = GetTickCount();
    auto outCap = std::make_unique<SPFP_TA_SEND_OUT>();
    struct { uint32_t flag; int32_t mode; uint32_t res; } cap{};
    cap.mode = (g_mode == Mode::Enroll) ? GF_CAPTURE_MODE_ENROLL : GF_CAPTURE_MODE_AUTH;
    cap.flag = 0U;

    bool capOk = SendTa(GF_TARGET_SENSOR, GF_CMD_SENSOR_CAPTURE_IMAGE, sizeof(GF_CMD_CAPTURE_IMAGE), &cap, sizeof(cap), outCap.get());
    DWORD tCap = GetTickCount() - t0;

    if (!capOk || outCap->err_code != 0) {
        g_ringColor = RGB(255, 80, 80);
        swprintf_s(g_statusLine, L"CAPTURE FAILED: err=%d (%hs) [%lu ms]",
                   outCap->err_code, gf_error_name(outCap->err_code), tCap);
        LogMsg("CAPTURE failed err=%d (%lu ms)", outCap->err_code, tCap);
    } else if (g_mode == Mode::Enroll) {
        auto outEn = std::make_unique<SPFP_TA_SEND_OUT>();
        SendTa(GF_TARGET_ALGO, GF_CMD_ALGO_ENROLL_IMAGE, sizeof(GF_CMD_ALGO_ENROLL_RSP), nullptr, 0U, outEn.get());
        DWORD tTot = GetTickCount() - t0;
        const auto* r = reinterpret_cast<const GF_CMD_ALGO_ENROLL_RSP*>(outEn->out_buf);
        LogMsg("ENROLL_IMG err=%d (%s) gid=%u fid=%u rem=%u (%lu ms)",
               outEn->err_code, gf_error_name(outEn->err_code), r->gid, r->fid, r->samples_rem, tTot);
        if (outEn->err_code == 0) {
            g_lastFid    = r->fid;
            g_remSamples = r->samples_rem;
            g_ringColor  = RGB(0, 230, 118);
            if (r->samples_rem == 0U) {
                struct { uint32_t gid; uint32_t fid; } sv{ r->gid, r->fid };
                auto outSv = std::make_unique<SPFP_TA_SEND_OUT>();
                SendTa(GF_TARGET_BIO, GF_CMD_BIO_SAVE_TEMPLATES, sizeof(GF_CMD_SAVE_TEMPLATES), &sv, sizeof(sv), outSv.get());
                LogMsg("SAVE_TEMPLATES(gid=%u,fid=%u) err=%d", r->gid, r->fid, outSv->err_code);
                StartModeSession(Mode::Auth);
                g_ringColor = RGB(0, 230, 118);
                swprintf_s(g_statusLine, L"ENROLL COMPLETE! fid=%u (save=%d) -> AUTH MODE",
                           r->fid, outSv->err_code);
                swprintf_s(g_detailLine, L"Lift finger, then press to test MATCH vs NO MATCH!");
            } else {
                uint32_t done = (r->samples_rem <= 20U) ? (20U - r->samples_rem) : 0U;
                swprintf_s(g_statusLine, L"OK! %u / 20  (rem=%u) [%lu ms]", done, r->samples_rem, tTot);
                swprintf_s(g_detailLine, L"Lift finger and press again slightly shifted");
            }
        } else {
            g_ringColor = RGB(255, 190, 40);
            uint32_t done = (r->samples_rem <= 20U) ? (20U - r->samples_rem) : 0U;
            swprintf_s(g_statusLine, L"RETRY (%u / 20): %d %hs [%lu ms]",
                       done, outEn->err_code, gf_error_name(outEn->err_code), tTot);
            swprintf_s(g_detailLine, L"Lift finger, press flatter & center on circle");
        }
    } else {
        auto outAu = std::make_unique<SPFP_TA_SEND_OUT>();
        SendTa(GF_TARGET_ALGO, GF_CMD_ALGO_AUTH_IMAGE, sizeof(GF_CMD_ALGO_AUTH_RSP), nullptr, 0U, outAu.get());
        DWORD tTot = GetTickCount() - t0;
        const auto* r = reinterpret_cast<const GF_CMD_ALGO_AUTH_RSP*>(outAu->out_buf);
        LogMsg("AUTH_IMG err=%d (%s) gid=%u matched_fid=%u (%lu ms)",
               outAu->err_code, gf_error_name(outAu->err_code), r->gid, r->matched_fid, tTot);
        if (outAu->err_code == 0 && r->matched_fid != 0U) {
            StartModeSession(Mode::Auth);
            g_ringColor = RGB(0, 255, 128);
            swprintf_s(g_statusLine, L"MATCHED!! fid=%u [%lu ms]", r->matched_fid, tTot);
            swprintf_s(g_detailLine, L"SUCCESS! Lift & test another finger to verify NO MATCH");
        } else {
            g_ringColor = RGB(255, 70, 70);
            swprintf_s(g_statusLine, L"NO MATCH (%d %hs) [%lu ms]",
                       outAu->err_code, gf_error_name(outAu->err_code), tTot);
            swprintf_s(g_detailLine, L"Lift finger and press again");
        }
    }

    g_busy = false;
    InvalidateRect(hwnd, nullptr, FALSE);
}

static void HandleContactDown(HWND hwnd, int x, int y) {
    RECT rc{};
    GetClientRect(hwnd, &rc);
    if (y >= 100 && y <= 260) {
        if (x >= rc.right - 280) {
            PostQuitMessage(0);
            return;
        }
        if (x <= 380) {
            StartModeSession(g_mode == Mode::Enroll ? Mode::Auth : Mode::Enroll);
            InvalidateRect(hwnd, nullptr, FALSE);
            return;
        }
        if (x > 380 && x < rc.right - 280) {
            g_colorMode = (g_colorMode + 1) % 3;
            InvalidateRect(hwnd, nullptr, FALSE);
            return;
        }
    }

    int dx = x - SPFP_FOD_CENTER_X;
    int dy = y - SPFP_FOD_CENTER_Y;
    if (dx * dx + dy * dy <= (SPFP_FOD_RADIUS + 50) * (SPFP_FOD_RADIUS + 50)) {
        g_fingerDown = true;
        if (!g_busy && !g_waitLift) {
            // Immediately brighten circle, then capture after 60 ms settle while finger is pressed flat!
            InvalidateRect(hwnd, nullptr, FALSE);
            UpdateWindow(hwnd);
            SetTimer(hwnd, kTimerCaptureDelay, kSettleDelayMs, nullptr);
        }
    }
}

static void HandleContactUp(HWND hwnd) {
    KillTimer(hwnd, kTimerCaptureDelay);
    g_fingerDown = false;
    g_waitLift   = false;
    InvalidateRect(hwnd, nullptr, FALSE);
}

static COLORREF GetFodColor() {
    if (g_colorMode == 1) return RGB(0, 255, 0);
    if (g_colorMode == 2) return RGB(0, 255, 255);
    return RGB(255, 255, 255);
}

static const wchar_t* GetFodColorName() {
    if (g_colorMode == 1) return L"LIGHT: GREEN";
    if (g_colorMode == 2) return L"LIGHT: CYAN";
    return L"LIGHT: WHITE";
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps{};
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc{};
        GetClientRect(hwnd, &rc);

        HBRUSH bg = CreateSolidBrush(RGB(8, 8, 12));
        FillRect(hdc, &rc, bg);
        DeleteObject(bg);

        RECT btnMode{ 30, 120, 360, 240 };
        RECT btnCol { 390, 120, rc.right - 300, 240 };
        RECT btnExit{ rc.right - 270, 120, rc.right - 30, 240 };
        HBRUSH b1 = CreateSolidBrush(RGB(38, 60, 96));
        HBRUSH b2 = CreateSolidBrush(RGB(45, 78, 52));
        HBRUSH b3 = CreateSolidBrush(RGB(110, 36, 36));
        FillRect(hdc, &btnMode, b1);
        FillRect(hdc, &btnCol,  b2);
        FillRect(hdc, &btnExit, b3);
        DeleteObject(b1);
        DeleteObject(b2);
        DeleteObject(b3);

        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, RGB(240, 240, 240));
        HFONT font = CreateFontW(34, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                 DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
        HFONT oldFont = static_cast<HFONT>(SelectObject(hdc, font));

        DrawTextW(hdc, g_mode == Mode::Enroll ? L"MODE: ENROLL" : L"MODE: AUTH",
                  -1, &btnMode, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(hdc, GetFodColorName(), -1, &btnCol, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(hdc, L"EXIT", -1, &btnExit, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        RECT statusRc{ 40, 320, rc.right - 40, 480 };
        SetTextColor(hdc, g_ringColor);
        DrawTextW(hdc, g_statusLine, -1, &statusRc, DT_CENTER | DT_WORDBREAK);

        RECT detailRc{ 40, 500, rc.right - 40, 620 };
        SetTextColor(hdc, RGB(180, 205, 240));
        DrawTextW(hdc, g_detailLine, -1, &detailRc, DT_CENTER | DT_WORDBREAK);

        // Progress bar in Enroll mode
        if (g_mode == Mode::Enroll) {
            uint32_t done = (g_remSamples <= 20U) ? (20U - g_remSamples) : 0U;
            RECT barBg{ 120, 660, rc.right - 120, 700 };
            HBRUSH brBg = CreateSolidBrush(RGB(40, 40, 50));
            FillRect(hdc, &barBg, brBg);
            DeleteObject(brBg);
            int fillW = static_cast<int>((barBg.right - barBg.left) * done / 20U);
            RECT barFg{ barBg.left, barBg.top, barBg.left + fillW, barBg.bottom };
            HBRUSH brFg = CreateSolidBrush(RGB(0, 230, 118));
            FillRect(hdc, &barFg, brFg);
            DeleteObject(brFg);
        }

        // Outer feedback ring (visible around finger!)
        {
            int rOuter = SPFP_FOD_RADIUS + 46;
            HPEN penOuter = CreatePen(PS_SOLID, 10, g_ringColor);
            HGDIOBJ oldB = SelectObject(hdc, GetStockObject(NULL_BRUSH));
            HGDIOBJ oldP = SelectObject(hdc, penOuter);
            Ellipse(hdc,
                    SPFP_FOD_CENTER_X - rOuter, SPFP_FOD_CENTER_Y - rOuter,
                    SPFP_FOD_CENTER_X + rOuter, SPFP_FOD_CENTER_Y + rOuter);
            SelectObject(hdc, oldB);
            SelectObject(hdc, oldP);
            DeleteObject(penOuter);
        }

        // Solid optical illumination disk at exact GW9578 coordinates (540, 2170, r=94..108)
        {
            int r = (g_fingerDown || g_busy) ? (SPFP_FOD_RADIUS + 14) : SPFP_FOD_RADIUS;
            COLORREF col = GetFodColor();
            HBRUSH br = CreateSolidBrush(col);
            HPEN   pn = CreatePen(PS_SOLID, 2, col);
            HGDIOBJ oldB = SelectObject(hdc, br);
            HGDIOBJ oldP = SelectObject(hdc, pn);
            Ellipse(hdc,
                    SPFP_FOD_CENTER_X - r, SPFP_FOD_CENTER_Y - r,
                    SPFP_FOD_CENTER_X + r, SPFP_FOD_CENTER_Y + r);
            SelectObject(hdc, oldB);
            SelectObject(hdc, oldP);
            DeleteObject(br);
            DeleteObject(pn);
        }

        SelectObject(hdc, oldFont);
        DeleteObject(font);
        EndPaint(hwnd, &ps);
        return 0;
    }

    case WM_TIMER:
        if (wp == kTimerCaptureDelay) {
            KillTimer(hwnd, kTimerCaptureDelay);
            if (g_fingerDown && !g_busy) {
                RunCaptureNow(hwnd);
            }
        }
        return 0;

    case WM_POINTERDOWN: {
        POINT pt{ static_cast<short>(LOWORD(lp)), static_cast<short>(HIWORD(lp)) };
        ScreenToClient(hwnd, &pt);
        HandleContactDown(hwnd, pt.x, pt.y);
        return 0; // Swallow pointer so Windows NEVER triggers press-and-hold right-click!
    }

    case WM_POINTERUPDATE:
        return 0;

    case WM_POINTERUP:
    case WM_POINTERCAPTURECHANGED:
        HandleContactUp(hwnd);
        return 0;

    case WM_LBUTTONDOWN:
        HandleContactDown(hwnd, static_cast<short>(LOWORD(lp)), static_cast<short>(HIWORD(lp)));
        return 0;

    case WM_LBUTTONUP:
        HandleContactUp(hwnd);
        return 0;

    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) {
            PostQuitMessage(0);
        }
        return 0;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR cmdLine, int) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    if (cmdLine && wcsstr(cmdLine, L"auth") != nullptr) {
        g_mode = Mode::Auth;
    }

    LogMsg("=== spfp-fod-test v2 start (mode=%s) ===", g_mode == Mode::Enroll ? "enroll" : "auth");
    InitFingerprint();

    WNDCLASSW wc{};
    wc.lpfnWndProc   = WndProc;
    wc.hInstance     = hInst;
    wc.lpszClassName = L"SpacewarFodTestClass";
    wc.hCursor       = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    RegisterClassW(&wc);

    int w = GetSystemMetrics(SM_CXSCREEN);
    int h = GetSystemMetrics(SM_CYSCREEN);
    LogMsg("Screen metrics: %dx%d", w, h);

    HWND hwnd = CreateWindowExW(
        WS_EX_TOPMOST,
        wc.lpszClassName,
        L"Spacewar UDFPS Stage 1 Test",
        WS_POPUP | WS_VISIBLE,
        0, 0, w, h,
        nullptr, nullptr, hInst, nullptr);

    DisableTouchFeedback(hwnd);
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (g_bridge != INVALID_HANDLE_VALUE) {
        CloseHandle(g_bridge);
    }
    if (g_logFile) {
        std::fclose(g_logFile);
    }
    return 0;
}
