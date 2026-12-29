// SPDX-License-Identifier: MIT
//
// SpacewarFodOverlay.cxx - Nothing Phone (1) (Spacewar) Windows Hello Fingerprint
// Optical FOD Overlay Service, Session Broker, and Multi-Desktop Overlay UI.
//
// Modes:
//   --service                        LocalSystem Session-0 Windows Service (SpacewarFodOverlay)
//   --broker                         Active-console-session LocalSystem broker (WinSta0\Default & Winlogon)
//   --console                        Interactive foreground broker with attached console logging
//   --ui [--seq N] [--purpose P]     Compact layered topmost FOD optical illumination window
//   --test-ui [--purpose P]          Offline UI rendering & touch test without WBDI driver

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <winioctl.h>
#include <ntddvdeo.h>

#include <cmath>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <cwctype>

// WDK 10.0.28000.0 winbio_types.h macro aliases for locked common/spacewar_wbf_abi.h
#ifndef WINBIO_BIR_FIELD_SUBTYPE
#define WINBIO_BIR_FIELD_SUBTYPE WINBIO_BIR_FIELD_BIOMETRIC_SUBTYPE
#endif
#ifndef WINBIO_BIR_FIELD_PURPOSE
#define WINBIO_BIR_FIELD_PURPOSE WINBIO_BIR_FIELD_BIOMETRIC_PURPOSE
#endif
#ifndef WINBIO_BIR_FIELD_DATA_QUALITY
#define WINBIO_BIR_FIELD_DATA_QUALITY WINBIO_BIR_FIELD_QUALITY
#endif

#include "../common/gf_wire.h"
#include "../common/spacewar_wbf_abi.h"

namespace spfp::overlay {

// ============================================================================
// Constants & Shared Names
// ============================================================================

static constexpr wchar_t kServiceName[]       = L"SpacewarFodOverlay";
static constexpr wchar_t kUiWindowClass[]     = L"SpacewarFodOverlayWindowClass";
static constexpr wchar_t kUiStopEventName[]   = L"Local\\SpacewarFodUiStop";
static constexpr wchar_t kUiUpdateEventName[] = L"Local\\SpacewarFodUiUpdate";

static constexpr int kPanelNativeWidth        = 1080;
static constexpr int kPanelNativeHeight       = 2400;
static constexpr int kFodPhysX                = SPFP_FOD_CENTER_X; // 540
static constexpr int kFodPhysY                = SPFP_FOD_CENTER_Y; // 2170
static constexpr int kFodIdleRadius           = SPFP_FOD_RADIUS;   // 94
static constexpr int kFodIllumRadius          = 108;
static constexpr int kFodHitRadius            = 120;
static constexpr int kFodWinSize              = 260;

static constexpr uint32_t kSettleDelayMs      = 60U;
static constexpr uint32_t kFeedbackFlashMs    = 200U;
static constexpr uint32_t kCooldownMs         = 350U;
static constexpr uint32_t kDisarmGraceMs      = 220U;
static constexpr uint32_t kEnrollTotalSteps   = 20U;
static constexpr uint32_t kTopmostTimerMs     = 400U;
static constexpr uint32_t kDesktopPollMs      = 250U;
static constexpr uint32_t kDriverRetryMs      = 500U;
static constexpr uint32_t kSessionPollMs      = 500U;
static constexpr uint32_t kUiStopWaitMs       = 300U;
static constexpr uint32_t kBrokerStopWaitMs   = 2000U;

static constexpr COLORREF kColorWhite = RGB(255,255,255);
static constexpr COLORREF kAccent = RGB(96,205,255);
static constexpr COLORREF kColorFbGreen = RGB(108,203,95);
static constexpr COLORREF kColorFbAmber = RGB(252,225,0);
static constexpr COLORREF kColorFbRed = RGB(255,153,164);

static constexpr double kPi                   = 3.14159265358979323846;

// ============================================================================
// Pure Testable Helpers: Geometry & Orientation Mapping
// ============================================================================

struct FodPlacement {
    int centerX;
    int centerY;
    int winX;
    int winY;
    int winSize;
    int idleRadius;
    int illumRadius;
    int hitRadius;
};

static inline int RoundEvenAtLeast(double v, int minVal) {
    int n = static_cast<int>(std::llround(v));
    if (n < minVal) {
        n = minVal;
    }
    if ((n & 1) != 0) {
        ++n;
    }
    return n;
}

static inline int RoundAtLeast(double v, int minVal) {
    int n = static_cast<int>(std::llround(v));
    return (n < minVal) ? minVal : n;
}

// Maps Spacewar's fixed physical GW9578 sensor position (540, 2170) on the
// native 1080x2400 portrait OLED panel into current desktop physical pixels.
//
// Spacewar panel hardware mapping (normalized physical -> desktop):
// DEFAULT (u,v), 90 (1-v,u), 180 (1-u,1-v), 270 (v,1-u).
static inline FodPlacement ComputeFodPlacement(
    DWORD pelsWidth,
    DWORD pelsHeight,
    DWORD displayOrientation)
{
    if (pelsWidth == 0U || pelsHeight == 0U) {
        pelsWidth          = static_cast<DWORD>(kPanelNativeWidth);
        pelsHeight         = static_cast<DWORD>(kPanelNativeHeight);
        displayOrientation = DMDO_DEFAULT;
    }

    const double uPhys = static_cast<double>(kFodPhysX) / static_cast<double>(kPanelNativeWidth);
    const double vPhys = static_cast<double>(kFodPhysY) / static_cast<double>(kPanelNativeHeight);

    double uDesk = uPhys;
    double vDesk = vPhys;
    switch (displayOrientation) {
    case DMDO_270:
        uDesk = vPhys;
        vDesk = 1.0 - uPhys;
        break;
    case DMDO_180:
        uDesk = 1.0 - uPhys;
        vDesk = 1.0 - vPhys;
        break;
    case DMDO_90:
        uDesk = 1.0 - vPhys;
        vDesk = uPhys;
        break;
    case DMDO_DEFAULT:
    default:
        uDesk = uPhys;
        vDesk = vPhys;
        break;
    }

    const int cx = static_cast<int>(std::llround(uDesk * static_cast<double>(pelsWidth)));
    const int cy = static_cast<int>(std::llround(vDesk * static_cast<double>(pelsHeight)));

    const DWORD shortSide = (pelsWidth < pelsHeight) ? pelsWidth : pelsHeight;
    double scale = static_cast<double>(shortSide) / static_cast<double>(kPanelNativeWidth);
    if (scale < 0.25) {
        scale = 0.25;
    } else if (scale > 2.0) {
        scale = 2.0;
    }

    FodPlacement p{};
    p.centerX     = cx;
    p.centerY     = cy;
    p.winSize     = RoundEvenAtLeast(static_cast<double>(kFodWinSize) * scale, 64);
    p.idleRadius  = RoundAtLeast(static_cast<double>(kFodIdleRadius) * scale, 20);
    p.illumRadius = RoundAtLeast(static_cast<double>(kFodIllumRadius) * scale, 24);
    p.hitRadius   = RoundAtLeast(static_cast<double>(kFodHitRadius) * scale, 28);
    p.winX        = cx - (p.winSize / 2);
    p.winY        = cy - (p.winSize / 2);
    return p;
}

static inline bool HitTestLocalPoint(int localX, int localY, const FodPlacement& p) {
    const int half = p.winSize / 2;
    const int64_t dx = static_cast<int64_t>(localX) - static_cast<int64_t>(half);
    const int64_t dy = static_cast<int64_t>(localY) - static_cast<int64_t>(half);
    const int64_t r  = static_cast<int64_t>(p.hitRadius);
    return (dx * dx + dy * dy) <= (r * r);
}

// ============================================================================
// Pure Testable Helpers: Desktop Name Sanitization & Broker Timing
// ============================================================================

static inline bool IsValidDesktopChar(wchar_t ch) {
    return (ch >= L'A' && ch <= L'Z') ||
           (ch >= L'a' && ch <= L'z') ||
           (ch >= L'0' && ch <= L'9') ||
           ch == L'_' || ch == L'-' || ch == L'.';
}

static inline void SanitizeDesktopName(const wchar_t* rawName, wchar_t* outBuf, size_t outChars) {
    if (!outBuf || outChars == 0U) {
        return;
    }
    const wchar_t* fallback = L"WinSta0\\Default";
    if (!rawName || rawName[0] == L'\0') {
        wcsncpy_s(outBuf, outChars, fallback, _TRUNCATE);
        return;
    }

    const wchar_t* name = rawName;
    static constexpr wchar_t kPrefix[] = L"WinSta0\\";
    static constexpr size_t  kPrefixLen = 8U;
    if (_wcsnicmp(name, kPrefix, kPrefixLen) == 0) {
        name += kPrefixLen;
    }

    size_t len = 0U;
    while (name[len] != L'\0') {
        if (!IsValidDesktopChar(name[len]) || len >= 64U) {
            wcsncpy_s(outBuf, outChars, fallback, _TRUNCATE);
            return;
        }
        ++len;
    }

    if (len == 0U) {
        wcsncpy_s(outBuf, outChars, fallback, _TRUNCATE);
        return;
    }
    // Reject "." and ".." path traversal tokens
    if ((len == 1U && name[0] == L'.') || (len == 2U && name[0] == L'.' && name[1] == L'.')) {
        wcsncpy_s(outBuf, outChars, fallback, _TRUNCATE);
        return;
    }

    if (kPrefixLen + len + 1U > outChars) {
        wcsncpy_s(outBuf, outChars, fallback, _TRUNCATE);
        return;
    }
    swprintf_s(outBuf, outChars, L"WinSta0\\%ls", name);
}

static inline bool IsInteractiveConsoleSession(DWORD sessionId) {
    return (sessionId != 0U && sessionId != 0xFFFFFFFFU);
}

static inline uint32_t BrokerDisarmDelayMs(uint32_t feedback) {
    switch (feedback) {
    case SPFP_FOD_FB_MATCHED:
    case SPFP_FOD_FB_ENROLL_DONE:
    case SPFP_FOD_FB_OK:
    case SPFP_FOD_FB_RETRY:
    case SPFP_FOD_FB_NO_MATCH:
        return kDisarmGraceMs;
    case SPFP_FOD_FB_IDLE:
    default:
        return 0U;
    }
}

static inline COLORREF FeedbackRingColor(uint32_t feedback) {
    switch (feedback) {
    case SPFP_FOD_FB_MATCHED:
    case SPFP_FOD_FB_ENROLL_DONE:
    case SPFP_FOD_FB_OK:
        return kColorFbGreen;
    case SPFP_FOD_FB_RETRY:
        return kColorFbAmber;
    case SPFP_FOD_FB_NO_MATCH:
        return kColorFbRed;
    case SPFP_FOD_FB_IDLE:
    case SPFP_FOD_FB_ARMED:
    case SPFP_FOD_FB_CAPTURING:
    default:
        return kColorWhite;
    }
}

// ============================================================================
// Pure Testable Helpers: Command-Line Parsing (Zero SHELL32 dependency)
// ============================================================================

enum class RunMode {
    DefaultService,
    Service,
    Broker,
    Console,
    Ui,
    TestUi,
};

struct LaunchOptions {
    RunMode  mode    = RunMode::DefaultService;
    uint32_t seq     = 0U;
    uint32_t purpose = 0U;
};

static inline bool ParseUint32Token(const wchar_t* s, uint32_t* out) {
    if (!s || !s[0] || !out) {
        return false;
    }
    wchar_t* end = nullptr;
    unsigned long val = std::wcstoul(s, &end, 0);
    if (end == s || *end != L'\0') {
        return false;
    }
    *out = static_cast<uint32_t>(val);
    return true;
}

static inline LaunchOptions ParseCommandLine(const wchar_t* cmdLine) {
    LaunchOptions opts{};
    if (!cmdLine) {
        return opts;
    }

    constexpr int kMaxArgs = 16;
    wchar_t tokens[kMaxArgs][64]{};
    int argc = 0;

    const wchar_t* p = cmdLine;
    while (*p != L'\0' && argc < kMaxArgs) {
        while (*p != L'\0' && std::iswspace(*p)) {
            ++p;
        }
        if (*p == L'\0') {
            break;
        }
        size_t len = 0U;
        if (*p == L'"') {
            ++p;
            while (*p != L'\0' && *p != L'"') {
                if (len + 1U < 64U) {
                    tokens[argc][len++] = *p;
                }
                ++p;
            }
            if (*p == L'"') {
                ++p;
            }
        } else {
            while (*p != L'\0' && !std::iswspace(*p)) {
                if (len + 1U < 64U) {
                    tokens[argc][len++] = *p;
                }
                ++p;
            }
        }
        tokens[argc][len] = L'\0';
        ++argc;
    }

    for (int i = 0; i < argc; ++i) {
        if (_wcsicmp(tokens[i], L"--service") == 0) {
            opts.mode = RunMode::Service;
        } else if (_wcsicmp(tokens[i], L"--broker") == 0) {
            opts.mode = RunMode::Broker;
        } else if (_wcsicmp(tokens[i], L"--console") == 0) {
            opts.mode = RunMode::Console;
        } else if (_wcsicmp(tokens[i], L"--ui") == 0) {
            opts.mode = RunMode::Ui;
        } else if (_wcsicmp(tokens[i], L"--test-ui") == 0) {
            opts.mode = RunMode::TestUi;
        } else if (_wcsicmp(tokens[i], L"--seq") == 0 && i + 1 < argc) {
            (void)ParseUint32Token(tokens[++i], &opts.seq);
        } else if (_wcsicmp(tokens[i], L"--purpose") == 0 && i + 1 < argc) {
            (void)ParseUint32Token(tokens[++i], &opts.purpose);
        }
    }
    return opts;
}

// ============================================================================
// Pure Testable Helpers: FOD UI Interaction State Machine
// ============================================================================

enum class UiPhase {
    Armed,
    Settling,
    Capturing,
    Disarmed,
};

struct UiAction {
    bool startSettleTimer   = false;
    bool cancelSettleTimer  = false;
    bool dispatchTrigger    = false;
    bool startFeedbackTimer = false;
    bool repaintImmediate   = false;
    bool repaint            = false;
    bool exitUi             = false;
};

class FodUiStateMachine {
public:
    void Init(uint32_t seq, uint32_t purpose, uint32_t samplesRem = 0U) {
        seq_             = seq;
        purpose_         = purpose;
        isEnroll_        = spfp_wbf_purpose_is_enroll(static_cast<WINBIO_BIR_PURPOSE>(purpose));
        samplesRem_      = (isEnroll_ && samplesRem > 0U && samplesRem <= kEnrollTotalSteps)
                             ? samplesRem
                             : kEnrollTotalSteps;
        samplesRemKnown_ = isEnroll_;
        phase_           = UiPhase::Armed;
        fingerDown_      = false;
        waitLift_        = false;
        cooldownUntilMs_ = 0ULL;
        activeFeedback_  = SPFP_FOD_FB_ARMED;
        feedbackUntilMs_ = 0ULL;
        driverArmed_     = true;
    }

    UiAction OnFingerDown(uint64_t nowMs, bool inHitRadius) {
        UiAction act{};
        if (!inHitRadius || phase_ == UiPhase::Disarmed) {
            return act;
        }
        if (phase_ == UiPhase::Settling || phase_ == UiPhase::Capturing) {
            fingerDown_ = true;
            return act;
        }

        // Gate re-trigger until finger lifts (WM_POINTERUP) OR 350 ms cooldown expires.
        if (waitLift_) {
            if (nowMs < cooldownUntilMs_) {
                fingerDown_ = true;
                return act;
            }
            waitLift_ = false;
        }

        fingerDown_          = true;
        phase_               = UiPhase::Settling;
        act.startSettleTimer = true;
        act.repaintImmediate = true;
        return act;
    }

    UiAction OnFingerUp(uint64_t /*nowMs*/) {
        UiAction act{};
        fingerDown_ = false;
        waitLift_   = false;

        if (phase_ == UiPhase::Settling) {
            // Early lift before 60 ms settle: cancel without wasting a capture!
            phase_                = UiPhase::Armed;
            act.cancelSettleTimer = true;
            act.repaint           = true;
        }
        return act;
    }

    UiAction OnSettleTimerFired(uint64_t /*nowMs*/) {
        UiAction act{};
        if (phase_ != UiPhase::Settling || !fingerDown_) {
            return act;
        }
        phase_               = UiPhase::Capturing;
        waitLift_            = true;
        act.dispatchTrigger  = true;
        act.repaintImmediate = true;
        return act;
    }

    UiAction OnTriggerCompleted(uint64_t nowMs, const SPFP_FOD_TRIGGER_OUT& out, bool ioctlOk) {
        UiAction act{};
        if (phase_ != UiPhase::Capturing) {
            return act;
        }

        phase_           = UiPhase::Armed;
        cooldownUntilMs_ = nowMs + kCooldownMs;

        if (ioctlOk && out.completed_capture != 0U) {
            if (IsFlashFeedback(out.feedback)) {
                activeFeedback_        = out.feedback;
                feedbackUntilMs_       = nowMs + kFeedbackFlashMs;
                act.startFeedbackTimer = true;
            }
            if (isEnroll_) {
                if (out.feedback == SPFP_FOD_FB_ENROLL_DONE) {
                    samplesRem_      = 0U;
                    samplesRemKnown_ = true;
                } else if (out.feedback == SPFP_FOD_FB_OK && out.samples_rem <= kEnrollTotalSteps) {
                    samplesRem_      = out.samples_rem;
                    samplesRemKnown_ = true;
                } else if (out.samples_rem > 0U && out.samples_rem <= kEnrollTotalSteps) {
                    samplesRem_      = out.samples_rem;
                    samplesRemKnown_ = true;
                }
            }
        }
        act.repaint = true;
        return act;
    }

    UiAction OnFeedbackTimerFired(uint64_t nowMs) {
        UiAction act{};
        if (feedbackUntilMs_ != 0ULL && nowMs >= feedbackUntilMs_) {
            feedbackUntilMs_ = 0ULL;
            activeFeedback_  = SPFP_FOD_FB_ARMED;
            act.repaint      = true;
        }
        return act;
    }

    UiAction OnDriverStateUpdate(uint64_t nowMs, const SPFP_FOD_STATE& st) {
        UiAction act{};
        if (phase_ == UiPhase::Disarmed) {
            return act;
        }

        seq_         = st.seq;
        driverArmed_ = (st.armed != 0U);

        if (st.armed != 0U) {
            const bool newEnroll = spfp_wbf_purpose_is_enroll(
                static_cast<WINBIO_BIR_PURPOSE>(st.purpose));
            if (newEnroll && !isEnroll_) {
                samplesRem_      = (st.samples_rem > 0U && st.samples_rem <= kEnrollTotalSteps)
                                     ? st.samples_rem
                                     : kEnrollTotalSteps;
                samplesRemKnown_ = true;
            }
            purpose_  = st.purpose;
            isEnroll_ = newEnroll;
        }

        if (st.feedback == SPFP_FOD_FB_ENROLL_DONE) {
            samplesRem_      = 0U;
            samplesRemKnown_ = true;
        } else if (st.samples_rem > 0U && st.samples_rem <= kEnrollTotalSteps) {
            samplesRem_      = st.samples_rem;
            samplesRemKnown_ = true;
        }

        if (st.armed == 0U && st.feedback == SPFP_FOD_FB_IDLE) {
            phase_                = UiPhase::Disarmed;
            act.cancelSettleTimer = true;
            act.exitUi            = true;
            return act;
        }

        if (phase_ != UiPhase::Capturing && IsFlashFeedback(st.feedback)) {
            activeFeedback_        = st.feedback;
            feedbackUntilMs_       = nowMs + kFeedbackFlashMs;
            act.startFeedbackTimer = true;
        }

        act.repaint = true;
        return act;
    }

    UiAction OnStopSignal() {
        UiAction act{};
        phase_                = UiPhase::Disarmed;
        act.cancelSettleTimer = true;
        act.exitUi            = true;
        return act;
    }

    UiPhase  Phase() const { return phase_; }
    bool     IsIlluminating() const { return phase_ == UiPhase::Settling || phase_ == UiPhase::Capturing; }
    bool     IsFingerDown() const { return fingerDown_; }
    bool     IsWaitingLift() const { return waitLift_; }
    bool     IsEnroll() const { return isEnroll_; }
    uint32_t SamplesRem() const { return samplesRem_; }
    uint32_t ActiveFeedback() const { return activeFeedback_; }
    COLORREF CurrentRingColor() const { return FeedbackRingColor(activeFeedback_); }
    uint32_t Seq() const { return seq_; }
    uint32_t Purpose() const { return purpose_; }

    // Returns progress in [0.0, 1.0] when enrolling with known count, or -1.0 when hidden.
    double EnrollProgress() const {
        if (!isEnroll_ || !samplesRemKnown_) {
            return -1.0;
        }
        if (samplesRem_ == 0U) {
            return 1.0;
        }
        if (samplesRem_ <= kEnrollTotalSteps) {
            return static_cast<double>(kEnrollTotalSteps - samplesRem_) /
                   static_cast<double>(kEnrollTotalSteps);
        }
        return -1.0;
    }

private:
    static bool IsFlashFeedback(uint32_t fb) {
        return fb == SPFP_FOD_FB_MATCHED ||
               fb == SPFP_FOD_FB_ENROLL_DONE ||
               fb == SPFP_FOD_FB_OK ||
               fb == SPFP_FOD_FB_RETRY ||
               fb == SPFP_FOD_FB_NO_MATCH;
    }

    UiPhase  phase_           = UiPhase::Armed;
    uint32_t seq_             = 0U;
    uint32_t purpose_         = 0U;
    bool     isEnroll_        = false;
    uint32_t samplesRem_      = kEnrollTotalSteps;
    bool     samplesRemKnown_ = false;
    bool     fingerDown_      = false;
    bool     waitLift_        = false;
    uint64_t cooldownUntilMs_ = 0ULL;
    uint32_t activeFeedback_  = SPFP_FOD_FB_ARMED;
    uint64_t feedbackUntilMs_ = 0ULL;
    bool     driverArmed_     = true;
};

struct FpPt {
    float x;
    float y;
};

struct FpPoly {
    FpPt  pts[72];
    int   count;
    float minX, maxX, minY, maxY;
};

static inline float Clamp01(float v) {
    return (v < 0.0f) ? 0.0f : ((v > 1.0f) ? 1.0f : v);
}

static inline float SegDistSq(float px, float py, float ax, float ay, float bx, float by) {
    const float vx = bx - ax;
    const float vy = by - ay;
    const float wx = px - ax;
    const float wy = py - ay;
    const float l2 = vx * vx + vy * vy;
    float t = 0.0f;
    if (l2 > 1e-6f) {
        t = (wx * vx + wy * vy) / l2;
        if (t < 0.0f) t = 0.0f;
        else if (t > 1.0f) t = 1.0f;
    }
    const float dx = px - (ax + t * vx);
    const float dy = py - (ay + t * vy);
    return dx * dx + dy * dy;
}

static inline void BlendSrcOver(
    float& dr, float& dg, float& db, float& da,
    float sr, float sg, float sb, float sa)
{
    if (sa <= 0.0f) {
        return;
    }
    if (sa > 1.0f) {
        sa = 1.0f;
    }
    const float inv = 1.0f - sa;
    // Straight-alpha inputs blended into premultiplied destination (dr,dg,db are premultiplied)
    dr = sr * sa + dr * inv;
    dg = sg * sa + dg * inv;
    db = sb * sa + db * inv;
    da = sa + da * inv;
}

static void AppendCubicToPoly(
    FpPoly& poly,
    float x0, float y0, float x1, float y1,
    float x2, float y2, float x3, float y3,
    float cx, float cy, float iconScale)
{
    constexpr int kSteps = 16;
    for (int i = 1; i <= kSteps; ++i) {
        if (poly.count >= 72) {
            break;
        }
        const float t  = static_cast<float>(i) / static_cast<float>(kSteps);
        const float mt = 1.0f - t;
        const float b0 = mt * mt * mt;
        const float b1 = 3.0f * mt * mt * t;
        const float b2 = 3.0f * mt * t * t;
        const float b3 = t * t * t;
        const float vx = b0 * x0 + b1 * x1 + b2 * x2 + b3 * x3;
        const float vy = b0 * y0 + b1 * y1 + b2 * y2 + b3 * y3;
        poly.pts[poly.count++] = {
            cx + (vx - 11.8f) * iconScale,
            cy + (vy - 11.5f) * iconScale
        };
    }
}

static void BuildFingerprintPolys(FpPoly (&polys)[6], float cx, float cy, float iconScale, float pad) {
    struct Seg { float x1, y1, x2, y2, x3, y3; };
    struct CurveSpec {
        float sx, sy;
        int   segCount;
        Seg   segs[4];
    };
    // Rounded fingerprint ridges in a 24-unit viewBox
    static constexpr CurveSpec kCurves[6] = {
        // 1. Top crown cap
        { 5.5f, 4.7f, 2, {
            { 7.2f, 3.2f, 10.3f, 2.5f, 12.0f, 2.5f },
            { 15.0f, 2.5f, 17.6f, 4.1f, 20.0f, 6.6f },
        }},
        // 2. Outer arch
        { 4.3f, 8.9f, 3, {
            { 5.3f, 6.1f, 8.4f, 4.8f, 12.0f, 4.8f },
            { 16.0f, 4.8f, 19.1f, 7.8f, 19.3f, 11.8f },
            { 19.4f, 13.5f, 19.2f, 15.1f, 18.7f, 16.7f },
        }},
        // 3. Left lower outer ridge
        { 4.1f, 12.2f, 1, {
            { 4.2f, 14.1f, 4.7f, 15.9f, 5.6f, 17.5f },
        }},
        // 4. Mid arch
        { 7.7f, 19.1f, 4, {
            { 6.8f, 17.0f, 6.4f, 14.6f, 6.4f, 12.1f },
            { 6.4f, 9.1f, 8.9f, 7.1f, 12.0f, 7.1f },
            { 15.1f, 7.1f, 17.2f, 9.3f, 17.2f, 12.2f },
            { 17.2f, 14.7f, 16.7f, 17.1f, 15.8f, 19.2f },
        }},
        // 5. Inner arch
        { 10.0f, 20.5f, 4, {
            { 9.1f, 18.1f, 8.8f, 15.3f, 8.8f, 12.2f },
            { 8.8f, 10.5f, 10.2f, 9.4f, 12.0f, 9.4f },
            { 13.8f, 9.4f, 14.9f, 10.6f, 14.9f, 12.3f },
            { 14.9f, 14.9f, 14.5f, 17.5f, 13.5f, 20.0f },
        }},
        // 6. Center core ridge
        { 12.0f, 12.0f, 1, {
            { 12.0f, 14.7f, 12.0f, 18.1f, 11.9f, 21.0f },
        }},
    };

    for (int ci = 0; ci < 6; ++ci) {
        FpPoly& pl = polys[ci];
        pl.count = 0;
        float curX = kCurves[ci].sx;
        float curY = kCurves[ci].sy;
        pl.pts[pl.count++] = {
            cx + (curX - 11.8f) * iconScale,
            cy + (curY - 11.5f) * iconScale
        };
        for (int si = 0; si < kCurves[ci].segCount; ++si) {
            const Seg& s = kCurves[ci].segs[si];
            AppendCubicToPoly(pl, curX, curY, s.x1, s.y1, s.x2, s.y2, s.x3, s.y3, cx, cy, iconScale);
            curX = s.x3;
            curY = s.y3;
        }
        float minX = 1e9f, maxX = -1e9f, minY = 1e9f, maxY = -1e9f;
        for (int k = 0; k < pl.count; ++k) {
            if (pl.pts[k].x < minX) minX = pl.pts[k].x;
            if (pl.pts[k].x > maxX) maxX = pl.pts[k].x;
            if (pl.pts[k].y < minY) minY = pl.pts[k].y;
            if (pl.pts[k].y > maxY) maxY = pl.pts[k].y;
        }
        pl.minX = minX - pad;
        pl.maxX = maxX + pad;
        pl.minY = minY - pad;
        pl.maxY = maxY + pad;
    }
}

struct VisualFrame {
    float opacity = 1, zoom = 1, pulse = 0;
    double progress = -1;
    COLORREF status = kColorWhite, accent = kAccent;
    bool active = false, completed = false;
};

static COLORREF ReadableAccent(DWORD argb) {
    const int r = (argb >> 16) & 255, g = (argb >> 8) & 255, b = argb & 255;
    const int light = (21*r + 72*g + 7*b)/100;
    if (!light) return kAccent;
    const auto lift = [light](int c) {
        return light >= 165 ? c : c + (255-c)*(165-light)/(255-light);
    };
    return RGB(lift(r), lift(g), lift(b));
}

struct FluentMotion {
    bool started = false;
    uint64_t show = 0, sweep = 0, flash = 0;
    double from = -1, target = -1;
    COLORREF last = kColorWhite;

    static float Ease(uint64_t elapsed, float duration) {
        const float t = 1 - Clamp01(static_cast<float>(elapsed)/duration);
        return 1 - t*t*t;
    }

    VisualFrame Sample(uint64_t now, bool capture, double progress, COLORREF status) {
        VisualFrame f{};
        if (!started) {
            started = true;
            show = now;
            sweep = now;
            from = target = progress;
            last = kColorWhite;
        }
        if (capture) {
            // Driver updates can arrive before trigger completion. Freeze the
            // pre-capture target so the new sample still sweeps after release.
            from = target;
            last = kColorWhite;
            showFinished = true;
            return f;
        }
        f.completed = progress >= 1;
        f.opacity = showFinished ? 1 : Ease(now-show, 150);
        f.zoom = .92f + .08f*f.opacity;
        f.progress = from + (target-from)*Ease(now-sweep,180);
        if (target != progress) {
            if (target < 0 || progress < target) f.progress = progress;
            from = f.progress;
            target = progress;
            sweep = now;
        }
        if (status != last) flash = now;
        last = f.status = status;
        if (status != kColorWhite) {
            const float t = Clamp01(static_cast<float>(now-flash)/kFeedbackFlashMs);
            f.pulse = 1 - t*t*(3-2*t);
        }
        f.active = f.opacity < 1 || (from != target && now-sweep < 180) || f.pulse > 0;
        return f;
    }
    bool showFinished = false;
};

static void RenderPixels(uint32_t* pixels, const FodPlacement& placement,
                         bool capture, const VisualFrame& frame) {
    const int w = placement.winSize;
    const float cx = static_cast<float>(w) * 0.5f;
    const float cy = static_cast<float>(w) * 0.5f;
    const float scale = static_cast<float>(w) / static_cast<float>(kFodWinSize) * frame.zoom;

    if (capture) {
        const float r = static_cast<float>(placement.illumRadius);
        for (int y = 0; y < w; ++y) {
            const float dy = static_cast<float>(y) + .5f - cy;
            for (int x = 0; x < w; ++x) {
                const float dx = static_cast<float>(x) + .5f - cx;
                pixels[y*w+x] = dx*dx + dy*dy <= r*r ? 0xffffffffU : 0U;
            }
        }
    } else {
        const float rBadge = 76*scale;
        const float shadowRad = 14*scale;
        const float rOuterSq = 96*96*scale*scale;
        const float iconScale = 4.65f*scale;
        const float ridgeHw   = 1.65f * scale;
        const float rIconMax  = 56.0f * scale;

        FpPoly polys[6]{};
        BuildFingerprintPolys(polys, cx, cy, iconScale, ridgeHw + 5.0f * scale);

        const double progress = frame.progress;
        const float pulse = frame.pulse;
        const COLORREF rim = frame.status == kColorFbRed ? RGB(255,107,122) : frame.status;
        const float ringR = GetRValue(rim)/255.f, ringG = GetGValue(rim)/255.f, ringB = GetBValue(rim)/255.f;
        const auto tint = [pulse](int c) { return 1 - .78f*pulse*(1-c/255.f); };
        const float ridgeR = tint(GetRValue(frame.status)), ridgeG = tint(GetGValue(frame.status));
        const float ridgeB = tint(GetBValue(frame.status));

        const float progR      = rBadge - 1.2f * scale;
        const float progHw     = 1.5f * scale;
        const float sweepRad   = static_cast<float>(Clamp01(static_cast<float>(progress)) * (2.0 * kPi));
        const float e0x        = cx;
        const float e0y        = cy - progR;
        const float e1x        = cx + progR * std::sin(sweepRad);
        const float e1y        = cy - progR * std::cos(sweepRad);
        const COLORREF arc = frame.completed || progress >= 1 ? kColorFbGreen : frame.accent;
        const float arcR = GetRValue(arc)/255.f, arcG = GetGValue(arc)/255.f, arcB = GetBValue(arc)/255.f;

        for (int y = 0; y < w; ++y) {
            const float py  = static_cast<float>(y) + 0.5f;
            const float dy  = py - cy;
            const float dy2 = dy * dy;
            uint32_t* row = pixels + static_cast<size_t>(y) * static_cast<size_t>(w);

            for (int x = 0; x < w; ++x) {
                const float px = static_cast<float>(x) + 0.5f;
                const float dx = px - cx;
                const float d2 = dx * dx + dy2;
                if (d2 >= rOuterSq) {
                    row[x] = 0U;
                    continue;
                }
                const float d = std::sqrt(d2);

                // Premultiplied destination pixel accumulator
                float dr = 0.0f, dg = 0.0f, db = 0.0f, da = 0.0f;

                const float cover = Clamp01(rBadge-d+.5f);
                const float sy = dy-4*scale;
                const float shadow = Clamp01(1-(std::sqrt(dx*dx+sy*sy)-rBadge)/shadowRad);
                da = .16f*shadow*shadow*(1-cover);
                if (cover > 0) {
                    // Stable screen-space grain, independent of the animation clock.
                    uint32_t h = x*0x9e3779b9U + y*0x85ebca6bU;
                    h = (h ^ (h >> 16))*0x7feb352dU;
                    const float grain = (static_cast<float>(h >> 24)/255.f-.5f)*.032f;
                    const float light = Clamp01(.5f-.5f*dy/rBadge);
                    const float smoke = 30/255.f + grain + .042f*light*light;
                    BlendSrcOver(dr,dg,db,da,smoke,smoke+.008f,smoke+.032f,.45f*cover);
                    const float edge = Clamp01(d-rBadge+scale+.5f)*cover;
                    BlendSrcOver(dr,dg,db,da,1,1,1,edge*(.08f+.06f*light+.20f*light*light));
                    if (pulse > 0) {
                        const float radial = d/rBadge;
                        const float glow = Clamp01(1-std::fabs(radial-.82f-.15f*pulse)*5);
                        BlendSrcOver(dr,dg,db,da,ringR,ringG,ringB,
                            pulse*cover*(.12f*(1-radial)+.17f*glow*glow));
                        const float band = Clamp01(rBadge-d+.5f)*Clamp01(d-rBadge+2.6f*scale+.5f);
                        BlendSrcOver(dr,dg,db,da,ringR,ringG,ringB,pulse*band*(.68f+.3f*light));
                    }
                }
                if (progress >= 0 && std::fabs(d-progR) < progHw+.5f) {
                    const float ringBand = Clamp01(progHw - std::fabs(d - progR) + 0.5f);
                    if (ringBand > 0.0f) {
                        BlendSrcOver(dr, dg, db, da, 1.0f, 1.0f, 1.0f, 0.14f * ringBand);
                    }
                    if (progress > 0.0) {
                        float acov = 0.0f;
                        if (progress >= 0.999) {
                            acov = ringBand;
                        } else {
                            float ang = std::atan2(dy, dx) + static_cast<float>(kPi * 0.5);
                            if (ang < 0.0f) {
                                ang += static_cast<float>(2.0 * kPi);
                            }
                            if (ang <= sweepRad) {
                                acov = ringBand;
                            } else {
                                const float de0 = std::hypot(px - e0x, py - e0y);
                                const float de1 = std::hypot(px - e1x, py - e1y);
                                const float de  = (de0 < de1) ? de0 : de1;
                                acov = Clamp01(progHw - de + 0.5f);
                            }
                        }
                        if (acov > 0.0f) {
                            BlendSrcOver(dr, dg, db, da, arcR, arcG, arcB, 0.95f * acov);
                        }
                    }
                }

                // 4. Slender anti-aliased vector fingerprint ridges with subtle contrast micro-shadow
                if (d < rIconMax) {
                    float minD2 = 1e9f;
                    for (int ci = 0; ci < 6; ++ci) {
                        const FpPoly& pl = polys[ci];
                        if (px < pl.minX || px > pl.maxX || py < pl.minY || py > pl.maxY) {
                            continue;
                        }
                        for (int k = 0; k < pl.count - 1; ++k) {
                            const float sd2 = SegDistSq(
                                px, py,
                                pl.pts[k].x, pl.pts[k].y,
                                pl.pts[k + 1].x, pl.pts[k + 1].y);
                            if (sd2 < minD2) {
                                minD2 = sd2;
                            }
                        }
                    }
                    if (minD2 < 1e8f) {
                        const float minD = std::sqrt(minD2);
                        const float shRad = 4.0f * scale;
                        if (minD < (ridgeHw + shRad)) {
                            const float sh = Clamp01(1.0f - (minD > ridgeHw ? (minD - ridgeHw) : 0.0f) / shRad);
                            BlendSrcOver(dr, dg, db, da, 0.0f, 0.0f, 0.0f, 0.24f * sh * sh);
                        }
                        const float rcov = Clamp01(ridgeHw - minD + 0.5f);
                        if (rcov > 0.0f) {
                            BlendSrcOver(dr, dg, db, da, ridgeR, ridgeG, ridgeB, 0.94f * rcov);
                        }
                    }
                }

                const uint32_t outA = static_cast<uint32_t>(std::lround(Clamp01(da) * frame.opacity * 255.0f));
                const uint32_t outR = static_cast<uint32_t>(std::lround(Clamp01(dr) * frame.opacity * 255.0f));
                const uint32_t outG = static_cast<uint32_t>(std::lround(Clamp01(dg) * frame.opacity * 255.0f));
                const uint32_t outB = static_cast<uint32_t>(std::lround(Clamp01(db) * frame.opacity * 255.0f));
                row[x] = (outA << 24) | (outR << 16) | (outG << 8) | outB;
            }
        }
    }

}

#ifndef SPFP_OVERLAY_HOST_TEST

static COLORREF SystemAccent() {
    DWORD value = 0, bytes = sizeof(value);
    RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\DWM",
        L"ColorizationColor", RRF_RT_REG_DWORD | RRF_ZEROONFAILURE, nullptr, &value, &bytes);
    return ReadableAccent(value);
}

// ============================================================================
// Runtime Logging (Console & OutputDebugString)
// ============================================================================

static bool g_consoleEnabled = false;

static void LogLine(const char* fmt, ...) {
    char body[512]{};
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);

    char line[600]{};
    SYSTEMTIME st{};
    GetLocalTime(&st);
    std::snprintf(
        line, sizeof(line),
        "[%02u:%02u:%02u.%03u][SpacewarFodOverlay] %s\r\n",
        st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, body);
    OutputDebugStringA(line);
    if (g_consoleEnabled) {
        std::fputs(line, stdout);
        std::fflush(stdout);
    }
}

// ============================================================================
// Utility: Self Path, Privileges, Input Desktop, Display Brightness
// ============================================================================

static bool GetSelfExePath(wchar_t* outPath, DWORD outChars) {
    if (!outPath || outChars == 0U) {
        return false;
    }
    DWORD n = GetModuleFileNameW(nullptr, outPath, outChars);
    return (n > 0U && n < outChars);
}

static void EnableTokenPrivilege(HANDLE hToken, const wchar_t* privName) {
    LUID luid{};
    if (!LookupPrivilegeValueW(nullptr, privName, &luid)) {
        return;
    }
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount           = 1;
    tp.Privileges[0].Luid       = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr);
}

static bool QueryActiveInputDesktop(wchar_t* outFullName, size_t outChars) {
    HDESK hDesk = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!hDesk) {
        SanitizeDesktopName(nullptr, outFullName, outChars);
        return false;
    }
    wchar_t rawName[128]{};
    DWORD needed = 0;
    BOOL ok = GetUserObjectInformationW(
        hDesk, UOI_NAME, rawName, static_cast<DWORD>(sizeof(rawName) - sizeof(wchar_t)), &needed);
    CloseDesktop(hDesk);
    SanitizeDesktopName(ok ? rawName : nullptr, outFullName, outChars);
    return ok != FALSE;
}

class BrightnessBooster {
public:
    BrightnessBooster() = default;
    ~BrightnessBooster() { Restore(); }

    BrightnessBooster(const BrightnessBooster&) = delete;
    BrightnessBooster& operator=(const BrightnessBooster&) = delete;

    void BoostToMax() {
        if (boosted_) {
            return;
        }
        HANDLE hLcd = CreateFileW(
            L"\\\\.\\LCD",
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            0,
            nullptr);
        if (hLcd == INVALID_HANDLE_VALUE) {
            return;
        }
        DISPLAY_BRIGHTNESS cur{};
        DWORD bytes = 0;
        if (DeviceIoControl(
                hLcd,
                IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS,
                nullptr, 0,
                &cur, sizeof(cur),
                &bytes,
                nullptr) && bytes >= sizeof(cur))
        {
            saved_ = cur;
            DISPLAY_BRIGHTNESS maxVal{};
            maxVal.ucDisplayPolicy = DISPLAYPOLICY_BOTH;
            maxVal.ucACBrightness  = 100U;
            maxVal.ucDCBrightness  = 100U;
            if (DeviceIoControl(
                    hLcd,
                    IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS,
                    &maxVal, sizeof(maxVal),
                    nullptr, 0,
                    &bytes,
                    nullptr))
            {
                boosted_ = true;
                LogLine("Brightness boosted 100%% (saved AC=%u DC=%u policy=%u)",
                        static_cast<unsigned>(saved_.ucACBrightness),
                        static_cast<unsigned>(saved_.ucDCBrightness),
                        static_cast<unsigned>(saved_.ucDisplayPolicy));
            }
        }
        CloseHandle(hLcd);
    }

    void Restore() {
        if (!boosted_) {
            return;
        }
        boosted_ = false;
        HANDLE hLcd = CreateFileW(
            L"\\\\.\\LCD",
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            0,
            nullptr);
        if (hLcd == INVALID_HANDLE_VALUE) {
            return;
        }
        DISPLAY_BRIGHTNESS restore = saved_;
        restore.ucDisplayPolicy = DISPLAYPOLICY_BOTH;
        DWORD bytes = 0;
        (void)DeviceIoControl(
            hLcd,
            IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS,
            &restore, sizeof(restore),
            nullptr, 0,
            &bytes,
            nullptr);
        CloseHandle(hLcd);
        LogLine("Brightness restored (AC=%u DC=%u)",
                static_cast<unsigned>(restore.ucACBrightness),
                static_cast<unsigned>(restore.ucDCBrightness));
    }

private:
    bool               boosted_ = false;
    DISPLAY_BRIGHTNESS saved_{};
};

// ============================================================================
// Mode 3: --ui and --test-ui (Layered Topmost FOD Optical Illumination Window)
// ============================================================================

static constexpr UINT_PTR kTimerSettle   = 1;
static constexpr UINT_PTR kTimerFeedback = 2;
static constexpr UINT_PTR kTimerTopmost  = 3;
static constexpr UINT     kMsgTriggerDone = WM_APP + 1;

static void EnablePerMonitorDpiV2() {
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (!u32) {
        return;
    }
    using PfnSetDpiCtx = BOOL(WINAPI*)(DPI_AWARENESS_CONTEXT);
    auto fn = reinterpret_cast<PfnSetDpiCtx>(
        GetProcAddress(u32, "SetProcessDpiAwarenessContext"));
    if (fn) {
        (void)fn(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        return;
    }
    using PfnSetDpiAware = BOOL(WINAPI*)();
    auto fnLegacy = reinterpret_cast<PfnSetDpiAware>(
        GetProcAddress(u32, "SetProcessDPIAware"));
    if (fnLegacy) {
        (void)fnLegacy();
    }
}

static void DisableAllTouchFeedback(HWND hwnd) {
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (!u32) {
        return;
    }
    using PfnSetWindowFeedbackSetting =
        BOOL(WINAPI*)(HWND, FEEDBACK_TYPE, DWORD, UINT32, const VOID*);
    auto fn = reinterpret_cast<PfnSetWindowFeedbackSetting>(
        GetProcAddress(u32, "SetWindowFeedbackSetting"));
    if (!fn) {
        return;
    }
    BOOL disable = FALSE;
    const FEEDBACK_TYPE ids[] = {
        FEEDBACK_TOUCH_CONTACTVISUALIZATION,
        FEEDBACK_PEN_BARRELVISUALIZATION,
        FEEDBACK_PEN_TAP,
        FEEDBACK_PEN_DOUBLETAP,
        FEEDBACK_PEN_PRESSANDHOLD,
        FEEDBACK_PEN_RIGHTTAP,
        FEEDBACK_TOUCH_TAP,
        FEEDBACK_TOUCH_DOUBLETAP,
        FEEDBACK_TOUCH_PRESSANDHOLD,
        FEEDBACK_TOUCH_RIGHTTAP,
        FEEDBACK_GESTURE_PRESSANDTAP,
        static_cast<FEEDBACK_TYPE>(12),
        static_cast<FEEDBACK_TYPE>(13),
    };
    for (FEEDBACK_TYPE id : ids) {
        (void)fn(hwnd, id, 0, sizeof(disable), &disable);
    }
}

static FodPlacement QueryCurrentFodPlacement() {
    DEVMODEW dm{};
    dm.dmSize = sizeof(dm);
    if (EnumDisplaySettingsW(nullptr, ENUM_CURRENT_SETTINGS, &dm)) {
        return ComputeFodPlacement(dm.dmPelsWidth, dm.dmPelsHeight, dm.dmDisplayOrientation);
    }
    return ComputeFodPlacement(0U, 0U, DMDO_DEFAULT);
}

struct UiSurface {
    HDC       memDc  = nullptr;
    HBITMAP   dibBmp = nullptr;
    HGDIOBJ   oldBmp = nullptr;
    uint32_t* pixels = nullptr;
    int       size   = 0;

    void Release() {
        if (memDc) {
            if (oldBmp) {
                SelectObject(memDc, oldBmp);
                oldBmp = nullptr;
            }
            if (dibBmp) {
                DeleteObject(dibBmp);
                dibBmp = nullptr;
            }
            DeleteDC(memDc);
            memDc = nullptr;
        }
        pixels = nullptr;
        size   = 0;
    }

    bool Ensure(int targetSize) {
        if (targetSize <= 0) {
            return false;
        }
        if (memDc && dibBmp && pixels && size == targetSize) {
            return true;
        }
        Release();
        HDC screenDc = GetDC(nullptr);
        if (!screenDc) {
            return false;
        }
        memDc = CreateCompatibleDC(screenDc);
        ReleaseDC(nullptr, screenDc);
        if (!memDc) {
            return false;
        }
        BITMAPINFO bmi{};
        bmi.bmiHeader.biSize        = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth       = targetSize;
        bmi.bmiHeader.biHeight      = -targetSize; // top-down 32-bit BGRA
        bmi.bmiHeader.biPlanes      = 1;
        bmi.bmiHeader.biBitCount    = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        void* bits = nullptr;
        dibBmp = CreateDIBSection(memDc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
        if (!dibBmp || !bits) {
            Release();
            return false;
        }
        oldBmp = SelectObject(memDc, dibBmp);
        pixels = static_cast<uint32_t*>(bits);
        size   = targetSize;
        return true;
    }
};

static constexpr UINT_PTR kTimerMotion = 4;
struct UiContext {
    FluentMotion motion{};
    COLORREF accent = SystemAccent();
    bool animating = false;
    HWND              hwnd            = nullptr;
    bool              testMode        = false;
    FodPlacement      placement{};
    FodUiStateMachine sm{};
    UiSurface         surface{};

    bool              pointerActive   = false;
    UINT32            activePointerId = 0U;

    HANDLE            hStateDev       = INVALID_HANDLE_VALUE;
    HANDLE            hWorkerThread   = nullptr;
    HANDLE            hTriggerReqEv   = nullptr;
    HANDLE            hWorkerQuitEv   = nullptr;

    SRWLOCK           resultLock      = SRWLOCK_INIT;
    SPFP_FOD_TRIGGER_OUT triggerOut{};
    bool              triggerOk       = false;
    uint32_t          testStep        = 0U;
};

static void RenderFodLayeredWindow(HWND hwnd, UiContext* ctx);

static DWORD WINAPI TriggerWorkerProc(LPVOID param) {
    auto* ctx = static_cast<UiContext*>(param);
    HANDLE hTrigDev = INVALID_HANDLE_VALUE;
    HANDLE waitEvs[2] = { ctx->hWorkerQuitEv, ctx->hTriggerReqEv };

    for (;;) {
        DWORD w = WaitForMultipleObjects(2, waitEvs, FALSE, INFINITE);
        if (w == WAIT_OBJECT_0 || w == WAIT_FAILED) {
            break;
        }

        SPFP_FOD_TRIGGER_OUT out{};
        bool ok = false;

        if (ctx->testMode) {
            if (WaitForSingleObject(ctx->hWorkerQuitEv, 160) == WAIT_OBJECT_0) {
                break;
            }
            const uint32_t step = ctx->testStep++;
            out.completed_capture = 1U;
            if (ctx->sm.IsEnroll()) {
                const uint32_t rem = (step < 19U) ? (19U - step) : 0U;
                out.samples_rem = rem;
                out.feedback = (rem == 0U) ? SPFP_FOD_FB_ENROLL_DONE : SPFP_FOD_FB_OK;
            } else {
                const uint32_t cycle[] = {
                    SPFP_FOD_FB_MATCHED, SPFP_FOD_FB_RETRY, SPFP_FOD_FB_NO_MATCH
                };
                out.feedback = cycle[step % 3U];
            }
            ok = true;
        } else {
            if (hTrigDev == INVALID_HANDLE_VALUE) {
                hTrigDev = CreateFileW(
                    SPFP_FOD_CTRL_USER_PATH,
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    nullptr,
                    OPEN_EXISTING,
                    0,
                    nullptr);
            }
            if (hTrigDev != INVALID_HANDLE_VALUE) {
                SPFP_FOD_TRIGGER_IN in{};
                in.seq   = 0U; // accept any currently armed capture
                in.flags = 0U;
                DWORD bytes = 0;
                if (DeviceIoControl(
                        hTrigDev,
                        IOCTL_SPFP_FOD_TRIGGER,
                        &in, sizeof(in),
                        &out, sizeof(out),
                        &bytes,
                        nullptr) && bytes >= sizeof(out))
                {
                    ok = true;
                } else {
                    CloseHandle(hTrigDev);
                    hTrigDev = INVALID_HANDLE_VALUE;
                }
            }
        }

        AcquireSRWLockExclusive(&ctx->resultLock);
        ctx->triggerOut = out;
        ctx->triggerOk  = ok;
        ReleaseSRWLockExclusive(&ctx->resultLock);

        if (WaitForSingleObject(ctx->hWorkerQuitEv, 0) == WAIT_OBJECT_0) {
            break;
        }
        PostMessageW(ctx->hwnd, kMsgTriggerDone, 0, 0);
    }

    if (hTrigDev != INVALID_HANDLE_VALUE) {
        CloseHandle(hTrigDev);
    }
    return 0;
}

static void ExecuteUiAction(HWND hwnd, UiContext* ctx, const UiAction& act) {
    if (act.cancelSettleTimer) {
        KillTimer(hwnd, kTimerSettle);
    }
    if (act.startSettleTimer) {
        SetTimer(hwnd, kTimerSettle, kSettleDelayMs, nullptr);
    }
    if (act.startFeedbackTimer) {
        SetTimer(hwnd, kTimerFeedback, kFeedbackFlashMs, nullptr);
    }
    if (act.repaintImmediate || act.repaint) {
        RenderFodLayeredWindow(hwnd, ctx);
    }
    if (act.dispatchTrigger && ctx->hTriggerReqEv) {
        SetEvent(ctx->hTriggerReqEv);
    }
    if (act.exitUi) {
        PostQuitMessage(0);
    }
}

static void PollDriverStateIntoUi(HWND hwnd, UiContext* ctx) {
    if (ctx->testMode) {
        return;
    }
    if (ctx->hStateDev == INVALID_HANDLE_VALUE) {
        ctx->hStateDev = CreateFileW(
            SPFP_FOD_CTRL_USER_PATH,
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            0,
            nullptr);
        if (ctx->hStateDev == INVALID_HANDLE_VALUE) {
            return;
        }
    }

    SPFP_FOD_STATE st{};
    DWORD bytes = 0;
    if (DeviceIoControl(
            ctx->hStateDev,
            IOCTL_SPFP_FOD_GET_STATE,
            nullptr, 0,
            &st, sizeof(st),
            &bytes,
            nullptr) && bytes >= sizeof(st))
    {
        const UiAction act = ctx->sm.OnDriverStateUpdate(GetTickCount64(), st);
        ExecuteUiAction(hwnd, ctx, act);
    } else {
        CloseHandle(ctx->hStateDev);
        ctx->hStateDev = INVALID_HANDLE_VALUE;
    }
}

// ============================================================================
// High-DPI Analytical Anti-Aliased Vector FOD Renderer (32-bit Premul ARGB)
// ============================================================================

static void RenderFodLayeredWindow(HWND hwnd, UiContext* ctx) {
    if (!hwnd || !ctx) {
        return;
    }
    const int w = ctx->placement.winSize;
    if (!ctx->surface.Ensure(w)) {
        return;
    }

    const bool capture = ctx->sm.IsIlluminating();
    VisualFrame frame = ctx->motion.Sample(GetTickCount64(), capture,
        ctx->sm.EnrollProgress(), ctx->sm.CurrentRingColor());
    frame.accent = ctx->accent;
    if (frame.active && !ctx->animating)
        ctx->animating = SetTimer(hwnd, kTimerMotion, 16, nullptr) != 0;
    if (!frame.active && ctx->animating) {
        KillTimer(hwnd, kTimerMotion);
        ctx->animating = false;
    }
    RenderPixels(ctx->surface.pixels, ctx->placement, capture, frame);

    HDC screenDc = GetDC(nullptr);
    if (!screenDc) {
        return;
    }
    POINT ptDst{ ctx->placement.winX, ctx->placement.winY };
    SIZE  sz{ w, w };
    POINT ptSrc{ 0, 0 };
    BLENDFUNCTION bf{};
    bf.BlendOp             = AC_SRC_OVER;
    bf.BlendFlags          = 0;
    bf.SourceConstantAlpha = 255;
    bf.AlphaFormat         = AC_SRC_ALPHA;
    (void)UpdateLayeredWindow(hwnd, screenDc, &ptDst, &sz, ctx->surface.memDc, &ptSrc, 0, &bf, ULW_ALPHA);
    ReleaseDC(nullptr, screenDc);
}

static LRESULT CALLBACK FodUiWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* ctx = reinterpret_cast<UiContext*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {
    case WM_NCCREATE: {
        const auto* cs = reinterpret_cast<const CREATESTRUCTW*>(lp);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
        return TRUE;
    }

    case WM_MOUSEACTIVATE:
        // Never steal keyboard/input focus from LogonUI.exe or Windows Settings!
        return MA_NOACTIVATE;

    case WM_ERASEBKGND:
        return 1;

    case WM_PAINT:
        ValidateRect(hwnd, nullptr);
        return 0;

    case WM_DISPLAYCHANGE:
        if (ctx) {
            ctx->placement = QueryCurrentFodPlacement();
            SetWindowPos(
                hwnd, HWND_TOPMOST,
                ctx->placement.winX, ctx->placement.winY,
                ctx->placement.winSize, ctx->placement.winSize,
                SWP_NOACTIVATE | SWP_SHOWWINDOW);
            RenderFodLayeredWindow(hwnd, ctx);
        }
        return 0;

    case WM_DWMCOLORIZATIONCOLORCHANGED:
        if (ctx) {
            ctx->accent = ReadableAccent(static_cast<DWORD>(wp));
            RenderFodLayeredWindow(hwnd, ctx);
        }
        return 0;
    case WM_TIMER:
        if (!ctx) {
            return 0;
        }
        if (wp == kTimerMotion) {
            if (ctx->animating) RenderFodLayeredWindow(hwnd, ctx);
        } else if (wp == kTimerSettle) {
            KillTimer(hwnd, kTimerSettle);
            const UiAction act = ctx->sm.OnSettleTimerFired(GetTickCount64());
            ExecuteUiAction(hwnd, ctx, act);
        } else if (wp == kTimerFeedback) {
            KillTimer(hwnd, kTimerFeedback);
            const UiAction act = ctx->sm.OnFeedbackTimerFired(GetTickCount64());
            ExecuteUiAction(hwnd, ctx, act);
        } else if (wp == kTimerTopmost) {
            SetWindowPos(
                hwnd, HWND_TOPMOST,
                0, 0, 0, 0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
        }
        return 0;

    case WM_POINTERDOWN:
        if (ctx) {
            const UINT32 pid = GET_POINTERID_WPARAM(wp);
            POINT pt{ static_cast<short>(LOWORD(lp)), static_cast<short>(HIWORD(lp)) };
            ScreenToClient(hwnd, &pt);
            if (!ctx->pointerActive && HitTestLocalPoint(pt.x, pt.y, ctx->placement)) {
                ctx->pointerActive   = true;
                ctx->activePointerId = pid;
                const UiAction act   = ctx->sm.OnFingerDown(GetTickCount64(), true);
                ExecuteUiAction(hwnd, ctx, act);
            }
        }
        return 0; // Swallow pointer to prevent press-and-hold ring & synthesized mouse lag

    case WM_POINTERUPDATE:
        return 0;

    case WM_POINTERUP:
    case WM_POINTERCAPTURECHANGED:
        if (ctx && ctx->pointerActive) {
            const UINT32 pid = GET_POINTERID_WPARAM(wp);
            if (msg == WM_POINTERCAPTURECHANGED || pid == ctx->activePointerId) {
                ctx->pointerActive   = false;
                ctx->activePointerId = 0U;
                const UiAction act   = ctx->sm.OnFingerUp(GetTickCount64());
                ExecuteUiAction(hwnd, ctx, act);
            }
        }
        return 0;

    case WM_LBUTTONDOWN:
        if (ctx && !ctx->pointerActive) {
            const int x = static_cast<short>(LOWORD(lp));
            const int y = static_cast<short>(HIWORD(lp));
            if (HitTestLocalPoint(x, y, ctx->placement)) {
                SetCapture(hwnd);
                const UiAction act = ctx->sm.OnFingerDown(GetTickCount64(), true);
                ExecuteUiAction(hwnd, ctx, act);
            }
        }
        return 0;

    case WM_LBUTTONUP:
    case WM_CAPTURECHANGED:
        if (ctx && !ctx->pointerActive) {
            if (msg == WM_LBUTTONUP && GetCapture() == hwnd) {
                ReleaseCapture();
            }
            const UiAction act = ctx->sm.OnFingerUp(GetTickCount64());
            ExecuteUiAction(hwnd, ctx, act);
        }
        return 0;

    case WM_RBUTTONUP:
        if (ctx && ctx->testMode) {
            PostQuitMessage(0);
            return 0;
        }
        break;

    case WM_KEYDOWN:
        if (ctx && ctx->testMode && wp == VK_ESCAPE) {
            PostQuitMessage(0);
            return 0;
        }
        break;

    case kMsgTriggerDone:
        if (ctx) {
            SPFP_FOD_TRIGGER_OUT out{};
            bool ok = false;
            AcquireSRWLockShared(&ctx->resultLock);
            out = ctx->triggerOut;
            ok  = ctx->triggerOk;
            ReleaseSRWLockShared(&ctx->resultLock);
            const UiAction act = ctx->sm.OnTriggerCompleted(GetTickCount64(), out, ok);
            ExecuteUiAction(hwnd, ctx, act);
        }
        return 0;

    case WM_DESTROY:
        KillTimer(hwnd, kTimerSettle);
        KillTimer(hwnd, kTimerFeedback);
        KillTimer(hwnd, kTimerMotion);
        KillTimer(hwnd, kTimerTopmost);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static int RunUiMode(HINSTANCE hInst, const LaunchOptions& opts) {
    EnablePerMonitorDpiV2();

    HANDLE hStopEv   = nullptr;
    HANDLE hUpdateEv = nullptr;
    if (opts.mode == RunMode::Ui) {
        hStopEv   = CreateEventW(nullptr, TRUE, FALSE, kUiStopEventName);
        hUpdateEv = CreateEventW(nullptr, FALSE, FALSE, kUiUpdateEventName);
        if (hStopEv && WaitForSingleObject(hStopEv, 0) == WAIT_OBJECT_0) {
            CloseHandle(hStopEv);
            if (hUpdateEv) {
                CloseHandle(hUpdateEv);
            }
            return 0;
        }
    }

    UiContext ctx{};
    ctx.testMode  = (opts.mode == RunMode::TestUi);
    ctx.placement = QueryCurrentFodPlacement();
    const uint32_t initPurpose =
        (ctx.testMode && opts.purpose == 0U)
            ? static_cast<uint32_t>(WINBIO_PURPOSE_ENROLL)
            : opts.purpose;
    ctx.sm.Init(opts.seq, initPurpose);

    ctx.hTriggerReqEv = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    ctx.hWorkerQuitEv = CreateEventW(nullptr, TRUE, FALSE, nullptr);

    WNDCLASSW wc{};
    wc.lpfnWndProc   = FodUiWndProc;
    wc.hInstance     = hInst;
    wc.lpszClassName = kUiWindowClass;
    wc.hCursor       = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
        kUiWindowClass,
        L"SpacewarFodOverlay",
        WS_POPUP | WS_VISIBLE,
        ctx.placement.winX,
        ctx.placement.winY,
        ctx.placement.winSize,
        ctx.placement.winSize,
        nullptr,
        nullptr,
        hInst,
        &ctx);
    if (!hwnd) {
        if (ctx.hTriggerReqEv) CloseHandle(ctx.hTriggerReqEv);
        if (ctx.hWorkerQuitEv) CloseHandle(ctx.hWorkerQuitEv);
        if (hStopEv) CloseHandle(hStopEv);
        if (hUpdateEv) CloseHandle(hUpdateEv);
        return 1;
    }

    ctx.hwnd = hwnd;
    DisableAllTouchFeedback(hwnd);
    RenderFodLayeredWindow(hwnd, &ctx);
    ShowWindow(hwnd, SW_SHOWNOACTIVATE);
    SetTimer(hwnd, kTimerTopmost, kTopmostTimerMs, nullptr);

    {
        HMODULE u32 = GetModuleHandleW(L"user32.dll");
        using PfnGetWindowBand = BOOL(WINAPI*)(HWND, DWORD*);
        auto fnBand = u32 ? reinterpret_cast<PfnGetWindowBand>(GetProcAddress(u32, "GetWindowBand")) : nullptr;
        DWORD band = 0U;
        if (fnBand && fnBand(hwnd, &band)) {
            LogLine("UI window ready hwnd=%p band=%lu size=%d at (%d,%d)",
                    hwnd, band, ctx.placement.winSize, ctx.placement.winX, ctx.placement.winY);
        }
    }

    ctx.hWorkerThread = CreateThread(nullptr, 0, TriggerWorkerProc, &ctx, 0, nullptr);

    // Sync initial state from driver immediately in --ui mode
    if (!ctx.testMode) {
        PollDriverStateIntoUi(hwnd, &ctx);
    }

    MSG msg{};
    if (ctx.testMode || !hStopEv || !hUpdateEv) {
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    } else {
        HANDLE waitHandles[2] = { hStopEv, hUpdateEv };
        bool running = true;
        while (running) {
            while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
                if (msg.message == WM_QUIT) {
                    running = false;
                    break;
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if (!running) {
                break;
            }
            DWORD w = MsgWaitForMultipleObjects(2, waitHandles, FALSE, INFINITE, QS_ALLINPUT);
            if (w == WAIT_OBJECT_0) {
                const UiAction act = ctx.sm.OnStopSignal();
                ExecuteUiAction(hwnd, &ctx, act);
                break;
            }
            if (w == WAIT_OBJECT_0 + 1) {
                PollDriverStateIntoUi(hwnd, &ctx);
            }
            if (w == WAIT_FAILED) {
                break;
            }
        }
    }

    if (ctx.hWorkerQuitEv) {
        SetEvent(ctx.hWorkerQuitEv);
    }
    if (ctx.hWorkerThread) {
        if (WaitForSingleObject(ctx.hWorkerThread, 150) == WAIT_TIMEOUT) {
            (void)CancelSynchronousIo(ctx.hWorkerThread);
            (void)WaitForSingleObject(ctx.hWorkerThread, 1000);
        }
        CloseHandle(ctx.hWorkerThread);
        ctx.hWorkerThread = nullptr;
    }

    if (IsWindow(hwnd)) {
        DestroyWindow(hwnd);
    }
    ctx.surface.Release();
    if (ctx.hStateDev != INVALID_HANDLE_VALUE) {
        CloseHandle(ctx.hStateDev);
    }
    if (ctx.hTriggerReqEv) CloseHandle(ctx.hTriggerReqEv);
    if (ctx.hWorkerQuitEv) CloseHandle(ctx.hWorkerQuitEv);
    if (hStopEv) CloseHandle(hStopEv);
    if (hUpdateEv) CloseHandle(hUpdateEv);
    return 0;
}

// ============================================================================
// Mode 2: --broker and --console (Active Console Session FOD State Broker)
// ============================================================================

static HANDLE g_consoleStopEvent = nullptr;

static BOOL WINAPI ConsoleCtrlHandler(DWORD ctrlType) {
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT ||
        ctrlType == CTRL_CLOSE_EVENT || ctrlType == CTRL_SHUTDOWN_EVENT)
    {
        if (g_consoleStopEvent) {
            SetEvent(g_consoleStopEvent);
        }
        return TRUE;
    }
    return FALSE;
}

static void StopUiChild(HANDLE& hUiProc, HANDLE hUiStopEv) {
    if (!hUiProc) {
        return;
    }
    if (hUiStopEv) {
        SetEvent(hUiStopEv);
    }
    if (WaitForSingleObject(hUiProc, kUiStopWaitMs) != WAIT_OBJECT_0) {
        TerminateProcess(hUiProc, 0);
        (void)WaitForSingleObject(hUiProc, 500);
    }
    CloseHandle(hUiProc);
    hUiProc = nullptr;
}

static bool LaunchUiChild(
    const wchar_t* selfExe,
    const wchar_t* desktopFullName,
    uint32_t seq,
    uint32_t purpose,
    HANDLE hUiStopEv,
    HANDLE* outProc)
{
    *outProc = nullptr;
    if (hUiStopEv) {
        ResetEvent(hUiStopEv);
    }

    wchar_t cmdLine[MAX_PATH + 128]{};
    swprintf_s(
        cmdLine,
        L"\"%ls\" --ui --seq %u --purpose %u",
        selfExe, seq, purpose);

    STARTUPINFOW si{};
    si.cb        = sizeof(si);
    si.lpDesktop = const_cast<LPWSTR>(desktopFullName);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(
            selfExe,
            cmdLine,
            nullptr,
            nullptr,
            FALSE,
            CREATE_NO_WINDOW,
            nullptr,
            nullptr,
            &si,
            &pi))
    {
        LogLine("CreateProcessW(--ui on %ls) failed win32=%lu", desktopFullName, GetLastError());
        return false;
    }
    CloseHandle(pi.hThread);
    *outProc = pi.hProcess;
    LogLine("Spawned --ui pid=%lu desktop=%ls seq=%u purpose=0x%X",
            pi.dwProcessId, desktopFullName, seq, purpose);
    return true;
}

static bool QueryDriverStateOverlapped(
    HANDLE hDev,
    HANDLE hIoEv,
    HANDLE hStopEv,
    SPFP_FOD_STATE* outState)
{
    ResetEvent(hIoEv);
    OVERLAPPED ov{};
    ov.hEvent = hIoEv;
    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(
        hDev,
        IOCTL_SPFP_FOD_GET_STATE,
        nullptr, 0,
        outState, sizeof(*outState),
        &bytes,
        &ov);
    if (!ok) {
        DWORD err = GetLastError();
        if (err != ERROR_IO_PENDING) {
            return false;
        }
        HANDLE waits[2] = { hStopEv, hIoEv };
        DWORD w = WaitForMultipleObjects(2, waits, FALSE, 2000);
        if (w != WAIT_OBJECT_0 + 1) {
            (void)CancelIoEx(hDev, &ov);
            (void)GetOverlappedResult(hDev, &ov, &bytes, TRUE);
            return false;
        }
        if (!GetOverlappedResult(hDev, &ov, &bytes, FALSE)) {
            return false;
        }
    }
    return bytes >= sizeof(*outState);
}

static int RunBrokerMode(bool interactiveConsole) {
    if (interactiveConsole) {
        if (!AttachConsole(ATTACH_PARENT_PROCESS)) {
            AllocConsole();
        }
        FILE* dummyOut = nullptr;
        FILE* dummyErr = nullptr;
        (void)freopen_s(&dummyOut, "CONOUT$", "w", stdout);
        (void)freopen_s(&dummyErr, "CONOUT$", "w", stderr);
        g_consoleEnabled = true;
    }

    wchar_t selfExe[MAX_PATH]{};
    if (!GetSelfExePath(selfExe, MAX_PATH)) {
        return 1;
    }

    DWORD mySessionId = 0U;
    (void)ProcessIdToSessionId(GetCurrentProcessId(), &mySessionId);

    wchar_t stopName[96]{};
    swprintf_s(stopName, L"Global\\SpacewarFodBrokerStop_%lu", mySessionId);
    HANDLE hStopEv = CreateEventW(nullptr, TRUE, FALSE, stopName);
    if (!hStopEv) {
        hStopEv = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    }
    if (interactiveConsole) {
        if (hStopEv) {
            ResetEvent(hStopEv);
        }
        g_consoleStopEvent = hStopEv;
        SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);
    }

    HANDLE hUiStopEv   = CreateEventW(nullptr, TRUE, FALSE, kUiStopEventName);
    HANDLE hUiUpdateEv = CreateEventW(nullptr, FALSE, FALSE, kUiUpdateEventName);
    HANDLE hIoEv       = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!hStopEv || !hUiStopEv || !hUiUpdateEv || !hIoEv) {
        if (hStopEv) CloseHandle(hStopEv);
        if (hUiStopEv) CloseHandle(hUiStopEv);
        if (hUiUpdateEv) CloseHandle(hUiUpdateEv);
        if (hIoEv) CloseHandle(hIoEv);
        return 1;
    }

    LogLine("Broker started (session=%lu, console=%d)", mySessionId, interactiveConsole ? 1 : 0);

    BrightnessBooster brightness;
    HANDLE hUiProc = nullptr;
    wchar_t uiDesktop[96]{};
    wcscpy_s(uiDesktop, L"WinSta0\\Default");

    while (WaitForSingleObject(hStopEv, 0) != WAIT_OBJECT_0) {
        HANDLE hDev = CreateFileW(
            SPFP_FOD_CTRL_USER_PATH,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            nullptr);
        if (hDev == INVALID_HANDLE_VALUE) {
            StopUiChild(hUiProc, hUiStopEv);
            brightness.Restore();
            if (WaitForSingleObject(hStopEv, kDriverRetryMs) == WAIT_OBJECT_0) {
                break;
            }
            continue;
        }

        LogLine("Connected to %ls", SPFP_FOD_CTRL_USER_PATH);

        SPFP_FOD_STATE curState{};
        uint32_t lastSeenSeq     = 0U;
        uint64_t disarmDeadline  = 0ULL;
        uint64_t lastRespawnTick = 0ULL;

        auto applyState = [&](const SPFP_FOD_STATE& st) {
            curState    = st;
            lastSeenSeq = st.seq;
            LogLine("State seq=%u armed=%u purpose=0x%X fb=%u rem=%u err=%d",
                    st.seq, st.armed, st.purpose, st.feedback, st.samples_rem, st.last_err);

            if (st.armed != 0U) {
                disarmDeadline = 0ULL;
                brightness.BoostToMax();

                wchar_t activeDesktop[96]{};
                (void)QueryActiveInputDesktop(activeDesktop, _countof(activeDesktop));
                const bool uiAlive = (hUiProc != nullptr) &&
                                     (WaitForSingleObject(hUiProc, 0) == WAIT_TIMEOUT);
                if (!uiAlive || _wcsicmp(activeDesktop, uiDesktop) != 0) {
                    StopUiChild(hUiProc, hUiStopEv);
                    if (LaunchUiChild(selfExe, activeDesktop, st.seq, st.purpose, hUiStopEv, &hUiProc)) {
                        wcscpy_s(uiDesktop, activeDesktop);
                        lastRespawnTick = GetTickCount64();
                    }
                }
                SetEvent(hUiUpdateEv);
            } else {
                SetEvent(hUiUpdateEv);
                const uint32_t graceMs = BrokerDisarmDelayMs(st.feedback);
                if (graceMs == 0U || hUiProc == nullptr) {
                    disarmDeadline = 0ULL;
                    StopUiChild(hUiProc, hUiStopEv);
                    brightness.Restore();
                } else {
                    disarmDeadline = GetTickCount64() + graceMs;
                }
            }
        };

        if (QueryDriverStateOverlapped(hDev, hIoEv, hStopEv, &curState)) {
            applyState(curState);
        }

        // Persistent overlapped wait state buffers (always drained before leaving scope!)
        SPFP_FOD_WAIT_IN waitIn{};
        SPFP_FOD_STATE   waitOut{};
        OVERLAPPED       waitOv{};
        bool             waitPending = false;

        auto startWaitIoctl = [&]() -> bool {
            ResetEvent(hIoEv);
            waitIn.last_seen_seq = lastSeenSeq;
            std::memset(&waitOut, 0, sizeof(waitOut));
            std::memset(&waitOv, 0, sizeof(waitOv));
            waitOv.hEvent = hIoEv;
            DWORD bytes = 0;
            BOOL ok = DeviceIoControl(
                hDev,
                IOCTL_SPFP_FOD_WAIT_STATE,
                &waitIn, sizeof(waitIn),
                &waitOut, sizeof(waitOut),
                &bytes,
                &waitOv);
            if (ok) {
                if (bytes >= sizeof(waitOut)) {
                    applyState(waitOut);
                }
                waitPending = false;
                return true;
            }
            const DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                waitPending = true;
                return true;
            }
            LogLine("IOCTL_SPFP_FOD_WAIT_STATE failed win32=%lu", err);
            waitPending = false;
            return false;
        };

        bool deviceAlive = true;
        while (deviceAlive && WaitForSingleObject(hStopEv, 0) != WAIT_OBJECT_0) {
            if (!waitPending) {
                if (!startWaitIoctl()) {
                    deviceAlive = false;
                    break;
                }
                if (!waitPending) {
                    // Completed synchronously; immediately loop to post next wait
                    continue;
                }
            }

            DWORD timeoutMs = INFINITE;
            const uint64_t now = GetTickCount64();
            if (disarmDeadline != 0ULL) {
                if (now >= disarmDeadline) {
                    timeoutMs = 0U;
                } else {
                    const uint64_t rem = disarmDeadline - now;
                    timeoutMs = static_cast<DWORD>(rem < kDesktopPollMs ? rem : kDesktopPollMs);
                }
            } else if (curState.armed != 0U) {
                timeoutMs = kDesktopPollMs;
            }

            HANDLE handles[3]{ hStopEv, hIoEv, nullptr };
            DWORD handleCount = 2;
            if (hUiProc != nullptr) {
                handles[handleCount++] = hUiProc;
            }

            DWORD w = WaitForMultipleObjects(handleCount, handles, FALSE, timeoutMs);
            if (w == WAIT_OBJECT_0) {
                break;
            }
            if (w == WAIT_OBJECT_0 + 1) {
                waitPending = false;
                DWORD bytes = 0;
                if (!GetOverlappedResult(hDev, &waitOv, &bytes, FALSE)) {
                    LogLine("WAIT_STATE overlapped result failed win32=%lu", GetLastError());
                    deviceAlive = false;
                    break;
                }
                if (bytes >= sizeof(waitOut)) {
                    applyState(waitOut);
                }
                continue;
            }
            if (handleCount == 3 && w == WAIT_OBJECT_0 + 2) {
                CloseHandle(hUiProc);
                hUiProc = nullptr;
                if (curState.armed == 0U) {
                    disarmDeadline = 0ULL;
                    brightness.Restore();
                } else {
                    const uint64_t t = GetTickCount64();
                    if (t - lastRespawnTick < 150ULL) {
                        if (WaitForSingleObject(hStopEv, 150) == WAIT_OBJECT_0) {
                            break;
                        }
                    }
                    wchar_t activeDesktop[96]{};
                    (void)QueryActiveInputDesktop(activeDesktop, _countof(activeDesktop));
                    if (LaunchUiChild(selfExe, activeDesktop, curState.seq, curState.purpose, hUiStopEv, &hUiProc)) {
                        wcscpy_s(uiDesktop, activeDesktop);
                        lastRespawnTick = GetTickCount64();
                    }
                }
                continue;
            }
            if (w == WAIT_TIMEOUT) {
                if (disarmDeadline != 0ULL && GetTickCount64() >= disarmDeadline) {
                    disarmDeadline = 0ULL;
                    StopUiChild(hUiProc, hUiStopEv);
                    brightness.Restore();
                } else if (curState.armed != 0U) {
                    // Periodic 250 ms check for Default <-> Winlogon input desktop switch
                    wchar_t activeDesktop[96]{};
                    (void)QueryActiveInputDesktop(activeDesktop, _countof(activeDesktop));
                    const bool uiAlive = (hUiProc != nullptr) &&
                                         (WaitForSingleObject(hUiProc, 0) == WAIT_TIMEOUT);
                    if (!uiAlive || _wcsicmp(activeDesktop, uiDesktop) != 0) {
                        LogLine("Input desktop switch detected: %ls -> %ls", uiDesktop, activeDesktop);
                        StopUiChild(hUiProc, hUiStopEv);
                        if (LaunchUiChild(selfExe, activeDesktop, curState.seq, curState.purpose, hUiStopEv, &hUiProc)) {
                            wcscpy_s(uiDesktop, activeDesktop);
                            lastRespawnTick = GetTickCount64();
                        }
                    }
                }
                continue;
            }
            deviceAlive = false;
        }

        if (waitPending) {
            (void)CancelIoEx(hDev, &waitOv);
            DWORD dummy = 0;
            (void)GetOverlappedResult(hDev, &waitOv, &dummy, TRUE);
            waitPending = false;
        }
        CloseHandle(hDev);
        StopUiChild(hUiProc, hUiStopEv);
        brightness.Restore();

        if (!deviceAlive && WaitForSingleObject(hStopEv, kDriverRetryMs) == WAIT_OBJECT_0) {
            break;
        }
    }

    StopUiChild(hUiProc, hUiStopEv);
    brightness.Restore();
    if (interactiveConsole) {
        SetConsoleCtrlHandler(ConsoleCtrlHandler, FALSE);
        g_consoleStopEvent = nullptr;
    }
    CloseHandle(hIoEv);
    CloseHandle(hUiUpdateEv);
    CloseHandle(hUiStopEv);
    CloseHandle(hStopEv);
    LogLine("Broker stopped cleanly");
    return 0;
}

// ============================================================================
// Mode 1: --service (LocalSystem Session-0 Monitor Launching Session-N Broker)
// ============================================================================

static SERVICE_STATUS_HANDLE g_svcStatusHandle      = nullptr;
static SERVICE_STATUS        g_svcStatus{};
static HANDLE                g_svcStopEvent         = nullptr;
static HANDLE                g_svcSessionChangeEv   = nullptr;

static void ReportServiceStatus(DWORD currentState, DWORD win32ExitCode, DWORD waitHint) {
    static DWORD s_checkpoint = 1;
    g_svcStatus.dwServiceType             = SERVICE_WIN32_OWN_PROCESS;
    g_svcStatus.dwCurrentState            = currentState;
    g_svcStatus.dwWin32ExitCode           = win32ExitCode;
    g_svcStatus.dwServiceSpecificExitCode = 0;
    g_svcStatus.dwWaitHint                = waitHint;

    if (currentState == SERVICE_START_PENDING) {
        g_svcStatus.dwControlsAccepted = 0;
    } else if (currentState == SERVICE_RUNNING) {
        g_svcStatus.dwControlsAccepted =
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE;
    } else {
        g_svcStatus.dwControlsAccepted = 0;
    }

    if (currentState == SERVICE_RUNNING || currentState == SERVICE_STOPPED) {
        g_svcStatus.dwCheckPoint = 0;
    } else {
        g_svcStatus.dwCheckPoint = s_checkpoint++;
    }

    if (g_svcStatusHandle) {
        SetServiceStatus(g_svcStatusHandle, &g_svcStatus);
    }
}

static DWORD WINAPI ServiceCtrlHandlerEx(
    DWORD control,
    DWORD /*eventType*/,
    LPVOID /*eventData*/,
    LPVOID /*context*/)
{
    switch (control) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        ReportServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, 5000);
        if (g_svcStopEvent) {
            SetEvent(g_svcStopEvent);
        }
        return NO_ERROR;

    case SERVICE_CONTROL_SESSIONCHANGE:
        if (g_svcSessionChangeEv) {
            SetEvent(g_svcSessionChangeEv);
        }
        return NO_ERROR;

    case SERVICE_CONTROL_INTERROGATE:
        if (g_svcStatusHandle) {
            SetServiceStatus(g_svcStatusHandle, &g_svcStatus);
        }
        return NO_ERROR;

    default:
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

static void StopBrokerChild(HANDLE& hBrokerProc, HANDLE& hBrokerStopEv, DWORD& brokerSessionId) {
    if (hBrokerStopEv) {
        SetEvent(hBrokerStopEv);
    }
    if (hBrokerProc) {
        if (WaitForSingleObject(hBrokerProc, kBrokerStopWaitMs) != WAIT_OBJECT_0) {
            TerminateProcess(hBrokerProc, 0);
            (void)WaitForSingleObject(hBrokerProc, 1000);
        }
        CloseHandle(hBrokerProc);
        hBrokerProc = nullptr;
    }
    if (hBrokerStopEv) {
        CloseHandle(hBrokerStopEv);
        hBrokerStopEv = nullptr;
    }
    brokerSessionId = 0xFFFFFFFFU;
}

static bool LaunchBrokerInSession(
    const wchar_t* selfExe,
    DWORD targetSessionId,
    HANDLE* outProc,
    HANDLE* outStopEv)
{
    *outProc   = nullptr;
    *outStopEv = nullptr;

    wchar_t stopName[96]{};
    swprintf_s(stopName, L"Global\\SpacewarFodBrokerStop_%lu", targetSessionId);
    HANDLE hStopEv = CreateEventW(nullptr, TRUE, FALSE, stopName);
    if (!hStopEv) {
        LogLine("CreateEventW(%ls) failed win32=%lu", stopName, GetLastError());
        return false;
    }
    ResetEvent(hStopEv);

    // Duplicate LocalSystem primary token and retarget TokenSessionId to activeSessionId.
    // Never use WTSQueryUserToken: WinSta0\Winlogon on Lock Screen has no user token!
    HANDLE hSelfTok = nullptr;
    if (!OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
            &hSelfTok))
    {
        LogLine("OpenProcessToken failed win32=%lu", GetLastError());
        CloseHandle(hStopEv);
        return false;
    }
    EnableTokenPrivilege(hSelfTok, L"SeTcbPrivilege");
    EnableTokenPrivilege(hSelfTok, L"SeAssignPrimaryTokenPrivilege");
    EnableTokenPrivilege(hSelfTok, L"SeIncreaseQuotaPrivilege");

    HANDLE hDupTok = nullptr;
    if (!DuplicateTokenEx(
            hSelfTok,
            MAXIMUM_ALLOWED,
            nullptr,
            SecurityIdentification,
            TokenPrimary,
            &hDupTok))
    {
        LogLine("DuplicateTokenEx failed win32=%lu", GetLastError());
        CloseHandle(hSelfTok);
        CloseHandle(hStopEv);
        return false;
    }
    CloseHandle(hSelfTok);

    if (!SetTokenInformation(hDupTok, TokenSessionId, &targetSessionId, sizeof(DWORD))) {
        LogLine("SetTokenInformation(TokenSessionId=%lu) failed win32=%lu",
                targetSessionId, GetLastError());
        CloseHandle(hDupTok);
        CloseHandle(hStopEv);
        return false;
    }

    // Grant UIAccess=1 (allowed for LocalSystem with SeTcbPrivilege) so --ui's
    // WS_EX_TOPMOST window enters ZBID_UIACCESS above LockApp's Lock Screen curtain!
    DWORD uiAccess = 1U;
    if (SetTokenInformation(hDupTok, TokenUIAccess, &uiAccess, sizeof(DWORD))) {
        LogLine("Enabled TokenUIAccess=1 for Session-%lu broker", targetSessionId);
    } else {
        LogLine("SetTokenInformation(TokenUIAccess) failed win32=%lu (continuing)", GetLastError());
    }

    wchar_t cmdLine[MAX_PATH + 64]{};
    swprintf_s(cmdLine, L"\"%ls\" --broker", selfExe);

    STARTUPINFOW si{};
    si.cb        = sizeof(si);
    si.lpDesktop = const_cast<LPWSTR>(L"WinSta0\\Default");
    PROCESS_INFORMATION pi{};
    if (!CreateProcessAsUserW(
            hDupTok,
            selfExe,
            cmdLine,
            nullptr,
            nullptr,
            FALSE,
            CREATE_NO_WINDOW,
            nullptr,
            nullptr,
            &si,
            &pi))
    {
        LogLine("CreateProcessAsUserW(--broker, session=%lu) failed win32=%lu",
                targetSessionId, GetLastError());
        CloseHandle(hDupTok);
        CloseHandle(hStopEv);
        return false;
    }

    CloseHandle(hDupTok);
    CloseHandle(pi.hThread);
    *outProc   = pi.hProcess;
    *outStopEv = hStopEv;
    LogLine("Launched --broker pid=%lu in session=%lu", pi.dwProcessId, targetSessionId);
    return true;
}

static void WINAPI ServiceMain(DWORD /*argc*/, LPWSTR* /*argv*/) {
    g_svcStatusHandle = RegisterServiceCtrlHandlerExW(
        kServiceName, ServiceCtrlHandlerEx, nullptr);
    if (!g_svcStatusHandle) {
        return;
    }

    ReportServiceStatus(SERVICE_START_PENDING, NO_ERROR, 3000);

    g_svcStopEvent       = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_svcSessionChangeEv = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!g_svcStopEvent || !g_svcSessionChangeEv) {
        if (g_svcStopEvent) CloseHandle(g_svcStopEvent);
        if (g_svcSessionChangeEv) CloseHandle(g_svcSessionChangeEv);
        g_svcStopEvent       = nullptr;
        g_svcSessionChangeEv = nullptr;
        ReportServiceStatus(SERVICE_STOPPED, GetLastError(), 0);
        return;
    }

    wchar_t selfExe[MAX_PATH]{};
    if (!GetSelfExePath(selfExe, MAX_PATH)) {
        CloseHandle(g_svcStopEvent);
        CloseHandle(g_svcSessionChangeEv);
        g_svcStopEvent       = nullptr;
        g_svcSessionChangeEv = nullptr;
        ReportServiceStatus(SERVICE_STOPPED, ERROR_PATH_NOT_FOUND, 0);
        return;
    }

    ReportServiceStatus(SERVICE_RUNNING, NO_ERROR, 0);
    LogLine("Service running (Session 0 monitor)");

    HANDLE hBrokerProc     = nullptr;
    HANDLE hBrokerStopEv   = nullptr;
    DWORD  brokerSessionId = 0xFFFFFFFFU;

    while (WaitForSingleObject(g_svcStopEvent, 0) != WAIT_OBJECT_0) {
        const DWORD activeSession = WTSGetActiveConsoleSessionId();
        if (!IsInteractiveConsoleSession(activeSession)) {
            StopBrokerChild(hBrokerProc, hBrokerStopEv, brokerSessionId);
            HANDLE waits[2] = { g_svcStopEvent, g_svcSessionChangeEv };
            DWORD w = WaitForMultipleObjects(2, waits, FALSE, kSessionPollMs);
            if (w == WAIT_OBJECT_0) {
                break;
            }
            continue;
        }

        if (hBrokerProc != nullptr) {
            if (activeSession != brokerSessionId) {
                LogLine("Active console session changed: %lu -> %lu",
                        brokerSessionId, activeSession);
                StopBrokerChild(hBrokerProc, hBrokerStopEv, brokerSessionId);
            } else if (WaitForSingleObject(hBrokerProc, 0) == WAIT_OBJECT_0) {
                LogLine("Broker in session %lu exited unexpectedly; restarting", brokerSessionId);
                StopBrokerChild(hBrokerProc, hBrokerStopEv, brokerSessionId);
                if (WaitForSingleObject(g_svcStopEvent, kSessionPollMs) == WAIT_OBJECT_0) {
                    break;
                }
            }
        }

        if (hBrokerProc == nullptr) {
            if (LaunchBrokerInSession(selfExe, activeSession, &hBrokerProc, &hBrokerStopEv)) {
                brokerSessionId = activeSession;
            } else {
                HANDLE waits[2] = { g_svcStopEvent, g_svcSessionChangeEv };
                DWORD w = WaitForMultipleObjects(2, waits, FALSE, kSessionPollMs);
                if (w == WAIT_OBJECT_0) {
                    break;
                }
                continue;
            }
        }

        HANDLE waits[3] = { g_svcStopEvent, g_svcSessionChangeEv, hBrokerProc };
        DWORD count = hBrokerProc ? 3U : 2U;
        DWORD w = WaitForMultipleObjects(count, waits, FALSE, kSessionPollMs);
        if (w == WAIT_OBJECT_0) {
            break;
        }
    }

    StopBrokerChild(hBrokerProc, hBrokerStopEv, brokerSessionId);
    CloseHandle(g_svcSessionChangeEv);
    CloseHandle(g_svcStopEvent);
    g_svcSessionChangeEv = nullptr;
    g_svcStopEvent       = nullptr;
    LogLine("Service stopped cleanly");
    ReportServiceStatus(SERVICE_STOPPED, NO_ERROR, 0);
}

static int RunServiceMode() {
    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(kServiceName), ServiceMain },
        { nullptr, nullptr }
    };
    return StartServiceCtrlDispatcherW(table) ? 0 : static_cast<int>(GetLastError());
}

#endif // SPFP_OVERLAY_HOST_TEST

} // namespace spfp::overlay

#ifndef SPFP_OVERLAY_HOST_TEST

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR cmdLine, int) {
    using namespace spfp::overlay;
    const LaunchOptions opts = ParseCommandLine(cmdLine);

    switch (opts.mode) {
    case RunMode::DefaultService:
    case RunMode::Service:
        return RunServiceMode();
    case RunMode::Broker:
        return RunBrokerMode(false);
    case RunMode::Console:
        return RunBrokerMode(true);
    case RunMode::Ui:
    case RunMode::TestUi:
        return RunUiMode(hInst, opts);
    }
    return 0;
}

#endif // SPFP_OVERLAY_HOST_TEST
