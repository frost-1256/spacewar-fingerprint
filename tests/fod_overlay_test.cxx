// SPDX-License-Identifier: MIT
//
// fod_overlay_test.cxx - Host x64 ASan unit tests for SpacewarFodOverlay.cxx:
//   - Physical-to-desktop FOD coordinate mapping (all 4 DMDO_* orientations + scaled modes)
//   - FOD UI state machine transitions, settle cancellation, feedback colors, cooldown/lift gating
//   - Desktop name sanitization & command-line parsing

#define SPFP_OVERLAY_HOST_TEST
#include "../overlay/SpacewarFodOverlay.cxx"

#include <cstdio>
#include <cstdlib>
#include <cwchar>

using namespace spfp::overlay;

static int g_checks = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        ++g_checks;                                                               \
        if (!(cond)) {                                                            \
            std::fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);\
            std::exit(1);                                                         \
        }                                                                         \
    } while (0)

static void test_abi_contract_sizes() {
    static_assert(sizeof(SPFP_FOD_WAIT_IN)     == 4,  "SPFP_FOD_WAIT_IN size");
    static_assert(sizeof(SPFP_FOD_STATE)       == 32, "SPFP_FOD_STATE size");
    static_assert(sizeof(SPFP_FOD_TRIGGER_IN)  == 8,  "SPFP_FOD_TRIGGER_IN size");
    static_assert(sizeof(SPFP_FOD_TRIGGER_OUT) == 24, "SPFP_FOD_TRIGGER_OUT size");
    CHECK(IOCTL_SPFP_FOD_WAIT_STATE == 0x8F116000U);
    CHECK(IOCTL_SPFP_FOD_TRIGGER    == 0x8F11E004U);
    CHECK(IOCTL_SPFP_FOD_CANCEL     == 0x8F11E008U);
    CHECK(IOCTL_SPFP_FOD_GET_STATE  == 0x8F11600CU);
}

static void test_fod_coordinate_mapping() {
    // 1. Native 1080x2400 DMDO_DEFAULT (portrait)
    {
        const FodPlacement p = ComputeFodPlacement(1080, 2400, DMDO_DEFAULT);
        CHECK(p.centerX     == 540);
        CHECK(p.centerY     == 2170);
        CHECK(p.winSize     == 260);
        CHECK(p.winX        == 540 - 130);
        CHECK(p.winY        == 2170 - 130);
        CHECK(p.idleRadius  == 94);
        CHECK(p.illumRadius == 108);
        CHECK(p.hitRadius   == 120);
        // Hit tests in local window coordinates (center = 130, 130)
        CHECK(HitTestLocalPoint(130, 130, p));
        CHECK(HitTestLocalPoint(130 + 120, 130, p));
        CHECK(HitTestLocalPoint(130, 130 - 120, p));
        CHECK(!HitTestLocalPoint(130 + 121, 130, p));
        CHECK(!HitTestLocalPoint(0, 0, p));
        CHECK(!HitTestLocalPoint(-10, 130, p));
    }

    // 2. Native 2400x1080 DMDO_270 (sensor at physical bottom -> right side)
    {
        const FodPlacement p = ComputeFodPlacement(2400, 1080, DMDO_270);
        CHECK(p.centerX     == 2170);
        CHECK(p.centerY     == 540);
        CHECK(p.winSize     == 260);
        CHECK(p.winX        == 2170 - 130);
        CHECK(p.winY        == 540 - 130);
        CHECK(p.idleRadius  == 94);
        CHECK(p.illumRadius == 108);
        CHECK(p.hitRadius   == 120);
    }

    // 3. Native 1080x2400 DMDO_180 (upside-down portrait; sensor near top edge)
    {
        const FodPlacement p = ComputeFodPlacement(1080, 2400, DMDO_180);
        CHECK(p.centerX     == 540);
        CHECK(p.centerY     == 230); // 2400 - 2170
        CHECK(p.winSize     == 260);
        CHECK(p.winX        == 410);
        CHECK(p.winY        == 100);
        CHECK(p.idleRadius  == 94);
        CHECK(p.illumRadius == 108);
    }

    // 4. Native 2400x1080 DMDO_90 (sensor near left side)
    {
        const FodPlacement p = ComputeFodPlacement(2400, 1080, DMDO_90);
        CHECK(p.centerX     == 230); // 2400 - 2170
        CHECK(p.centerY     == 540);
        CHECK(p.winSize     == 260);
        CHECK(p.winX        == 100);
        CHECK(p.winY        == 410);
        CHECK(p.idleRadius  == 94);
        CHECK(p.illumRadius == 108);
    }

    // 5. Non-native scaled resolutions across orientations
    {
        // Half resolution portrait (540x1200)
        const FodPlacement p = ComputeFodPlacement(540, 1200, DMDO_DEFAULT);
        CHECK(p.centerX     == 270);
        CHECK(p.centerY     == 1085);
        CHECK(p.winSize     == 130);
        CHECK(p.idleRadius  == 47);
        CHECK(p.illumRadius == 54);
        CHECK(p.hitRadius   == 60);
        CHECK(p.winX        == 270 - 65);
        CHECK(p.winY        == 1085 - 65);
        CHECK(HitTestLocalPoint(65, 65, p));
        CHECK(HitTestLocalPoint(65 + 60, 65, p));
        CHECK(!HitTestLocalPoint(65 + 61, 65, p));
    }
    {
        // Half resolution landscape DMDO_270 (1200x540)
        const FodPlacement p = ComputeFodPlacement(1200, 540, DMDO_270);
        CHECK(p.centerX     == 1085);
        CHECK(p.centerY     == 270);
        CHECK(p.winSize     == 130);
    }
    {
        // Half resolution landscape DMDO_90 (1200x540)
        const FodPlacement p = ComputeFodPlacement(1200, 540, DMDO_90);
        CHECK(p.centerX     == 115);
        CHECK(p.centerY     == 270);
        CHECK(p.winSize     == 130);
    }
    {
        // 2/3 resolution portrait (720x1600)
        const FodPlacement p = ComputeFodPlacement(720, 1600, DMDO_DEFAULT);
        CHECK(p.centerX == 360);
        CHECK(p.centerY == 1447); // round(2170 * 1600 / 2400) = 1447
        CHECK((p.winSize & 1) == 0);
        CHECK(p.winX == p.centerX - p.winSize / 2);
        CHECK(p.winY == p.centerY - p.winSize / 2);
    }
    {
        // 2/3 resolution upside down (720x1600, DMDO_180)
        const FodPlacement p = ComputeFodPlacement(720, 1600, DMDO_180);
        CHECK(p.centerX == 360);
        CHECK(p.centerY == 153); // round(230 * 1600 / 2400) = 153
    }
    {
        // Zero dimensions & invalid orientation safely fallback to native portrait
        const FodPlacement p0 = ComputeFodPlacement(0, 0, DMDO_270);
        CHECK(p0.centerX == 540 && p0.centerY == 2170 && p0.winSize == 260);
        const FodPlacement pBad = ComputeFodPlacement(1080, 2400, 99);
        CHECK(pBad.centerX == 540 && pBad.centerY == 2170);
    }
}

static void test_state_machine_transitions() {
    // 1. Auth mode lifecycle: out-of-radius ignore, early lift cancels settle, full settle triggers once
    FodUiStateMachine sm;
    sm.Init(1U, WINBIO_PURPOSE_IDENTIFY);
    CHECK(sm.Phase() == UiPhase::Armed);
    CHECK(!sm.IsIlluminating());
    CHECK(!sm.IsEnroll());
    CHECK(sm.EnrollProgress() < 0.0);
    CHECK(sm.CurrentRingColor() == kColorWhite);

    // Tap outside hit radius -> ignored
    {
        UiAction a = sm.OnFingerDown(1000, false);
        CHECK(!a.startSettleTimer && !a.repaintImmediate && !a.dispatchTrigger);
        CHECK(sm.Phase() == UiPhase::Armed);
    }

    // Finger down inside hit radius -> Settling + illuminate immediately + 60 ms timer
    {
        UiAction a = sm.OnFingerDown(1000, true);
        CHECK(a.startSettleTimer);
        CHECK(a.repaintImmediate);
        CHECK(!a.dispatchTrigger);
        CHECK(sm.Phase() == UiPhase::Settling);
        CHECK(sm.IsIlluminating());
    }

    // Early lift at +30 ms -> cancels settle without wasting capture!
    {
        UiAction a = sm.OnFingerUp(1030);
        CHECK(a.cancelSettleTimer);
        CHECK(a.repaint);
        CHECK(!a.dispatchTrigger);
        CHECK(sm.Phase() == UiPhase::Armed);
        CHECK(!sm.IsIlluminating());

        // Stale settle timer firing after early lift must be ignored
        UiAction stale = sm.OnSettleTimerFired(1060);
        CHECK(!stale.dispatchTrigger);
        CHECK(sm.Phase() == UiPhase::Armed);
    }

    // Real press -> 60 ms settle -> Capturing -> single trigger dispatch
    {
        UiAction down = sm.OnFingerDown(2000, true);
        CHECK(down.startSettleTimer && down.repaintImmediate);
        CHECK(sm.Phase() == UiPhase::Settling);

        UiAction settle = sm.OnSettleTimerFired(2060);
        CHECK(settle.dispatchTrigger);
        CHECK(settle.repaintImmediate);
        CHECK(sm.Phase() == UiPhase::Capturing);
        CHECK(sm.IsIlluminating());
        CHECK(sm.IsWaitingLift());

        // Duplicate press or settle timer while capturing must NOT double-trigger
        UiAction dup1 = sm.OnFingerDown(2100, true);
        UiAction dup2 = sm.OnSettleTimerFired(2110);
        CHECK(!dup1.dispatchTrigger && !dup1.startSettleTimer);
        CHECK(!dup2.dispatchTrigger);
        CHECK(sm.Phase() == UiPhase::Capturing);
    }

    // Trigger completes with NO_MATCH -> red feedback flash for 200 ms + gated until lift or 350 ms
    {
        SPFP_FOD_TRIGGER_OUT out{};
        out.completed_capture = 1U;
        out.feedback          = SPFP_FOD_FB_NO_MATCH;
        UiAction done = sm.OnTriggerCompleted(2220, out, true);
        CHECK(done.startFeedbackTimer && done.repaint);
        CHECK(sm.Phase() == UiPhase::Armed);
        CHECK(!sm.IsIlluminating());
        CHECK(sm.CurrentRingColor() == kColorFbRed);
        CHECK(sm.IsWaitingLift());

        // Holding finger / bounce before 350 ms without lift -> BLOCKED
        UiAction blocked1 = sm.OnFingerDown(2300, true);
        UiAction blocked2 = sm.OnFingerDown(2569, true);
        CHECK(!blocked1.startSettleTimer && !blocked1.dispatchTrigger);
        CHECK(!blocked2.startSettleTimer && !blocked2.dispatchTrigger);

        // Feedback timer expires at 2220 + 200 = 2420 -> reverts to white
        UiAction fbEarly = sm.OnFeedbackTimerFired(2419);
        CHECK(!fbEarly.repaint && sm.CurrentRingColor() == kColorFbRed);
        UiAction fbDone = sm.OnFeedbackTimerFired(2420);
        CHECK(fbDone.repaint && sm.CurrentRingColor() == kColorWhite);

        // At 2220 + 350 = 2570 cooldown expires even if WM_POINTERUP was missed -> allowed!
        UiAction allowedAfterCooldown = sm.OnFingerDown(2570, true);
        CHECK(allowedAfterCooldown.startSettleTimer && allowedAfterCooldown.repaintImmediate);
        CHECK(sm.Phase() == UiPhase::Settling);
    }

    // Complete second capture with RETRY -> amber, then lift clears gate immediately!
    {
        UiAction s = sm.OnSettleTimerFired(2630);
        CHECK(s.dispatchTrigger);
        SPFP_FOD_TRIGGER_OUT out{};
        out.completed_capture = 1U;
        out.feedback          = SPFP_FOD_FB_RETRY;
        UiAction done = sm.OnTriggerCompleted(2790, out, true);
        CHECK(done.startFeedbackTimer);
        CHECK(sm.CurrentRingColor() == kColorFbAmber);

        // Lift at +20 ms clears waitLift immediately
        (void)sm.OnFingerUp(2810);
        CHECK(!sm.IsWaitingLift());
        UiAction fastTap = sm.OnFingerDown(2830, true);
        CHECK(fastTap.startSettleTimer && sm.Phase() == UiPhase::Settling);
    }

    // Complete third capture with MATCHED -> green, lift during capture leaves gate clear
    {
        UiAction s = sm.OnSettleTimerFired(2890);
        CHECK(s.dispatchTrigger);
        (void)sm.OnFingerUp(2950); // user lifts during TA capture
        CHECK(sm.Phase() == UiPhase::Capturing); // stays illuminating until trigger returns
        SPFP_FOD_TRIGGER_OUT out{};
        out.completed_capture = 1U;
        out.feedback          = SPFP_FOD_FB_MATCHED;
        UiAction done = sm.OnTriggerCompleted(3050, out, true);
        CHECK(done.startFeedbackTimer);
        CHECK(sm.CurrentRingColor() == kColorFbGreen);
        CHECK(!sm.IsWaitingLift());
    }

    // 2. Enroll mode progress tracking across WBDI Arm() samples_rem=0 resets
    {
        FodUiStateMachine en;
        en.Init(10U, WINBIO_PURPOSE_ENROLL);
        CHECK(en.IsEnroll());
        CHECK(en.SamplesRem() == 20U);
        CHECK(en.EnrollProgress() == 0.0);

        (void)en.OnFingerDown(5000, true);
        (void)en.OnSettleTimerFired(5060);
        SPFP_FOD_TRIGGER_OUT out1{};
        out1.completed_capture = 1U;
        out1.feedback          = SPFP_FOD_FB_OK;
        out1.samples_rem       = 15U; // 5 / 20 = 0.25
        (void)en.OnTriggerCompleted(5210, out1, true);
        CHECK(en.CurrentRingColor() == kColorFbGreen);
        CHECK(en.SamplesRem() == 15U);
        CHECK(en.EnrollProgress() > 0.24 && en.EnrollProgress() < 0.26);

        // Driver re-arms next capture with samples_rem=0 (matches wbdi_driver.cxx Arm()!)
        SPFP_FOD_STATE rearm{};
        rearm.seq         = 13U;
        rearm.armed       = 1U;
        rearm.purpose     = WINBIO_PURPOSE_ENROLL;
        rearm.feedback    = SPFP_FOD_FB_ARMED;
        rearm.samples_rem = 0U;
        (void)en.OnDriverStateUpdate(5230, rearm);
        // Must preserve 15 remaining rather than losing progress!
        CHECK(en.SamplesRem() == 15U);
        CHECK(en.EnrollProgress() > 0.24 && en.EnrollProgress() < 0.26);

        // Final sample completes enroll
        (void)en.OnFingerUp(5250);
        (void)en.OnFingerDown(5300, true);
        (void)en.OnSettleTimerFired(5360);
        SPFP_FOD_TRIGGER_OUT outDone{};
        outDone.completed_capture = 1U;
        outDone.feedback          = SPFP_FOD_FB_ENROLL_DONE;
        outDone.samples_rem       = 0U;
        (void)en.OnTriggerCompleted(5520, outDone, true);
        CHECK(en.CurrentRingColor() == kColorFbGreen);
        CHECK(en.SamplesRem() == 0U);
        CHECK(en.EnrollProgress() == 1.0);
    }

    // 3. Disarm exit & broker disarm delay policy
    {
        FodUiStateMachine d;
        d.Init(20U, WINBIO_PURPOSE_VERIFY);
        (void)d.OnFingerDown(6000, true);
        CHECK(d.Phase() == UiPhase::Settling);

        // Matched disarm keeps UI alive briefly for green flash until broker stop signal
        SPFP_FOD_STATE stMatch{};
        stMatch.seq      = 21U;
        stMatch.armed    = 0U;
        stMatch.feedback = SPFP_FOD_FB_MATCHED;
        UiAction aMatch = d.OnDriverStateUpdate(6020, stMatch);
        CHECK(!aMatch.exitUi);
        CHECK(d.CurrentRingColor() == kColorFbGreen);

        // Idle / cancel disarm exits immediately
        SPFP_FOD_STATE stIdle{};
        stIdle.seq      = 22U;
        stIdle.armed    = 0U;
        stIdle.feedback = SPFP_FOD_FB_IDLE;
        UiAction aIdle = d.OnDriverStateUpdate(6030, stIdle);
        CHECK(aIdle.exitUi && aIdle.cancelSettleTimer);
        CHECK(d.Phase() == UiPhase::Disarmed);

        // Stop signal exits immediately from any phase
        FodUiStateMachine d2;
        d2.Init(30U, WINBIO_PURPOSE_VERIFY);
        (void)d2.OnFingerDown(7000, true);
        UiAction aStop = d2.OnStopSignal();
        CHECK(aStop.exitUi && aStop.cancelSettleTimer);
        CHECK(d2.Phase() == UiPhase::Disarmed);
    }

    // 4. Broker disarm grace policy, session filter, & feedback color helper
    CHECK(!IsInteractiveConsoleSession(0U));
    CHECK(!IsInteractiveConsoleSession(0xFFFFFFFFU));
    CHECK(IsInteractiveConsoleSession(1U));
    CHECK(IsInteractiveConsoleSession(2U));

    CHECK(BrokerDisarmDelayMs(SPFP_FOD_FB_IDLE)        == 0U);
    CHECK(BrokerDisarmDelayMs(SPFP_FOD_FB_MATCHED)     == 220U);
    CHECK(BrokerDisarmDelayMs(SPFP_FOD_FB_ENROLL_DONE) == 220U);
    CHECK(BrokerDisarmDelayMs(SPFP_FOD_FB_OK)          == 220U);
    CHECK(BrokerDisarmDelayMs(SPFP_FOD_FB_RETRY)       == 220U);
    CHECK(BrokerDisarmDelayMs(SPFP_FOD_FB_NO_MATCH)    == 220U);

    CHECK(FeedbackRingColor(SPFP_FOD_FB_MATCHED)     == kColorFbGreen);
    CHECK(FeedbackRingColor(SPFP_FOD_FB_ENROLL_DONE) == kColorFbGreen);
    CHECK(FeedbackRingColor(SPFP_FOD_FB_OK)          == kColorFbGreen);
    CHECK(FeedbackRingColor(SPFP_FOD_FB_RETRY)       == kColorFbAmber);
    CHECK(FeedbackRingColor(SPFP_FOD_FB_NO_MATCH)    == kColorFbRed);
    CHECK(FeedbackRingColor(SPFP_FOD_FB_ARMED)       == kColorWhite);
    CHECK(FeedbackRingColor(SPFP_FOD_FB_IDLE)        == kColorWhite);
}

static void test_desktop_name_sanitization() {
    wchar_t buf[96]{};

    SanitizeDesktopName(L"Default", buf, _countof(buf));
    CHECK(std::wcscmp(buf, L"WinSta0\\Default") == 0);

    SanitizeDesktopName(L"Winlogon", buf, _countof(buf));
    CHECK(std::wcscmp(buf, L"WinSta0\\Winlogon") == 0);

    SanitizeDesktopName(L"WinSta0\\Winlogon", buf, _countof(buf));
    CHECK(std::wcscmp(buf, L"WinSta0\\Winlogon") == 0);

    SanitizeDesktopName(L"winsta0\\Default", buf, _countof(buf));
    CHECK(std::wcscmp(buf, L"WinSta0\\Default") == 0);

    SanitizeDesktopName(L"Screen-saver", buf, _countof(buf));
    CHECK(std::wcscmp(buf, L"WinSta0\\Screen-saver") == 0);

    // Malformed / empty / injection / traversal inputs must fall back to WinSta0\Default
    const wchar_t* badNames[] = {
        nullptr,
        L"",
        L"WinSta0\\",
        L".",
        L"..",
        L"Default\\Sub",
        L"../Winlogon",
        L"Winlogon --ui",
        L"Winlogon\"bad",
        L"Bad\nDesk",
        L"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", // > 64 chars
    };
    for (const wchar_t* bad : badNames) {
        SanitizeDesktopName(bad, buf, _countof(buf));
        CHECK(std::wcscmp(buf, L"WinSta0\\Default") == 0);
    }

    // Small output buffer must safely truncate/fallback without ASan OOB write
    wchar_t tiny[16]{};
    SanitizeDesktopName(L"Winlogon", tiny, _countof(tiny));
    CHECK(std::wcscmp(tiny, L"WinSta0\\Default") == 0);
}

static void test_command_line_parsing() {
    {
        LaunchOptions o = ParseCommandLine(L"");
        CHECK(o.mode == RunMode::DefaultService && o.seq == 0U && o.purpose == 0U);
    }
    {
        LaunchOptions o = ParseCommandLine(L"--service");
        CHECK(o.mode == RunMode::Service);
    }
    {
        LaunchOptions o = ParseCommandLine(L"--broker");
        CHECK(o.mode == RunMode::Broker);
    }
    {
        LaunchOptions o = ParseCommandLine(L"--console");
        CHECK(o.mode == RunMode::Console);
    }
    {
        LaunchOptions o = ParseCommandLine(L"--ui --seq 42 --purpose 4");
        CHECK(o.mode == RunMode::Ui && o.seq == 42U && o.purpose == 4U);
    }
    {
        LaunchOptions o = ParseCommandLine(L"\"C:\\Program Files\\SpacewarFodOverlay.exe\" --test-ui --purpose 0x02");
        CHECK(o.mode == RunMode::TestUi && o.purpose == 2U);
    }
    {
        LaunchOptions o = ParseCommandLine(L"--ui --seq notanumber --purpose 8");
        CHECK(o.mode == RunMode::Ui && o.seq == 0U && o.purpose == 8U);
    }
}

#include <io.h>
#include <fcntl.h>

static void test_visuals(bool preview) {
    CHECK(ReadableAccent(0) == RGB(96,205,255));
    CHECK(ReadableAccent(0xff60cdff) == kAccent);
    CHECK(GetGValue(ReadableAccent(0xff001122)) > 140);
    FluentMotion motion{};
    auto f = motion.Sample(0,false,0,kColorWhite);
    CHECK(f.opacity == 0 && f.active && f.zoom == .92f);
    CHECK(motion.Sample(75,false,0,kColorWhite).opacity > .8f);
    CHECK(!motion.Sample(150,false,0,kColorWhite).active);
    CHECK(motion.Sample(200,false,.65,kColorFbGreen).progress == 0);
    f = motion.Sample(290,false,.65,kColorFbGreen);
    CHECK(f.progress > .5 && f.progress < .65 && f.pulse > 0 && f.pulse < 1);
    CHECK(motion.Sample(380,false,.65,kColorFbGreen).progress == .65);
    CHECK(!motion.Sample(400,false,.65,kColorWhite).active);
    CHECK(!motion.Sample(410,true,.65,kColorWhite).active);
    CHECK(!motion.Sample(470,true,1,kColorWhite).active);
    f = motion.Sample(500,false,1,kColorFbGreen);
    CHECK(f.completed && f.active && f.progress == .65);
    CHECK(motion.Sample(680,false,1,kColorFbGreen).progress == 1);
    const auto p = ComputeFodPlacement(1080,2400,DMDO_DEFAULT);
    static uint32_t pixels[260*260];
    f.opacity = 0;
    RenderPixels(pixels,p,true,f);
    for (int y=0;y<260;++y) for (int x=0;x<260;++x) {
        const int dx=2*x-259, dy=2*y-259;
        CHECK(pixels[y*260+x] == (dx*dx+dy*dy <= 216*216 ? 0xffffffffU : 0U));
    }
    if (preview) CHECK(_setmode(_fileno(stdout),_O_BINARY) != -1);
    const COLORREF colors[] = {kColorWhite,kColorWhite,kColorFbGreen,kColorFbAmber,kColorFbRed};
    for (int i=0;i<5;++i) {
        f = VisualFrame{};
        f.status = colors[i];
        f.pulse = i >= 2 ? 1.f : 0.f;
        f.progress = i == 1 ? .65 : -1;
        RenderPixels(pixels,p,false,f);
        CHECK(!pixels[0]);
        CHECK((pixels[54*260+130]>>24) > (pixels[205*260+130]>>24));
        for (uint32_t c : pixels) {
            const unsigned a = c>>24;
            CHECK(GetRValue(c)<=a && GetGValue(c)<=a && GetBValue(c)<=a);
        }
        if (preview) CHECK(std::fwrite(pixels,1,sizeof pixels,stdout) == sizeof pixels);
    }
}

int main(int argc, char** argv) {
    const bool preview = argc == 2 && !std::strcmp(argv[1],"--preview-bgra");
    test_visuals(preview);
    if (preview) return 0;
    test_abi_contract_sizes();
    test_fod_coordinate_mapping();
    test_state_machine_transitions();
    test_desktop_name_sanitization();
    test_command_line_parsing();
    std::printf("PASS: fod_overlay_test (%d checks)\n", g_checks);
    return 0;
}
