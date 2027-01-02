# spacewar-fingerprint

Independent open-source **Windows 11 ARM64 native Windows Hello under-display optical fingerprint (Goodix GW9578 UDFPS)** stack for **Nothing Phone (1) (`spacewar` / SM7325)** — **live-verified on Windows 11 22H2 and 26H2 (`26300.10253`)** (`SpacewarFpWbdi v1.0.0.5` + `SpacewarFodOverlay` + `WbioSrvc`) end-to-end across Windows Settings enrollment (20/20 samples), instant **zero-swipe Lock Screen unlock** right over the Windows 11 clock curtain, and UAC prompts.

## Live-Verified Architecture

```
Windows Hello (Settings / LogonUI / UAC)
        │
        ▼
   WbioSrvc (Windows Biometric Service)
   ├── Sensor Adapter:  WinBioSensorAdapter.dll     (Windows inbox)
   ├── Engine Adapter:  SpacewarEngineAdapter.dll   (OSS, /INTEGRITYCHECK, V3)
   └── Storage Adapter: WinBioStorageAdapter.dll    (Windows inbox, 16 B blob)
        │  WBDI IOCTLs + IOCTL_SPFP_WBF_*
        ▼
  SpacewarFpWbdi.sys (OSS KMDF 1.31 ARM64, ROOT\SPACEWARFPWBDI)
   ├── Self-contained QSEE FS (0x0A) + GPFS/FTS (0x7000) listeners (stock FSListener=0!)
   ├── QcTrEE PassThrough (0x32000101 / 0x32000203) + <4 GiB MemShare SMB
   ├── AP-only TLMM GPIO 2 (power), GPIO 34 (IRQ), GPIO 61 (reset)
   └── Non-exclusive \\.\SpacewarFpFodCtrl
        ▲  WAIT_STATE / TRIGGER / CANCEL
        │
  SpacewarFodOverlay.exe (OSS LocalSystem Service -> Session-N Broker -> Multi-Desktop UI)
   ├── WinUI 3 / Fluent 2 translucent smoked-glass overlay (32-bit ARGB UpdateLayeredWindow)
   ├── TokenUIAccess=1 (ZBID_UIACCESS above LockApp clock curtain -> zero-swipe unlock!)
   ├── Instant pure #FFFFFF (r=108 px) optical illumination + 60 ms settle on WM_POINTERDOWN
   └── 4-orientation physical coordinate mapping (0°/90°/180°/270°) + LCD 100% boost/restore
```

## Key Properties & Dual-Boot Android Safety

- **Zero Android / RPMB interference**: All QSEE FS (`0x0A`) and GPFS/FTS (`0x7000`) template reads/writes are isolated strictly inside Windows NTFS (`C:\Windows\System32\Drivers\DriverData\QUALCOMM\NFS\`). Android `persist` and `userdata` partitions are never modified, and RPMB (`0x2000`) is read-only for factory sensor OTP/efuse during normal enrollment and authentication.
- **Stock `QcTrEE` registry preserved (`FSListener = 0`)**: `SpacewarFpWbdi.sys` registers and services listeners `0x0A` and `0x7000` directly over `PassThroughService` SIP syscalls (`0x32000203`), with a NonPagedPool bounce buffer for non-cached SMB safety.
- **No HBM required**: Live-verified 141–188 ms optical matching at standard SDR 100% brightness (`\\.\LCD`).
- **Safety boundaries (hard rules)**:
  - **NEVER map QUPv3 SE14 (`0x00A98000`, SPI14), touch TLMM GPIO 56–59, or write GCC registers from HLOS.** SPI14 is TrustZone/XPU-owned (`secspi`); its clock is supplied cleanly via `spacewar-qup` (`EpiI2cSpb v1.0.0.5` via `qcpep` `AeoB`).
  - **Proprietary TA firmware and per-unit calibration files are NOT included.** Extract `goodixfp64.{mdt,b00..b07}` from your own device's vendor partition and reassemble `goodixfp64.mbn` locally using `common/gf_mbn_reassemble.py`, and copy your own unit's `/mnt/vendor/persist/goodix/*.so` into `C:\Windows\System32\Drivers\DriverData\QUALCOMM\NFS\mnt\vendor\persist\goodix\`.

## Repository Layout

| Path | Role |
|---|---|
| `common/spacewar_wbf_abi.h` | Shared WBDI / Engine Adapter / FOD Overlay IOCTL & wire contract |
| `common/gf_wire.h` | Pure C/C++ Goodix `GF_QSEE_CMD_64` & `GF_CMD_HEADER` wire codec |
| `common/qctree_abi.h` | SM7325 `QcTrEE.sys` `PassThroughService` (`{AE865C08}`) & `MemShareService` (`{EB3C7242}`) ABI |
| `common/tlmm_fp.h` | Strict allowlist/denylist for AP-owned TLMM GPIOs (`2`, `34`, `61`) |
| `common/gf_mbn_reassemble.py` | Losslessly reassembles split MBN v6 `goodixfp64.{mdt,b00..b07}` into a unified `.mbn` |
| `wbdi/wbdi_driver.cxx`, `SpacewarFpWbdi.inf`, `build_wbdi.cmd` | Production KMDF 1.31 ARM64 WBDI Biometric driver (`SpacewarFpWbdi.sys v1.0.0.5`, scoped QUP1 wake lease + D0Exit sensor power-down, 0 FP instructions, `InfVerif /w` valid) |
| `engine/SpacewarEngineAdapter.cxx`, `.def`, `build_engine.cmd` | WBF V3 Engine Adapter (`SpacewarEngineAdapter.dll`, `/INTEGRITYCHECK`, static CRT, SHA-256 + SHA-1 OIDs, orphan TA sync & rollback) |
| `overlay/SpacewarFodOverlay.cxx`, `build_overlay.cmd` | LocalSystem service + Session-N `TokenUIAccess=1` broker + WinUI 3 / Fluent 2 ARGB FOD overlay (`SpacewarFodOverlay.exe`) |
| `src/driver.cxx`, `qsee_fs_listeners.hxx`, `spfp_cli.cxx`, `spfp_fod_test.cxx` | Stage 0/1 diagnostic QSEE bridge (`SpacewarFpBridge.sys`), CLI, and standalone FOD harness |
| `tests/` | x64 AddressSanitizer unit test suites (`fp_wire_test`, `wbdi_abi_test`, `engine_adapter_test`, `fod_overlay_test`) & ARM64 zero-FP check (`check_no_fp.py`) |

## Build & Host Verification

Requires EWDK (WDK `10.0.28000.0`, KMDF `1.31`) and a test-signing certificate SHA-1 supplied via environment variable `CERT`:

```cmd
REM 1. Reassemble goodixfp64.mbn locally from your extracted vendor partition
python common\gf_mbn_reassemble.py --input-dir <vendor-firmware-dir> --output build\goodixfp64.mbn

REM 2. Run Stage 0 wire host ASan tests
tests\build_host_tests.cmd

REM 3. Build, verify (ASan + 0 FP + InfVerif + Inf2Cat + static CRT), and test-sign all 3 WBF components
set CERT=<your-test-signing-cert-sha1>
wbdi\build_wbdi.cmd
engine\build_engine.cmd
overlay\build_overlay.cmd
```

## Target Installation Summary (Windows 11 ARM64 22H2 & 26H2 `26300.10253`, TestSigning ON)

1. Place your reassembled `goodixfp64.mbn` at **`C:\Windows\System32\drivers\Firmware\GoodixFp\goodixfp64.mbn`** (preferred since `v1.0.0.5`; legacy fallback **`C:\DriverData\goodixfp64.mbn`** is also checked automatically if the primary file is absent), and copy your unit's `persist/goodix/*.so` calibration files under **`C:\Windows\System32\Drivers\DriverData\QUALCOMM\NFS\mnt\vendor\persist\goodix\`**.
2. Copy test-signed `SpacewarEngineAdapter.dll` to `C:\Windows\System32\WinBioPlugIns\SpacewarEngineAdapter.dll` and `SpacewarFodOverlay.exe` to `C:\Program Files\SpacewarFp\SpacewarFodOverlay.exe`.
3. Create the `WbioSrvc` database key `HKLM\SYSTEM\CurrentControlSet\Services\WbioSrvc\Databases\{7C4A8E10-9F5B-4B6D-8E2A-314159265359}` (`BiometricType=8`, `Attributes=1`, `AutoCreate=1`, `AutoName=0`, `InitialSize=32`, `Format="00000000-0000-0000-0000-000000000000"`, `FilePath="C:\Windows\System32\WinBioDatabase\7C4A8E10-9F5B-4B6D-8E2A-314159265359.DAT"`, `ConnectionString=""`).
4. Install `SpacewarFpWbdi.inf` on a root `Biometric` (`{53D29EF7-377C-4D14-864B-EB3A85769359}`) device with Hardware ID `ROOT\SPACEWARFPWBDI`.
5. Register and start `SpacewarFodOverlay` (`"C:\Program Files\SpacewarFp\SpacewarFodOverlay.exe" --service`, `LocalSystem`, `Automatic`) and restart `WbioSrvc`.
6. Open **Settings → Accounts → Sign-in options → Fingerprint recognition (Windows Hello)** to enroll.

## License

MIT — see [LICENSE](LICENSE).
