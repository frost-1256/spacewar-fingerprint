# spacewar-fingerprint

Open-source Windows 11 ARM64 Windows Hello under-display optical fingerprint stack (Goodix GW9578 UDFPS) for the Nothing Phone (1) (`spacewar` / SM7325). Verified on Windows 11 ARM64 22H2 and 26H2 (`26300.10253`) (`SpacewarFpWbdi v1.0.0.5` + `SpacewarEngineAdapter.dll` + `SpacewarFodOverlay.exe`) across Settings enrollment, zero-swipe Lock Screen unlock, and UAC prompts.

## Architecture

```text
Windows Hello (Settings / LogonUI / UAC)
        │
        ▼
   WbioSrvc (Windows Biometric Service)
   ├── Sensor Adapter:  WinBioSensorAdapter.dll     (Windows inbox)
   ├── Engine Adapter:  SpacewarEngineAdapter.dll   (OSS, /INTEGRITYCHECK, V3)
   └── Storage Adapter: WinBioStorageAdapter.dll    (Windows inbox, 16 B blob)
        │  WBDI IOCTLs + IOCTL_SPFP_WBF_*
        ▼
  SpacewarFpWbdi.sys (KMDF 1.31 ARM64, ROOT\SPACEWARFPWBDI)
   ├── Self-contained QSEE FS (0x0A) + GPFS/FTS (0x7000) listeners (stock FSListener=0)
   ├── QcTrEE PassThrough (0x32000101 / 0x32000203) + <4 GiB MemShare SMB
   ├── AP-only TLMM GPIO 2 (power), GPIO 34 (IRQ), GPIO 61 (reset)
   └── Non-exclusive \\.\SpacewarFpFodCtrl
        ▲  WAIT_STATE / TRIGGER / CANCEL
        │
  SpacewarFodOverlay.exe (LocalSystem Service -> Session-N Broker -> Multi-Desktop UI)
   ├── Translucent smoked-glass overlay (32-bit ARGB UpdateLayeredWindow)
   ├── TokenUIAccess=1 (ZBID_UIACCESS above LockApp clock curtain -> zero-swipe unlock)
   ├── Pure #FFFFFF (r=108 px) optical illumination + 60 ms settle on WM_POINTERDOWN
   └── 4-orientation coordinate mapping (0°/90°/180°/270°) + LCD 100% boost/restore
```

## Dual-Boot & Hardware Safety

- **Zero Android / RPMB interference:** All QSEE FS (`0x0A`) and GPFS/FTS (`0x7000`) template I/O is isolated under Windows NTFS (`C:\Windows\System32\Drivers\DriverData\QUALCOMM\NFS\`). Android `persist` and `userdata` partitions are untouched, and RPMB (`0x2000`) is read-only for factory OTP/efuse during enrollment and unlock.
- **Stock `QcTrEE` registry preserved (`FSListener = 0`):** `SpacewarFpWbdi.sys` registers listeners `0x0A` and `0x7000` directly over `PassThroughService` SIP syscalls (`0x32000203`) with a `NonPagedPool` bounce buffer.
- **No HBM required:** Optical matching runs at standard SDR 100% brightness (`\\.\LCD`).
- **Hard safety boundaries:**
  - **NEVER map QUPv3 SE14 (`0x00A98000`, SPI14), touch TLMM GPIO 56–59, or write GCC registers from HLOS.** SPI14 is TrustZone/XPU-owned (`secspi`); its clock is supplied cleanly via `spacewar-qup` (`EpiI2cSpb` via `qcpep` `AeoB`).
  - **No proprietary TA firmware or calibration files are included.** Extract `goodixfp64.{mdt,b00..b07}` from your own device's vendor partition and reassemble `goodixfp64.mbn` locally using `common/gf_mbn_reassemble.py`, and copy your unit's `/mnt/vendor/persist/goodix/*.so` into `C:\Windows\System32\Drivers\DriverData\QUALCOMM\NFS\mnt\vendor\persist\goodix\`.

## Repository Layout

| Path | Role |
|---|---|
| `common/spacewar_wbf_abi.h`, `gf_wire.h` | Shared WBDI / Engine / Overlay IOCTL contract and Goodix QSEE wire codec |
| `common/qctree_abi.h`, `tlmm_fp.h` | `QcTrEE.sys` `PassThroughService` / `MemShareService` ABI and AP GPIO (`2`, `34`, `61`) allowlist |
| `common/gf_mbn_reassemble.py` | Reassembles split MBN v6 `goodixfp64.{mdt,b00..b07}` into `goodixfp64.mbn` |
| `wbdi/` (`SpacewarFpWbdi.sys v1.0.0.5`) | KMDF 1.31 ARM64 WBDI driver (`SpacewarFpWbdi.inf`, `build_wbdi.cmd`, scoped QUP1 wake lease + D0Exit power-down) |
| `engine/` (`SpacewarEngineAdapter.dll`) | WBF V3 Engine Adapter (`/INTEGRITYCHECK`, `build_engine.cmd`, TA template sync & rollback) |
| `overlay/` (`SpacewarFodOverlay.exe`) | `LocalSystem` service + `TokenUIAccess=1` broker + ARGB FOD illumination overlay (`build_overlay.cmd`) |
| `src/` | Diagnostic QSEE bridge (`SpacewarFpBridge.sys`), CLI (`spfp_cli.cxx`), and FOD test harness |
| `tests/` | x64 ASan unit tests (`build_host_tests.cmd`) and ARM64 zero-FP verifier (`check_no_fp.py`) |

## Build & Host Verification

Requires EWDK (WDK `10.0.28000.0`, KMDF `1.31`) and a test-signing certificate SHA-1 in `CERT`:

```cmd
REM 1. Reassemble goodixfp64.mbn locally from your extracted vendor partition
python common\gf_mbn_reassemble.py --input-dir <vendor-firmware-dir> --output build\goodixfp64.mbn

REM 2. Run x64 host ASan tests
tests\build_host_tests.cmd

REM 3. Build, verify (ASan + 0 FP + InfVerif + Inf2Cat + static CRT), and test-sign all 3 WBF components
set CERT=<your-test-signing-cert-sha1>
wbdi\build_wbdi.cmd
engine\build_engine.cmd
overlay\build_overlay.cmd
```

## Target Installation (Windows 11 ARM64 22H2 & 26H2 `26300.10253`, TestSigning ON)

1. Place your reassembled `goodixfp64.mbn` at `C:\Windows\System32\drivers\Firmware\GoodixFp\goodixfp64.mbn` (legacy fallback: `C:\DriverData\goodixfp64.mbn`), and copy your unit's `persist/goodix/*.so` calibration files under `C:\Windows\System32\Drivers\DriverData\QUALCOMM\NFS\mnt\vendor\persist\goodix\`.
2. Copy test-signed `SpacewarEngineAdapter.dll` to `C:\Windows\System32\WinBioPlugIns\SpacewarEngineAdapter.dll` and `SpacewarFodOverlay.exe` to `C:\Program Files\SpacewarFp\SpacewarFodOverlay.exe`.
3. Create the `WbioSrvc` database key `HKLM\SYSTEM\CurrentControlSet\Services\WbioSrvc\Databases\{7C4A8E10-9F5B-4B6D-8E2A-314159265359}` (`BiometricType=8`, `Attributes=1`, `AutoCreate=1`, `AutoName=0`, `InitialSize=32`, `Format="00000000-0000-0000-0000-000000000000"`, `FilePath="C:\Windows\System32\WinBioDatabase\7C4A8E10-9F5B-4B6D-8E2A-314159265359.DAT"`, `ConnectionString=""`).
4. Install `SpacewarFpWbdi.inf` on a root `Biometric` (`{53D29EF7-377C-4D14-864B-EB3A85769359}`) device with Hardware ID `ROOT\SPACEWARFPWBDI`.
5. Register and start `SpacewarFodOverlay` (`"C:\Program Files\SpacewarFp\SpacewarFodOverlay.exe" --service`, `LocalSystem`, `Automatic`) and restart `WbioSrvc`.
6. Open **Settings → Accounts → Sign-in options → Fingerprint recognition (Windows Hello)** to enroll.

## License

MIT — see [LICENSE](LICENSE).
