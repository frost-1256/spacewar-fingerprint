@echo off
rem Build, x64-ASan unit-test, dependency-check, and Authenticode test-sign SpacewarFodOverlay.exe (ARM64).
setlocal
if not defined EWDK set "EWDK=H:"
set "KIT=%EWDK%\Program Files\Windows Kits\10"
set "VER=10.0.28000.0"
if not defined CERT (
  echo Set CERT to your test-signing certificate SHA-1 thumbprint ^(CurrentUser\My^).
  exit /b 1
)
set "VC="
for /d %%D in ("%EWDK%\Program Files\Microsoft Visual Studio\18\BuildTools\VC\Tools\MSVC\*") do set "VC=%%D"
if not defined VC (
  echo MSVC not found on %EWDK%
  exit /b 1
)
set "CL=" & set "_CL_=" & set "LINK=" & set "_LINK_=" & set "INCLUDE=" & set "LIB="
set "BIN=%VC%\bin\Hostx64\arm64"
set "BIN64=%VC%\bin\Hostx64\x64"
set "PATH=%BIN64%;%PATH%"
set "SIGNTOOL=%KIT%\bin\%VER%\x64\signtool.exe"
set "SRC=%~dp0"
for %%D in ("%~dp0..") do set "ROOT=%%~fD"

set "OUT=%ROOT%\build\overlay"
set "OBJ=%ROOT%\build\obj_overlay"
set "TESTOUT=%ROOT%\build\test\fod_overlay_test"
if not exist "%OUT%" mkdir "%OUT%"
if not exist "%OBJ%" mkdir "%OBJ%"
if not exist "%TESTOUT%" mkdir "%TESTOUT%"
del /q "%OUT%\SpacewarFodOverlay.exe" "%OUT%\SpacewarFodOverlay.pdb" >nul 2>&1

echo [1/4] compile and run x64 ASan unit tests (fod_overlay_test.exe)
setlocal
set "INCLUDE=%VC%\include;%KIT%\Include\%VER%\ucrt;%KIT%\Include\%VER%\um;%KIT%\Include\%VER%\shared"
set "LIB=%VC%\lib\x64;%KIT%\Lib\%VER%\ucrt\x64;%KIT%\Lib\%VER%\um\x64"
"%BIN64%\cl.exe" /nologo /EHsc /W4 /WX /O2 /Zi /MT /fsanitize=address /std:c++17 /permissive- /utf-8 /external:W0 ^
 /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 /DNTDDI_VERSION=0x0A00000C ^
 /Fo"%TESTOUT%\\" /Fd"%TESTOUT%\\" /Fe"%TESTOUT%\fod_overlay_test.exe" "%ROOT%\tests\fod_overlay_test.cxx" || exit /b 1
"%TESTOUT%\fod_overlay_test.exe" || exit /b 1
endlocal

echo [2/4] compile and link SpacewarFodOverlay.exe (ARM64 Release, /MT, /SUBSYSTEM:WINDOWS)
set "COMMON=/nologo /c /W4 /WX /O2 /GS /Gy /Zi /EHsc /MT /utf-8 /std:c++17 /permissive- /external:W0 /DUNICODE /D_UNICODE /D_ARM64_ /DARM64 /D_WIN64 /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 /DNTDDI_VERSION=0x0A00000C"
"%BIN%\cl.exe" %COMMON% ^
 /external:I "%VC%\include" /external:I "%KIT%\Include\%VER%\ucrt" /external:I "%KIT%\Include\%VER%\um" ^
 /external:I "%KIT%\Include\%VER%\shared" ^
 /Fo"%OBJ%\SpacewarFodOverlay.obj" /Fd"%OBJ%\SpacewarFodOverlay_cl.pdb" "%SRC%SpacewarFodOverlay.cxx" || exit /b 1

"%BIN%\link.exe" /NOLOGO /WX /MACHINE:ARM64 /SUBSYSTEM:WINDOWS,10.00 /INCREMENTAL:NO /OPT:REF /OPT:ICF ^
 /DYNAMICBASE /NXCOMPAT /RELEASE /DEBUG ^
 /PDB:"%OUT%\SpacewarFodOverlay.pdb" /OUT:"%OUT%\SpacewarFodOverlay.exe" "%OBJ%\SpacewarFodOverlay.obj" ^
 /LIBPATH:"%VC%\lib\arm64" /LIBPATH:"%KIT%\Lib\%VER%\ucrt\arm64" /LIBPATH:"%KIT%\Lib\%VER%\um\arm64" ^
 kernel32.lib user32.lib gdi32.lib advapi32.lib || exit /b 1

echo [3/4] verify static CRT (no VCRUNTIME140 / non-OS DLL dependencies)
"%BIN%\dumpbin.exe" /nologo /dependents "%OUT%\SpacewarFodOverlay.exe" > "%OBJ%\dependents.txt" || exit /b 1
type "%OBJ%\dependents.txt"
findstr /i "VCRUNTIME MSVCP api-ms-win-crt ucrtbase" "%OBJ%\dependents.txt" >nul && (
  echo ERROR: Unexpected non-static CRT DLL dependency detected!
  exit /b 1
)

echo [4/4] Authenticode test-sign SpacewarFodOverlay.exe
"%SIGNTOOL%" sign /fd SHA256 /s My /sha1 %CERT% "%OUT%\SpacewarFodOverlay.exe" || exit /b 1
echo BUILD_OVERLAY_OK
exit /b 0
