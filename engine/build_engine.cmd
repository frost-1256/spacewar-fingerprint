@echo off
rem Build, verify exports/imports, and Authenticode test-sign SpacewarEngineAdapter.dll for ARM64.
setlocal
if not defined EWDK set "EWDK=H:"
set "KIT=%EWDK%\Program Files\Windows Kits\10"
set "VER=10.0.28000.0"

set "VC="
for /d %%D in ("%EWDK%\Program Files\Microsoft Visual Studio\18\BuildTools\VC\Tools\MSVC\*") do set "VC=%%D"
if not defined VC (
  echo MSVC not found on %EWDK%
  exit /b 1
)

set "CL=" & set "_CL_=" & set "LINK=" & set "_LINK_=" & set "INCLUDE=" & set "LIB="
set "BIN=%VC%\bin\Hostx64\arm64"
set "PATH=%VC%\bin\Hostx64\x64;%PATH%"
set "SIGNTOOL=%KIT%\bin\%VER%\x64\signtool.exe"
set "SRC=%~dp0"
for %%D in ("%~dp0..") do set "ROOT=%%~fD"

set "OUT=%ROOT%\build\engine"
set "OBJ=%ROOT%\build\obj_engine"
if not exist "%OUT%" mkdir "%OUT%"
if not exist "%OBJ%" mkdir "%OBJ%"
del /q "%OUT%\SpacewarEngineAdapter.dll" "%OUT%\SpacewarEngineAdapter.pdb" "%OUT%\SpacewarEngineAdapter.lib" "%OUT%\SpacewarEngineAdapter.exp" >nul 2>&1

set "COMMON=/nologo /c /W4 /WX /O2 /GS /Gy /Zi /MT /EHsc /utf-8 /std:c++17 /permissive- /external:W0 /D_ARM64_ /DARM64 /D_WIN64 /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 /DNTDDI_VERSION=0x0A00000C"

echo [1/4] compile SpacewarEngineAdapter.cxx (ARM64 Release /MT /W4 /WX)
"%BIN%\cl.exe" %COMMON% ^
 /external:I "%VC%\include" ^
 /external:I "%KIT%\Include\%VER%\ucrt" ^
 /external:I "%KIT%\Include\%VER%\um" ^
 /external:I "%KIT%\Include\%VER%\shared" ^
 /Fo"%OBJ%\SpacewarEngineAdapter.obj" ^
 /Fd"%OBJ%\SpacewarEngineAdapter_cl.pdb" ^
 "%SRC%SpacewarEngineAdapter.cxx" || exit /b 1

echo [2/4] link SpacewarEngineAdapter.dll (ARM64)
"%BIN%\link.exe" /NOLOGO /DLL /WX /MACHINE:ARM64 /SUBSYSTEM:WINDOWS,10.00 /VERSION:10.0 /OSVERSION:10.0 ^
 /DEF:"%SRC%SpacewarEngineAdapter.def" ^
 /INCREMENTAL:NO /OPT:REF /OPT:ICF /DYNAMICBASE /NXCOMPAT /INTEGRITYCHECK /RELEASE /DEBUG ^
 /PDB:"%OUT%\SpacewarEngineAdapter.pdb" ^
 /IMPLIB:"%OBJ%\SpacewarEngineAdapter.lib" ^
 /OUT:"%OUT%\SpacewarEngineAdapter.dll" ^
 "%OBJ%\SpacewarEngineAdapter.obj" ^
 /LIBPATH:"%VC%\lib\arm64" ^
 /LIBPATH:"%KIT%\Lib\%VER%\ucrt\arm64" ^
 /LIBPATH:"%KIT%\Lib\%VER%\um\arm64" ^
 bcrypt.lib kernel32.lib || exit /b 1

echo [3/4] verify exports and dependents
"%BIN%\dumpbin.exe" /NOLOGO /EXPORTS "%OUT%\SpacewarEngineAdapter.dll" || exit /b 1
"%BIN%\dumpbin.exe" /NOLOGO /DEPENDENTS "%OUT%\SpacewarEngineAdapter.dll" || exit /b 1

if defined CERT (
  echo [4/4] Authenticode test-sign SpacewarEngineAdapter.dll
  "%SIGNTOOL%" sign /fd SHA256 /s My /sha1 %CERT% "%OUT%\SpacewarEngineAdapter.dll" || exit /b 1
) else (
  echo [4/4] Skipping Authenticode signing ^(set CERT env var to sign^)
)

echo BUILD_ENGINE_OK
exit /b 0
