@echo off
setlocal
if not defined EWDK set "EWDK=H:"
set "KIT=%EWDK%\Program Files\Windows Kits\10"
set "VER=10.0.28000.0"
set "WDF=1.31"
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
set "PATH=%VC%\bin\Hostx64\x64;%PATH%"
set "SIGNTOOL=%KIT%\bin\%VER%\x64\signtool.exe"
set "INF2CAT=%KIT%\bin\%VER%\x86\inf2cat.exe"
set "INFVERIF=%KIT%\Tools\%VER%\x64\infverif.exe"
set "SRC=%~dp0"
for %%D in ("%~dp0..") do set "ROOT=%%~fD"

set "OUT=%ROOT%\build\wbdi"
set "OBJ=%ROOT%\build\obj_wbdi"
set "PKG=%OBJ%\package_wbdi"
if not exist "%OUT%" mkdir "%OUT%"
if not exist "%OBJ%" mkdir "%OBJ%"
if not exist "%PKG%" mkdir "%PKG%"

set "COMMON=/nologo /c /W4 /WX /O2 /GS /Gy /Zi /utf-8 /std:c++17 /permissive- /external:W0 /D_ARM64_ /DARM64 /D_WIN64 /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 /DNTDDI_VERSION=0x0A00000C"

echo [1/6]
setlocal
set "INCLUDE=%VC%\include;%KIT%\Include\%VER%\ucrt;%KIT%\Include\%VER%\um;%KIT%\Include\%VER%\shared"
set "LIB=%VC%\lib\x64;%KIT%\Lib\%VER%\ucrt\x64;%KIT%\Lib\%VER%\um\x64"
cl /nologo /EHsc /W4 /WX /O2 /Zi /MT /fsanitize=address /std:c++17 /permissive- /Fo"%OBJ%\abi.obj" /Fd"%OBJ%\abi.pdb" /Fe"%OBJ%\abi.exe" "%ROOT%\tests\wbdi_abi_test.cxx" || exit /b 1
"%OBJ%\abi.exe" || exit /b 1
endlocal
echo [2/6] compile and link SpacewarFpWbdi.sys
"%BIN%\cl.exe" %COMMON% /kernel /Zc:threadSafeInit- /forceInterlockedFunctions- ^
 /DKMDF_VERSION_MAJOR=1 /DKMDF_VERSION_MINOR=31 /DPOOL_ZERO_DOWN_LEVEL_SUPPORT=0 /DDEPRECATE_DDK_FUNCTIONS=1 ^
 /external:I "%KIT%\Include\%VER%\km" /external:I "%KIT%\Include\%VER%\km\crt" /external:I "%KIT%\Include\%VER%\shared" ^
 /external:I "%KIT%\Include\wdf\kmdf\%WDF%" /external:I "%VC%\include" ^
 /Fo"%OBJ%\driver.obj" /Fd"%OBJ%\SpacewarFpWbdi_cl.pdb" "%SRC%wbdi_driver.cxx" || exit /b 1

"%BIN%\link.exe" /NOLOGO /WX /MACHINE:ARM64 /DRIVER /SUBSYSTEM:NATIVE,10.00 /VERSION:10.0 /OSVERSION:10.0 /ENTRY:FxDriverEntry ^
 /INTEGRITYCHECK /NODEFAULTLIB /INCREMENTAL:NO /OPT:REF /OPT:ICF /DYNAMICBASE /NXCOMPAT /RELEASE /DEBUG ^
 /PDB:"%OUT%\SpacewarFpWbdi.pdb" /OUT:"%PKG%\SpacewarFpWbdi.sys" "%OBJ%\driver.obj" /LIBPATH:"%KIT%\Lib\%VER%\km\arm64" ^
 "%KIT%\Lib\wdf\kmdf\arm64\%WDF%\WdfLdr.lib" "%KIT%\Lib\wdf\kmdf\arm64\%WDF%\WdfDriverEntry.lib" ^
 wdmsec.lib ntoskrnl.lib hal.lib "%KIT%\Lib\%VER%\um\arm64\arm64rt.lib" BufferOverflowFastFailK.lib || exit /b 1

echo [3/6] no floating-point arithmetic in SpacewarFpWbdi.sys
"%BIN%\dumpbin.exe" /nologo /disasm:nobytes "%PKG%\SpacewarFpWbdi.sys" > "%OBJ%\SpacewarFpWbdi.asm" || exit /b 1
python "%ROOT%\tests\check_no_fp.py" "%OBJ%\SpacewarFpWbdi.asm" || exit /b 1

echo [4/6] sign and check SpacewarFpWbdi.inf
"%SIGNTOOL%" sign /fd SHA256 /s My /sha1 %CERT% "%PKG%\SpacewarFpWbdi.sys" || exit /b 1
copy /y "%SRC%SpacewarFpWbdi.inf" "%PKG%\SpacewarFpWbdi.inf" >nul || exit /b 1
"%INFVERIF%" /w /v "%PKG%\SpacewarFpWbdi.inf" || exit /b 1

echo [5/6] catalog
"%INF2CAT%" /driver:"%PKG%" /os:10_CO_ARM64,10_NI_ARM64,10_GE_ARM64 /uselocaltime || exit /b 1
"%SIGNTOOL%" sign /fd SHA256 /s My /sha1 %CERT% "%PKG%\SpacewarFpWbdi.cat" || exit /b 1

echo [6/6] copy
copy /y "%PKG%\*" "%OUT%\" >nul || exit /b 1
rem Verify the CMS signatures and PE digest without installing a test root.
pwsh -NoProfile -Command "$ErrorActionPreference='Stop'; foreach ($f in 'SpacewarFpWbdi.sys','spacewarfpwbdi.cat') { $path=Join-Path $env:OUT $f; $s=Get-AuthenticodeSignature $path; Write-Host $f $s.Status $s.StatusMessage; if ($s.SignerCertificate.Thumbprint -ne $env:CERT) {throw 'Unexpected signer'}; $b=[IO.File]::ReadAllBytes($path); $cms=[Security.Cryptography.Pkcs.SignedCms]::new(); if ($f.EndsWith('.sys')) { $pe=[BitConverter]::ToInt32($b,60); $check=$pe+88; $security=$pe+168; $certOffset=[BitConverter]::ToInt32($b,$security); $cms.Decode([byte[]]$b[($certOffset+8)..($b.Length-1)]); $hashed=[byte[]]($b[0..($check-1)]+$b[($check+4)..($security-1)]+$b[($security+8)..($certOffset-1)]); $digest=[Security.Cryptography.SHA256]::HashData($hashed); if ([Convert]::ToHexString($cms.ContentInfo.Content).EndsWith([Convert]::ToHexString($digest)) -eq $false) {throw 'PE digest mismatch'} } else { $cms.Decode($b) }; $cms.CheckSignature($true); if ($cms.SignerInfos.Count -ne 1 -or $cms.SignerInfos[0].Certificate.Thumbprint -ne $env:CERT) {throw 'CMS signer mismatch'}; Write-Host 'CMS verified' }" || exit /b 1
echo BUILD_WBDI_OK
exit /b 0



