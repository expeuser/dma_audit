@echo off
setlocal
set "OUT_DIR=%~1"
if not defined OUT_DIR set "OUT_DIR=%~dp0..\build"
if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"

where cl >nul 2>&1
if %errorlevel%==0 goto :compile
for %%R in ("%ProgramFiles%\Microsoft Visual Studio" "%ProgramFiles(x86)%\Microsoft Visual Studio") do (
    if exist "%%~R" (
        for /f "delims=" %%F in ('dir /b /s "%%~R\vcvars64.bat" 2^>nul') do set "VCVARS=%%F"
    )
)
if defined VCVARS call "%VCVARS%" >nul 2>&1

:compile
set "SDK_ROOT=C:\Program Files (x86)\Windows Kits\10"
set "SDK_VER=10.0.26100.0"
if not exist "%SDK_ROOT%\Include\%SDK_VER%\km\ntddk.h" (
    echo WDK km\ntddk.h not found - skipping dma_audit_drv.sys build.
    exit /b 0
)

cl /nologo /c /kernel /W4 /O2 /GS /D_AMD64_ /D_WIN64 /DNTDDI_VERSION=0x0A00000C ^
    /I"%SDK_ROOT%\Include\%SDK_VER%\km" ^
    /I"%SDK_ROOT%\Include\%SDK_VER%\shared" ^
    /Fo"%OUT_DIR%\dma_audit_drv.obj" "%~dp0dma_audit_drv.c"
if errorlevel 1 exit /b 1

link /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB /INTEGRITYCHECK ^
    /OUT:"%OUT_DIR%\dma_audit_drv.sys" "%OUT_DIR%\dma_audit_drv.obj" ^
    "%SDK_ROOT%\Lib\%SDK_VER%\km\x64\ntoskrnl.lib" ^
    "%SDK_ROOT%\Lib\%SDK_VER%\km\x64\hal.lib" ^
    "%SDK_ROOT%\Lib\%SDK_VER%\km\x64\wdmsec.lib" ^
    "%SDK_ROOT%\Lib\%SDK_VER%\km\x64\bufferoverflowfastfailk.lib"
if errorlevel 1 exit /b 1

if exist "%SDK_ROOT%\bin\%SDK_VER%\x64\signtool.exe" (
    powershell -NoProfile -Command "$c = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object { $_.Subject -eq 'CN=dma_audit_dev' } | Select-Object -First 1; if (-not $c) { $c = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=dma_audit_dev' -CertStoreLocation 'Cert:\CurrentUser\My' }; & '%SDK_ROOT%\bin\%SDK_VER%\x64\signtool.exe' sign /fd SHA256 /sha1 $c.Thumbprint '%OUT_DIR%\dma_audit_drv.sys'" >nul 2>&1
)

echo Built Ring-0 driver: %OUT_DIR%\dma_audit_drv.sys
