@echo off
setlocal

where cl >nul 2>&1
if %errorlevel%==0 goto :build_drv

set "VCVARS="
if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" (
    for /f "usebackq delims=" %%I in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -prerelease -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
        if exist "%%I\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%I\VC\Auxiliary\Build\vcvars64.bat"
    )
)
if defined VCVARS goto :init_vc

for %%R in ("%ProgramFiles%\Microsoft Visual Studio" "%ProgramFiles(x86)%\Microsoft Visual Studio") do (
    if exist "%%~R" (
        for /f "delims=" %%F in ('dir /b /s "%%~R\vcvars64.bat" 2^>nul') do set "VCVARS=%%F"
    )
)

:init_vc
if not defined VCVARS (
    echo ERROR: vcvars64.bat not found. Run from a Visual Studio x64 Developer Prompt.
    exit /b 1
)
call "%VCVARS%" >nul 2>&1

:build_drv
if not exist "%~dp0build" mkdir "%~dp0build"
call "%~dp0driver\build_driver.bat" "%~dp0build"
if errorlevel 1 exit /b 1

:do_build
where ninja >nul 2>&1
if %errorlevel%==0 (
    cmake -S "%~dp0." -B "%~dp0build" -G Ninja -DCMAKE_BUILD_TYPE=Release
) else (
    cmake -S "%~dp0." -B "%~dp0build"
)
if errorlevel 1 exit /b 1

cmake --build "%~dp0build" --config Release
if errorlevel 1 exit /b 1

ctest --test-dir "%~dp0build" -C Release --output-on-failure
if errorlevel 1 exit /b 1

echo Built and tested: %~dp0build\dma_audit.exe
