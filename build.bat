@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

rem ===========================================================================
rem  mhyemu build script
rem  1. locate vcvars64.bat (VS 2026 / 2022, any edition, incl. Build Tools)
rem  2. make sure the Windows SDK is actually installed (windows.h / winsock2.h)
rem  3. compile everything into build\ and emit version.dll
rem ===========================================================================

set "ROOT=%~dp0"
set "MH=%ROOT%minhook"
set "OBJDIR=%ROOT%build"
set "OUTDLL=%ROOT%version.dll"

echo === mhyemu build ===
echo Project : %ROOT%

rem ---------------------------------------------------------------------------
rem 1. find vcvars64.bat - well known paths first, then vswhere
rem ---------------------------------------------------------------------------
set "VCVARS="
for %%p in (
  "%ProgramFiles%\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
  "%ProgramFiles%\Microsoft Visual Studio\18\Professional\VC\Auxiliary\Build\vcvars64.bat"
  "%ProgramFiles%\Microsoft Visual Studio\18\Enterprise\VC\Auxiliary\Build\vcvars64.bat"
  "%ProgramFiles%\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
  "%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
  "%ProgramFiles%\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat"
  "%ProgramFiles%\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat"
  "%ProgramFiles%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
  "%ProgramFiles%\Microsoft Visual Studio\2019\Community\VC\Auxiliary\Build\vcvars64.bat"
  "%ProgramFiles%\Microsoft Visual Studio\2019\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
) do (
  if not defined VCVARS if exist "%%~p" set "VCVARS=%%~p"
)

if not defined VCVARS (
  set "VSW=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
  if exist "!VSW!" (
    for /f "usebackq tokens=*" %%i in (`"!VSW!" -latest -prerelease -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
      if exist "%%i\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%i\VC\Auxiliary\Build\vcvars64.bat"
    )
    if not defined VCVARS (
      for /f "usebackq tokens=*" %%i in (`"!VSW!" -latest -prerelease -products * -property installationPath`) do (
        if exist "%%i\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%i\VC\Auxiliary\Build\vcvars64.bat"
      )
    )
  )
)

if not defined VCVARS goto :no_vc

echo [1/4] MSVC environment: "!VCVARS!"
call "!VCVARS!" >nul
if errorlevel 1 goto :no_vc
where cl >nul 2>&1
if errorlevel 1 goto :no_vc

rem ---------------------------------------------------------------------------
rem 2. locate the Windows SDK. It is a separate VS component; without it cl dies
rem    with C1083 "cannot open windows.h". vcvars normally exports
rem    WindowsSdkDir, but it relies on registry lookups - so fall back to the
rem    default install roots and pick the newest 10.0.* version ourselves.
rem ---------------------------------------------------------------------------
set "SDKROOT="
if defined WindowsSdkDir if exist "%WindowsSdkDir%Include\" set "SDKROOT=%WindowsSdkDir%"
if not defined SDKROOT if exist "%ProgramFiles(x86)%\Windows Kits\10\Include\" set "SDKROOT=%ProgramFiles(x86)%\Windows Kits\10\"
if not defined SDKROOT if exist "%ProgramFiles%\Windows Kits\10\Include\" set "SDKROOT=%ProgramFiles%\Windows Kits\10\"
if not defined SDKROOT goto :no_sdk

set "SDKVER="
for /f "delims=" %%v in ('dir /b /ad /on "%SDKROOT%Include\10.0.*" 2^>nul') do set "SDKVER=%%v"
if not defined SDKVER goto :no_sdk

set "SDKINC=%SDKROOT%Include\%SDKVER%"
set "SDKLIB=%SDKROOT%Lib\%SDKVER%"
if not exist "%SDKINC%\um\windows.h" goto :no_sdk
if not exist "%SDKINC%\um\winsock2.h" goto :no_sdk
if not exist "%SDKLIB%\um\x64\kernel32.lib" goto :no_sdk
echo [2/4] Windows SDK: %SDKVER%  "%SDKROOT%"

rem ---------------------------------------------------------------------------
rem 3. compile (objects go to build\, never into the repo root)
rem ---------------------------------------------------------------------------
echo [3/4] Compiling version.dll ...
if not exist "%OBJDIR%" mkdir "%OBJDIR%"

cl /nologo /O2 /MT /EHsc /std:c++17 ^
  /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 ^
  /I"%SDKINC%\ucrt" /I"%SDKINC%\shared" /I"%SDKINC%\um" /I"%SDKINC%\winrt" /I"%SDKINC%\cppwinrt" ^
  /I"%MH%\include" /I"%MH%\src" ^
  /Fo"%OBJDIR%\\" /Fd"%OBJDIR%\\mhyemu.pdb" ^
  src\emulator.cpp src\redirect.cpp src\mitm.cpp src\proxy_exports.cpp ^
  "%MH%\src\buffer.c" "%MH%\src\hook.c" "%MH%\src\trampoline.c" ^
  "%MH%\src\hde\hde32.c" "%MH%\src\hde\hde64.c" ^
  /link /DLL /OUT:"%OUTDLL%" /IMPLIB:"%OBJDIR%\version.lib" ^
  /LIBPATH:"%SDKLIB%\um\x64" /LIBPATH:"%SDKLIB%\ucrt\x64" ^
  psapi.lib shlwapi.lib advapi32.lib ws2_32.lib user32.lib
if errorlevel 1 goto :build_fail

if not exist "%OUTDLL%" goto :build_fail
echo       OK -^> %OUTDLL%

rem ---------------------------------------------------------------------------
rem 4. copy next to the game (parent folder), only when a game exe is there
rem ---------------------------------------------------------------------------
echo [4/4] Looking for the game directory ...
pushd "%ROOT%.."
set "GAMEDIR=%CD%"
popd

set "GAME_EXE="
if exist "%GAMEDIR%\YuanShen.exe" set "GAME_EXE=YuanShen.exe"
if not defined GAME_EXE if exist "%GAMEDIR%\GenshinImpact.exe" set "GAME_EXE=GenshinImpact.exe"

if not defined GAME_EXE (
  echo       No YuanShen.exe in "%GAMEDIR%" - skipped copy.
  echo       Copy version.dll ^+ version_orig.dll to the game folder yourself.
  goto :done
)

copy /y "%OUTDLL%" "%GAMEDIR%\version.dll" >nul
if errorlevel 1 (
  echo       WARNING: failed to copy version.dll to "%GAMEDIR%"
) else (
  echo       version.dll -^> "%GAMEDIR%"
)

if exist "%GAMEDIR%\version_orig.dll" (
  echo       version_orig.dll already present - kept.
) else (
  copy /y "%SystemRoot%\System32\version.dll" "%GAMEDIR%\version_orig.dll" >nul
  if errorlevel 1 (
    echo       WARNING: failed to create version_orig.dll
  ) else (
    echo       version_orig.dll -^> "%GAMEDIR%"
  )
)

:done
echo.
if defined GAME_EXE (
  echo Build finished. Start %GAME_EXE% and configure the redirect in mhyemu.json.
) else (
  echo Build finished. Put version.dll + version_orig.dll next to YuanShen.exe,
  echo then configure the redirect in mhyemu.json.
)
endlocal
exit /b 0

rem ---------------------------------------------------------------------------
:no_vc
echo.
echo [ERROR] vcvars64.bat not found - Visual Studio C++ toolset is missing.
echo         Install "Desktop development with C++" (Visual Studio 2022 or 2026):
echo           winget install Microsoft.VisualStudio.2022.Community --override "--add Microsoft.VisualStudio.Workload.NativeDesktop --includeRecommended"
echo         The workload also installs the Windows SDK, which this project needs.
endlocal
exit /b 1

:no_sdk
echo.
echo [ERROR] Windows SDK not found.
echo         Looked for Include\10.0.* under:
echo           "%ProgramFiles(x86)%\Windows Kits\10\"
echo           "%ProgramFiles%\Windows Kits\10\"
echo         The C++ toolset alone is not enough - windows.h / winsock2.h live in the SDK.
echo         Add it in Visual Studio Installer -^> Modify -^> Individual components -^> "Windows 11 SDK".
endlocal
exit /b 1

:build_fail
echo.
echo [ERROR] Build failed - see the cl/link output above.
endlocal
exit /b 1
