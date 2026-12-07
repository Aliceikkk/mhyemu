@echo off
setlocal enabledelayedexpansion

rem --- locate Visual Studio / vcvars64.bat ---
set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" (
  for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VS=%%i"
  if defined VS set "VCVARS=!VS!\VC\Auxiliary\Build\vcvars64.bat"
)
if not exist "%VCVARS%" (
  echo Could not find vcvars64.bat. Install VS 2022 with C++ tools.
  exit /b 1
)
call "%VCVARS%" >nul 2>&1
if errorlevel 1 (
  echo vcvars64.bat failed.
  exit /b 1
)

cd /d "%~dp0"
set "MH=minhook"

echo === Building version.dll (anti-cheat emulator + traffic redirect proxy) ===
cl /nologo /O2 /MT /EHsc /std:c++17 /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 ^
  /I"%MH%\include" /I"%MH%\src" ^
  src\emulator.cpp src\redirect.cpp src\mitm.cpp src\proxy_exports.cpp ^
  "%MH%\src\buffer.c" "%MH%\src\hook.c" "%MH%\src\trampoline.c" ^
  "%MH%\src\hde\hde32.c" "%MH%\src\hde\hde64.c" ^
  /link /DLL /OUT:version.dll psapi.lib shlwapi.lib advapi32.lib ws2_32.lib user32.lib
if errorlevel 1 ( echo Build failed & exit /b 1 )

echo === Copying to game directory (..\) ===
copy /y version.dll "..\" >nul
copy /y "%SystemRoot%\System32\version.dll" "..\version_orig.dll" >nul
echo Done: version.dll (+version_orig.dll) copied to %~dp0..\
echo Just start YuanShen.exe directly; configure redirect in mhyemu.json.
endlocal
