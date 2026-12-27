@echo off
setlocal EnableExtensions DisableDelayedExpansion
pushd "%~dp0" || exit /b 1
set "VERSION=0.13.0"
set "TOOL=.tools\zig-windows-x86_64-0.13.0"
set "URL=https://ziglang.org/download/0.13.0/zig-windows-x86_64-0.13.0.zip"
set "NW_SHA=d859994725ef9402381e557c60bb57497215682e355204d754ee3df75ee3c158"
if not exist "NetWatch.asm" goto missing
if exist "%TOOL%\zig.exe" goto local
where.exe zig.exe >nul 2>nul
if errorlevel 1 goto install
for /f "delims=" %%v in ('zig.exe version 2^>nul') do if "%%v"=="%VERSION%" goto system
:install
echo [setup] Getting Zig %VERSION% from ziglang.org for this project only... 1>&2
if not exist ".tools" mkdir ".tools"
if not exist ".tools" goto failed
curl.exe --proto "=https" --proto-redir "=https" --fail --location --retry 2 --progress-bar --show-error --connect-timeout 20 "%URL%" --output ".tools\zig.zip"
if errorlevel 1 goto failed
echo [setup] Verifying compiler archive... 1>&2
powershell.exe -NoLogo -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; if ((Get-FileHash -LiteralPath '.tools\zig.zip' -Algorithm SHA256).Hash -ne $env:NW_SHA) { exit 1 }"
if errorlevel 1 goto hasherror
echo [setup] Extracting Zig into .tools... 1>&2
tar.exe -xf ".tools\zig.zip" -C ".tools"
if errorlevel 1 goto failed
del /q ".tools\zig.zip"
:local
set "ZIG=%TOOL%\zig.exe"
goto compile
:system
set "ZIG=zig.exe"
:compile
if not exist "build" mkdir "build"
if not exist "build" goto failed
rem Compile the source on every invocation. Zig reuses cached compiler work.
rem Keep compiler messages off stdout so JSON redirection remains valid.
echo [build] Assembling NetWatch-ASM 3.0... 1>&2
"%ZIG%" cc -target x86_64-windows-gnu -nostdlib -Wl,--entry,start -Wl,--subsystem,console -s -x assembler NetWatch.asm -lkernel32 -luser32 -lgdi32 -liphlpapi -lcomdlg32 -lshell32 -o build\NetWatch.exe 1>&2
if errorlevel 1 goto failed
if /i "%~1"=="build" goto built
"build\NetWatch.exe" %*
set "RESULT=%ERRORLEVEL%"
popd
exit /b %RESULT%
:built
echo Built build\NetWatch.exe from NetWatch.asm
popd
exit /b 0
:missing
echo [error] Place NetWatch.asm and netwatch.cmd in the same directory. 1>&2
goto failed
:hasherror
echo [error] Compiler download could not be verified. Extraction cancelled. 1>&2
:failed
echo [error] Build stopped. Check the messages above. Close old NetWatch windows before rebuilding. 1>&2
echo [help] Offline option: put the official Zig 0.13.0 x64 installation on PATH. 1>&2
popd
exit /b 1
