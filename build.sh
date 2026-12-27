#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p build
zig cc -target x86_64-windows-gnu -nostdlib -Wl,--entry,start -Wl,--subsystem,console -s -x assembler NetWatch.asm -lkernel32 -luser32 -lgdi32 -liphlpapi -lcomdlg32 -lshell32 -o build/NetWatch.exe
