# NetWatch-ASM 3.0

**Windows x64 · Assembly · ARP spoofing and MITM indicators**

NetWatch watches the local IPv4 neighbor cache for changes to IP and MAC address pairs. Select a row to see what changed, compare it with a trusted gateway address, or replay a five-step classroom demo using simulated data. The Win32 dashboard and CMD interface share one [Assembly detector](NetWatch.asm).

[Quick start](#run-from-windows-cmd) · [Roman Urdu guide](docs/START-HERE.md) · [Classroom demo](#classroom-demonstration) · [How it works](#how-the-detector-works)

![Light dashboard at step 3 showing a changed gateway and a shared MAC](docs/demo.svg)

*Simulated step 3, rendered from the program's drawing calls. [View the dark theme](docs/dark.svg). Windows font rendering may differ.*

## Run from Windows CMD

Use Windows 11 x64 or Windows 10 x64 version 1703 or later. With Git installed, run these commands in a **new** working directory after the source is on GitHub.

~~~bat
git clone https://github.com/NomanCyberSpace/NetWatch-ASM.git
cd NetWatch-ASM
netwatch.cmd test
netwatch.cmd gui
~~~

Already have the files? Open CMD in the directory containing `NetWatch.asm` and `netwatch.cmd` and run just the last two lines. Expect eight passing checks. Press **D** for the demo, **Space** twice for the example above and **T** to switch colors.

### First build

The repository contains source only. The launcher uses a local Zig 0.13.0 in `.tools` or a matching compiler on PATH. If neither is available, it downloads the Windows x64 archive, checks its SHA-256 against a pinned [release index](https://ziglang.org/download/index.json) value and extracts it under `.tools`. Automatic setup needs internet access, curl.exe, tar.exe and Windows PowerShell. Each clone has its own compiler folder. To share one installation, add the folder containing Zig 0.13.0 to PATH before running the launcher.

Close the dashboard before rebuilding. The executable is generated locally in `build`. Once built, it runs with Windows DLLs alone. To run again without rebuilding, use `build\NetWatch.exe gui`.

### Display and themes

- **Light** uses navy headings, white panels and cobalt buttons. **Dark** uses deep blue panels and mint highlights. Click the theme button or press **T**. Each session starts in light mode.
- **Maximize or resize** to adjust text size. The app requests per-monitor DPI awareness V2, responds to [WM_DPICHANGED](https://learn.microsoft.com/en-us/windows/win32/hidpi/wm-dpichanged) and redraws fonts and edges at the current client size. The final buffer copy is 1:1.
- **Read the labels** alongside the colors. Green means a match, amber calls for review and red marks a gateway change. Hover over a row and click for details.
- **Check sharpness on your device** by maximizing the window and moving it between monitors. Use your display's recommended resolution. If a high-DPI compatibility override forces system scaling on NetWatch.exe, clear the override and reopen the application.

## Commands

| Command | Behavior |
| --- | --- |
| netwatch.cmd gui | Launch the dashboard. This is also the default with no arguments. |
| netwatch.cmd test | Run eight offline Assembly checks. |
| netwatch.cmd demo | Print all five simulated snapshots to CMD. |
| netwatch.cmd demo-json | Print the simulated third snapshot as JSON. |
| netwatch.cmd scan | Read the local IPv4 neighbor and route tables once. |
| netwatch.cmd watch | Print the initial table, then summaries and new events every two seconds. Stop with Ctrl+C. |
| netwatch.cmd check 02:16:3E:4C:80:01 | Compare a single visible gateway to an independent reference. Replace the example with the verified LAN-side MAC. |
| netwatch.cmd json | Write one local snapshot to standard output. |
| netwatch.cmd build | Compile without starting the monitor. |
| netwatch.cmd help | Show usage. |

Capture and inspect a simulated report in CMD.

~~~bat
netwatch.cmd demo-json > demo.json
type demo.json
~~~

Exit codes are 0 for successful execution, 1 for a failed self-test or build, 2 for invalid arguments, 3 for unavailable data or output failure and 4 for a gateway mismatch in check mode. A successful scan can contain warnings. Check the flagged, gateways, capacity_limit and route_error fields when consuming JSON. A failed cache read returns an arp_error object. A fresh scan is a first observation, so use watch to detect changes over time.

## Classroom demonstration

1. Press F9 in the dashboard. Eight checks run in an isolated session.
2. Select **Guided demo**, then **Restart** if needed. Press Space four times, pausing after each step.
3. At step 3, click the gateway row. The expected MAC ends in 80:01. The observed MAC ends in 6E:19 and is also used by 192.0.2.23. Compare the warning and its explanation.
4. At step 5, the current table has zero flags. Open **Event history** to see seven recorded changes and recoveries. Click an old event to inspect its original snapshot.
5. Choose **Export CSV**. The demo export contains six current mappings and seven events. Use **Live monitor** to return to real data.

| Stage | Observation | Flagged rows |
| --- | --- | ---: |
| 1 | Learn six simulated addresses | 0 |
| 2 | The gateway MAC changes | 1 |
| 3 | A gateway and peer share the same MAC | 2 |
| 4 | The gateway recovers and another peer changes | 1 |
| 5 | All six mappings match their baseline | 0 |

The strip above the table shows the last 32 scans, newest at the right. Tiny green marks indicate zero flagged rows. Amber marks indicate one and red marks indicate two or more. Height is capped at four. Demo mode pauses live sampling and keeps its own baseline.

**Keyboard** — T changes theme. L and D switch modes. 1 and 2 select the table or history. Space pauses or advances. Arrow keys change pages. V verifies the gateway, E exports, R resets, F1 opens help and F9 runs tests.

## How the detector works

The application, including the GUI, command parser, JSON writer and detector, is in [NetWatch.asm](NetWatch.asm). The numbered sections are searchable.

| Label | Responsibility |
| --- | --- |
| start | Read the Windows command line and dispatch the requested mode. |
| read_live | Call GetIpNetTable and GetIpForwardTable. No probes are sent. |
| evaluate | Filter incomplete and group addresses, isolate 48-bit MACs, index interface and IP pairs, and compare observations. |
| .identify | Map default next hops to neighbor rows using both the interface and IPv4 address. |
| .classify | Prioritize changed gateways, then changed peers, then shared MACs. |
| record_event | Store transitions and later conflicting MACs in a 512-record circular history. |
| replay / self_test | Pass synthetic data through the same detection code used by live mode. |
| gui_start / paint / ensure_fonts | Set DPI awareness, size the draw buffer and rebuild fonts when the client scale changes. |
| dashboard / inspect_row | Draw the interface and explain the selected snapshot or historical event. |
| verify_gateway | Parse a reference supplied by the operator and recheck that the same gateway is still present. |

Each session supports 4,096 distinct baseline keys, with separate hash tables for key lookup and same-scan MAC sharing. Linear probing resolves collisions by checking full keys. Two 1 MiB buffers receive the system snapshots. Read failures and capacity issues are surfaced in the dashboard or terminal. New observations do not silently replace the baseline. Missing rows alone do not create recovery events.

## Interpret findings carefully

Use live mode only on a network you are allowed to monitor. First-seen baselines can already be incorrect. Confirm the LAN-side gateway MAC using a trusted record before using Verify gateway or check. The reference lasts until reset or process exit. Switching Wi-Fi networks on the same adapter can cause legitimate alerts.

DHCP reassignment, router failover, proxy ARP and hardware replacement can create similar signals. Local cache changes alone cannot prove interception. Two-second sampling can miss short changes. The project does not inspect traffic, modify ARP entries, block packets or cover IPv6. Export before resetting or closing. Keep real reports private.

For a native Windows smoke test, compare interface and address entries against the local commands below. If the cache is empty, use the network normally and check again. These commands show local state and cannot independently establish trust.

~~~bat
arp -a
route print -4
~~~

## Build and verification

Zig provides the LLVM assembler, linker and import libraries. The source uses the Microsoft x64 calling convention. No C, C++ or Zig application source is required. A direct build from the project directory is also possible.

~~~bat
zig cc -target x86_64-windows-gnu -nostdlib -Wl,--entry,start -Wl,--subsystem,console -s -x assembler NetWatch.asm -lkernel32 -luser32 -lgdi32 -liphlpapi -lcomdlg32 -lshell32 -o NetWatch.exe
~~~

The optional Python harness runs the compiled Windows code in Unicorn with controlled Win32 responses. It checks GUI dispatch, evidence cards, paging, exports, command parsing, watch transitions, error handling, reference validation and history wraparound.

~~~bat
netwatch.cmd build
python -m pip install unicorn==2.1.4 pefile==2024.8.26
python tests/check_pe.py
~~~

Linux developers can cross-build with Zig 0.13.0 on PATH using sh build.sh. The included GitHub Actions workflow builds on a Windows runner and checks the offline detector and JSON when enabled.

The v3 emulation checks cover 100%, 125%, 150%, 175%, 200% and 250% scaling. They check font sizes, pixel dimensions, 1:1 copies, theme switching, mouse hit testing, monitor changes and redraw fallback. They cannot evaluate physical screen sharpness or live network behavior on your computer.

See [GitHub setup and viva notes](docs/START-HERE.md) for upload instructions in Roman Urdu. Microsoft documents the [IPv4 neighbor cache](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getipnettable) and [route table](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getipforwardtable).
