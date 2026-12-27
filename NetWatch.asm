// NetWatch-ASM 3.0 | Windows x64 | LLVM integrated assembler | Intel syntax
// Build from Windows CMD with netwatch.cmd build (see README.md).
// Direct build with Zig 0.13.0, on a single line:
// zig cc -target x86_64-windows-gnu -nostdlib -Wl,--entry,start -Wl,--subsystem,console -s -x assembler NetWatch.asm -lkernel32 -luser32 -lgdi32 -liphlpapi -lcomdlg32 -lshell32 -o NetWatch.exe
// Search for "start:" under Terminal commands, or "evaluate:" for detection.
.intel_syntax noprefix
.bss
.globl _tls_index
_tls_index: .long 0

// ===== 01   Session memory and calling convention ====================

// NetWatch-ASM | Intel syntax, Microsoft x64 calling convention.
// Save all nonvolatile integer registers used by the application.
// 7 pushes align RSP to 16 bytes. Reserve shadow space and stack arguments.
.macro enter_fn
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 160
.endm
.macro leave_fn
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
.endm
.macro addr reg, sym
    lea \reg, [rip + \sym]
.endm
.macro arg n, val
    mov qword ptr [rsp + 8*(\n-1)], \val
.endm

// One 48-byte record per (interface, IPv4). MAC values occupy the low 48 bits.
// An event is a copy of this record, with the observation time at offset 36.
.equ IFACE,  0
.equ IP4,     4
.equ BASE,   8
.equ MAC,   16
.equ PREV,  24
.equ GW,    32
.equ SHARED,33
.equ STATE, 34
.equ SEEN,  35
.equ HOUR,  36
.equ MINUTE,38
.equ SECOND,40
.equ YEAR,  42
.equ MONTH, 44
.equ DAY,   46
.equ ROW,   48
.equ MATCH, 0
.equ ALIAS, 1
.equ CHANGE,2
.equ HIGH,  3
.equ CLEAR, 4
.equ LEARN, 6
.equ REFERENCE, 5
.equ PINNED, 36  // snapshot only. Log entries store this flag in SEEN.

// R15 selects one of two independent sessions. Never mix replay and real data.
.equ CAP, 4096
.equ HIST, 512
.equ USED,     0
.equ ACTIVE,   4
.equ ALERTS,   8
.equ GATEWAYS,12
.equ EVENTS,  16
.equ HEAD,    20
.equ SCANS,   24
.equ LIMITS,  28
.equ CLOCK,   32
.equ ROUTES,  48
.equ FAULT,   52
.equ ROUTE_ERR,56
.equ NEW_EVENTS, 60
.equ ROWS, 64
.equ INDEXES, ROWS+CAP*ROW
.equ VISIBLE, INDEXES+8192*8
.equ ORDERED, VISIBLE+CAP*8
.equ MACMAP, ORDERED+CAP*8
.equ LOGS, MACMAP+8192*8
.equ TREND, LOGS+HIST*ROW
.equ CTXSIZE, TREND+32
.equ BUFSIZE, 1048576

.bss
.p2align 4
live:       .zero CTXSIZE
demo:       .zero CTXSIZE
neighbors:  .zero BUFSIZE
routes:     .zero BUFSIZE
buflen:     .long 0
step:       .long 0
paused:     .long 0
is_demo:    .long 0
log_view:   .long 0
page:       .long 0
.text

// ===== 02   ARP cache, routes, hash tables and history ===============

// No network writes. The detector consumes two IP Helper snapshots.
// MIB_IPNETROW = 24 bytes, MIB_IPFORWARDROW = 56 bytes.
// Sessions store absolute pointers into themselves. Never relocate a live session.
reset_session:
    enter_fn
    mov rdi, r15
    xor eax, eax
    mov ecx, CTXSIZE/8
    rep stosq
    leave_fn

read_live:
    enter_fn
    mov dword ptr [rip+buflen], BUFSIZE
    addr rcx, routes
    addr rdx, buflen
    xor r8d, r8d
    call GetIpForwardTable
    mov [r15+ROUTE_ERR], eax
    test eax, eax
    jnz .badroute
    cmp dword ptr [rip+routes], (BUFSIZE-4)/56
    jbe .readarp
    mov dword ptr [r15+ROUTE_ERR], 13
.badroute:
    mov dword ptr [rip+routes], 0
.readarp:
    mov dword ptr [rip+buflen], BUFSIZE
    addr rcx, neighbors
    addr rdx, buflen
    mov r8d, 1
    call GetIpNetTable
    cmp eax, 232                    // ERROR_NO_DATA
    jne .inspect
    mov dword ptr [rip+neighbors], 0
    xor eax, eax
.inspect:
    test eax, eax
    jnz .failed
    cmp dword ptr [rip+neighbors], (BUFSIZE-4)/24
    jbe .good
    mov eax, 13
.failed:
    mov [r15+FAULT], eax            // keep last good snapshot, mark stale
    jmp .read_done
.good:
    call evaluate
.read_done:
    leave_fn

evaluate:
    enter_fn
    lea rcx, [r15+CLOCK]
    call GetLocalTime
    inc dword ptr [r15+SCANS]
    xor eax, eax
    mov [r15+NEW_EVENTS], eax
    mov [r15+ACTIVE], eax
    mov [r15+ALERTS], eax
    mov [r15+GATEWAYS], eax
    mov [r15+LIMITS], eax
    mov [r15+FAULT], eax
    mov [r15+ROUTES], eax
    lea rdi, [r15+MACMAP]
    mov ecx, 8192
    rep stosq
    lea rbx, [r15+ROWS]
    mov ecx, [r15+USED]
.clear_seen:
    test ecx, ecx
    jz .collect
    mov byte ptr [rbx+SEEN], 0
    add rbx, ROW
    dec ecx
    jmp .clear_seen

.collect:
    addr rsi, neighbors+4
    mov r12d, [rip+neighbors]
.next_raw:
    test r12d, r12d
    jz .identify
    cmp dword ptr [rsi+4], 6
    jne .skip_raw
    mov eax, [rsi+20]
    sub eax, 3                     // dynamic (3) or static (4)
    cmp eax, 1
    ja .skip_raw
    cmp byte ptr [rsi+16], 224
    jae .skip_raw
    cmp byte ptr [rsi+16], 0
    je .skip_raw
    cmp byte ptr [rsi+16], 127
    je .skip_raw
    test byte ptr [rsi+8], 1       // group/broadcast MAC
    jnz .skip_raw
    mov r13, [rsi+8]
    shl r13, 16
    shr r13, 16
    jz .skip_raw
    mov r14d, [rsi+16]
    shl r14, 32
    mov eax, [rsi]
    or r14, rax                    // packed key
    xor eax, [rsi+16]
    imul eax, eax, 0x9E3779B1
    shr eax, 19
.probe:
    mov rbx, [r15+INDEXES+rax*8]
    test rbx, rbx
    jz .insert
    cmp [rbx], r14
    je .present
    inc eax
    and eax, 8191
    jmp .probe
.insert:
    mov ecx, [r15+USED]
    cmp ecx, CAP
    jae .full
    inc dword ptr [r15+USED]
    imul ecx, ecx, ROW
    lea rbx, [r15+ROWS+rcx]
    mov [r15+INDEXES+rax*8], rbx
    mov [rbx], r14
    mov [rbx+BASE], r13
    mov [rbx+MAC], r13
    mov byte ptr [rbx+STATE], LEARN
.present:
    cmp byte ptr [rbx+SEEN], 0
    jne .skip_raw
    mov byte ptr [rbx+SEEN], 1
    mov rax, [rbx+MAC]
    mov [rbx+PREV], rax
    mov [rbx+MAC], r13
    mov word ptr [rbx+GW], 0
    mov eax, [r15+ACTIVE]
    mov [r15+VISIBLE+rax*8], rbx
    inc dword ptr [r15+ACTIVE]

    // A second hash table groups this scan by (interface, observed MAC).
    mov eax, [rbx+MAC]
    xor eax, [rbx+MAC+4]
    xor eax, [rbx+IFACE]
    imul eax, eax, 0x9E3779B1
    shr eax, 19
.mac_probe:
    mov rdx, [r15+MACMAP+rax*8]
    test rdx, rdx
    jz .first_mac
    cmp [rdx+MAC], r13
    jne .collide
    cmp [rdx+IFACE], r14d
    jne .collide
    mov byte ptr [rdx+SHARED], 1
    mov byte ptr [rbx+SHARED], 1
    jmp .skip_raw
.collide:
    inc eax
    and eax, 8191
    jmp .mac_probe
.first_mac:
    mov [r15+MACMAP+rax*8], rbx
    jmp .skip_raw
.full:
    mov dword ptr [r15+LIMITS], 1
.skip_raw:
    add rsi, 24
    dec r12d
    jmp .next_raw

.identify:
    addr rsi, routes+4
    mov ecx, [rip+routes]
.route_loop:
    test ecx, ecx
    jz .classify
    cmp qword ptr [rsi], 0          // destination and mask must both be zero
    jne .route_next
    cmp dword ptr [rsi+12], 0
    je .route_next
    cmp dword ptr [rsi+20], 2       // invalid route
    je .route_next
    inc dword ptr [r15+ROUTES]
    mov eax, [rsi+16]
    xor eax, [rsi+12]
    imul eax, eax, 0x9E3779B1
    shr eax, 19
.findgw:
    mov rbx, [r15+INDEXES+rax*8]
    test rbx, rbx
    jz .route_next
    mov edx, [rsi+16]
    cmp [rbx+IFACE], edx
    jne .gw_collision
    mov edx, [rsi+12]
    cmp [rbx+IP4], edx
    jne .gw_collision
    cmp byte ptr [rbx+SEEN], 0
    je .route_next
    cmp byte ptr [rbx+GW], 0
    jne .route_next
    mov byte ptr [rbx+GW], 1
    inc dword ptr [r15+GATEWAYS]
    jmp .route_next
.gw_collision:
    inc eax
    and eax, 8191
    jmp .findgw
.route_next:
    add rsi, 56
    dec ecx
    jmp .route_loop

.classify:
    xor esi, esi
.each:
    cmp esi, [r15+ACTIVE]
    jae .sort
    mov rbx, [r15+VISIBLE+rsi*8]
    movzx eax, byte ptr [rbx+SHARED]
    mov rdx, [rbx+MAC]
    cmp rdx, [rbx+BASE]
    je .decide
    movzx eax, byte ptr [rbx+GW]
    add eax, CHANGE
.decide:
    test eax, eax
    jz .check_event
    inc dword ptr [r15+ALERTS]
.check_event:
    movzx ecx, byte ptr [rbx+STATE]
    mov [rbx+STATE], al
    cmp eax, ecx
    jne .transition
    cmp rdx, [rbx+PREV]
    je .advance
.transition:
    test eax, eax
    jnz .emit
    cmp ecx, LEARN
    je .advance                    // suppress ordinary first observations
    mov eax, CLEAR
.emit:
    call record_event
.advance:
    inc esi
    jmp .each
.sort:
    // Stable severity buckets, gateways first among otherwise matching rows.
    xor edi, edi
    mov ecx, 4
.bucket:
    xor esi, esi
.sorted_next:
    cmp esi, [r15+ACTIVE]
    jae .lower
    mov rbx, [r15+VISIBLE+rsi*8]
    movzx eax, byte ptr [rbx+STATE]
    test eax, eax
    jz .normal
    inc eax
    jmp .compare
.normal:
    movzx eax, byte ptr [rbx+GW]
.compare:
    cmp eax, ecx
    jne .advance_sort
    mov [r15+ORDERED+rdi*8], rbx
    inc edi
.advance_sort:
    inc esi
    jmp .sorted_next
.lower:
    dec ecx
    jns .bucket
    // A compact ring of flagged-row counts for the dashboard sparkline.
    mov ecx,[r15+SCANS]
    dec ecx
    and ecx,31
    mov eax,[r15+ALERTS]
    mov edx,255
    cmp eax,edx
    cmova eax,edx
    mov [r15+TREND+rcx],al
    leave_fn

// Input RBX = row, AL = event type. The ring retains immutable snapshots.
record_event:
    enter_fn
    mov edx, [r15+HEAD]
    imul edx, edx, ROW
    lea rdi, [r15+LOGS+rdx]
    mov rsi, rbx
    mov ecx, ROW/8
    rep movsq
    mov [rdi-ROW+STATE], al
    mov dl, [rbx+PINNED]
    mov [rdi-ROW+SEEN], dl
    mov eax, [r15+CLOCK+8]
    mov [rdi-ROW+HOUR], eax
    mov ax, [r15+CLOCK+12]
    mov [rdi-ROW+SECOND], ax
    mov eax, [r15+CLOCK]
    mov [rdi-ROW+YEAR], eax
    mov ax, [r15+CLOCK+6]
    mov [rdi-ROW+DAY], ax
    inc dword ptr [r15+NEW_EVENTS]
    inc dword ptr [r15+HEAD]
    and dword ptr [r15+HEAD], HIST-1
    cmp dword ptr [r15+EVENTS], HIST
    jae .done_log
    inc dword ptr [r15+EVENTS]
.done_log:
    leave_fn

// ===== 03   Offline replay and detector assertions ===================

// Documentation addresses and locally administered MACs. No packets are sent.
.section .rdata,"dr"
.macro sample last, a, b
    .long 7, 6
    .byte 0x02,0x16,0x3e,0x4c,\a,\b,0,0
    .byte 192,0,2,\last
    .long 3
.endm
sample_rows:
    .long 6
    sample 1,   0x80, 0x01
    sample 12,  0x0c, 0x32
    sample 23,  0x6e, 0x19
    sample 41,  0x15, 0xff
    sample 65,  0x76, 0xc0
    sample 108, 0xe6, 0x31
sample_end:
sample_route:
    .long 1, 0, 0, 0
    .byte 192,0,2,1
    .long 7,4
    .zero 32
.bss
test_ctx: .zero CTXSIZE
.text
// ECX = stage, R15 = selected session.
replay:
    enter_fn
    mov ebx, ecx
    addr rsi, sample_rows
    addr rdi, neighbors
    mov ecx, 37
    rep movsd
    addr rsi, sample_route
    addr rdi, routes
    mov ecx, 15
    rep movsd
    cmp ebx, 1
    jne .second
    mov word ptr [rip+neighbors+4+12], 0xdead
    jmp .run_demo
.second:
    cmp ebx, 2
    jne .third
    mov word ptr [rip+neighbors+4+12], 0x196e
    jmp .run_demo
.third:
    cmp ebx, 3
    jne .run_demo
    mov word ptr [rip+neighbors+4+24+12], 0xab21
.run_demo:
    call evaluate
    leave_fn

// Runs in a third context. Returns zero on success, else the failed check.
self_test:
    enter_fn
    addr r15, test_ctx
    call reset_session
    xor ecx, ecx
    call replay
    mov eax, 1
    cmp dword ptr [r15+ACTIVE], 6
    jne .test_end
    cmp dword ptr [r15+GATEWAYS], 1
    jne .test_end
    cmp dword ptr [r15+ALERTS], 0
    jne .test_end
    mov ecx, 1
    call replay
    mov eax, 2
    cmp dword ptr [r15+ALERTS], 1
    jne .test_end
    cmp byte ptr [r15+ROWS+STATE], HIGH
    jne .test_end
    mov ecx, 1
    call replay
    mov eax, 3
    cmp dword ptr [r15+EVENTS], 1
    jne .test_end
    mov ecx, 2
    call replay
    mov eax, 4
    cmp dword ptr [r15+ALERTS], 2
    jne .test_end
    cmp byte ptr [r15+ROWS+2*ROW+STATE], ALIAS
    jne .test_end
    mov ecx, 3
    call replay
    mov eax, 5
    cmp byte ptr [r15+ROWS+ROW+STATE], CHANGE
    jne .test_end
    cmp byte ptr [r15+LOGS+3*ROW+STATE], CLEAR
    jne .test_end
    mov ecx, 4
    call replay
    mov eax, 6
    cmp dword ptr [r15+ALERTS], 0
    jne .test_end
    cmp dword ptr [r15+EVENTS], 7
    jne .test_end
    // Same IPv4 and MAC on different interfaces must be independent.
    mov dword ptr [rip+neighbors+4+24], 9
    mov eax, [rip+neighbors+4+16]
    mov [rip+neighbors+4+24+16], eax
    mov rax, [rip+neighbors+4+8]
    mov [rip+neighbors+4+24+8], rax
    call evaluate
    mov eax, 7
    cmp dword ptr [r15+USED], 7
    jne .test_end
    cmp dword ptr [r15+ALERTS], 0
    jne .test_end
    mov dword ptr [rip+neighbors+4+20], 2
    mov byte ptr [rip+neighbors+4+24+8], 0xff
    mov byte ptr [rip+neighbors+4+48+16], 224
    mov dword ptr [rip+neighbors+4+72+4], 4
    call evaluate
    mov eax, 8
    cmp dword ptr [r15+ACTIVE], 2
    jne .test_end
    cmp dword ptr [r15+GATEWAYS], 0
    jne .test_end
    xor eax, eax
.test_end:
    leave_fn

// ===== 04   Text formatting and event lookup =========================

.section .rdata,"dr"
fmtDec:   .asciz "%u"
fmtIP:    .asciz "%u.%u.%u.%u"
fmtMAC:   .asciz "%02X:%02X:%02X:%02X:%02X:%02X"
fmtTime:  .asciz "%02u:%02u:%02u"
fmtDate:  .asciz "%04u-%02u-%02u"
sMatch:   .asciz "Matches"
sAlias:   .asciz "Shared MAC"
sChanged: .asciz "MAC changed"
sHigh:    .asciz "Gateway changed"
sClear:   .asciz "Restored"
sGateway: .asciz "Gateway"
sPeer:    .asciz "Peer"
sLive:    .asciz "Live"
sDemo:    .asciz "Demo"
sCurrent: .asciz "Snapshot"
sHistory: .asciz "Event"
.p2align 3
labels: .quad sMatch,sAlias,sChanged,sHigh,sClear,pinEvent
.bss
ipText:   .zero 32
ifText:   .zero 16
baseText: .zero 24
macText:  .zero 24
dateText: .zero 24
timeText: .zero 24
tmpText:  .zero 256
.text
// All format strings are constants. The longest MAC is 17 ASCII bytes.
format_mac:
    enter_fn
    mov rbx, rdx
    addr rdx, fmtMAC
    movzx r8d, byte ptr [rbx]
    movzx r9d, byte ptr [rbx+1]
    movzx eax, byte ptr [rbx+2]
    arg 5, rax
    movzx eax, byte ptr [rbx+3]
    arg 6, rax
    movzx eax, byte ptr [rbx+4]
    arg 7, rax
    movzx eax, byte ptr [rbx+5]
    arg 8, rax
    call wsprintfA
    leave_fn

// RBX = selected row, ESI = 1 for events. Time comes from SYSTEMTIME or ring.
format_row:
    enter_fn
    addr rcx, ipText
    addr rdx, fmtIP
    movzx r8d, byte ptr [rbx+IP4]
    movzx r9d, byte ptr [rbx+IP4+1]
    movzx eax, byte ptr [rbx+IP4+2]
    arg 5, rax
    movzx eax, byte ptr [rbx+IP4+3]
    arg 6, rax
    call wsprintfA
    addr rcx, ifText
    addr rdx, fmtDec
    mov r8d, [rbx+IFACE]
    call wsprintfA
    addr rcx, baseText
    lea rdx, [rbx+BASE]
    call format_mac
    addr rcx, macText
    lea rdx, [rbx+MAC]
    call format_mac
    lea rdi, [r15+CLOCK+8]
    test esi, esi
    jz .clock_ok
    lea rdi, [rbx+HOUR]
.clock_ok:
    addr rcx, timeText
    addr rdx, fmtTime
    movzx r8d, word ptr [rdi]
    movzx r9d, word ptr [rdi+2]
    movzx eax, word ptr [rdi+4]
    arg 5, rax
    call wsprintfA
    addr rcx, dateText
    addr rdx, fmtDate
    test esi, esi
    jz .today
    movzx r8d, word ptr [rbx+YEAR]
    movzx r9d, word ptr [rbx+MONTH]
    movzx eax, word ptr [rbx+DAY]
    jmp .date_ready
.today:
    movzx r8d, word ptr [r15+CLOCK]
    movzx r9d, word ptr [r15+CLOCK+2]
    movzx eax, word ptr [r15+CLOCK+6]
.date_ready:
    arg 5, rax
    call wsprintfA
    leave_fn

// EAX = zero-based index, ESI selects history. Return RAX = row pointer.
lookup:
    test esi, esi
    jz .snapshot
    mov edx, [r15+HEAD]
    dec edx
    sub edx, eax
    and edx, HIST-1
    imul edx, edx, ROW
    lea rax, [r15+LOGS+rdx]
    ret
.snapshot:
    mov rax, [r15+ORDERED+rax*8]
    ret

// ===== 05   Reference validation and dialog handler ==================

// Independent operator reference for one visible live gateway.
// In-memory dialog. Do not auto-fill the observed MAC as a trusted value.
.section .rdata,"dr"
pinBtn: .asciz "Verify gateway"
pinTitle: .asciz "Gateway %s    /    Interface %s"
pinInvalid: .asciz "Enter six hex pairs separated by colons or hyphens. Use a nonzero, unicast address."
pinNeeds: .asciz "Resume live monitoring with one visible default gateway to set a reference MAC."
pinFailed: .asciz "Could not open the gateway verification dialog."
pinInfo: .asciz "The starred gateway uses your reference until reset or exit."
pinRole: .asciz "Gateway *"
pinEvent: .asciz "Reference set"
.bss
pinText: .zero 128
pinInput: .zero 64
.p2align 3
pinValue: .quad 0
.text

// Strict parser: 17 characters, 12 hex digits, five matching separators.
// Returns 1 with six bytes written to pinValue on success, otherwise 0.
parse_mac:
    enter_fn
    addr rsi, pinInput
    addr rdi, pinValue
    mov qword ptr [rdi], 0
    mov dl, [rsi+2]
    cmp dl, ':'
    je .good_sep
    cmp dl, '-'
    jne .invalid_mac
.good_sep:
    mov ecx, 6
.pair:
    xor ebx, ebx
    mov r8d, 2
.hex_digit:
    lodsb
    sub al, '0'
    cmp al, 9
    jbe .digit_ok
    add al, '0'
    or al, 32
    sub al, 'a'
    cmp al, 5
    ja .invalid_mac
    add al, 10
.digit_ok:
    shl bl, 4
    or bl, al
    dec r8d
    jnz .hex_digit
    mov [rdi], bl
    inc rdi
    dec ecx
    jz .last_pair
    lodsb
    cmp al, dl
    jne .invalid_mac
    jmp .pair
.last_pair:
    cmp byte ptr [rsi], 0
    jne .invalid_mac
    mov rax, [rip+pinValue]
    test rax, rax
    jz .invalid_mac
    test al, 1
    jnz .invalid_mac
    mov eax, 1
    jmp .parse_end
.invalid_mac:
    xor eax, eax
.parse_end:
    leave_fn

pin_proc:
    enter_fn
    mov rbx, rcx
    cmp edx, 0x110                   // WM_INITDIALOG
    je .init_pin
    cmp edx, 0x10
    je .cancel_pin
    cmp edx, 0x111
    jne .unrelated
    cmp r8w, 2
    je .cancel_pin
    cmp r8w, 1
    jne .unrelated
    mov edx, 111
    addr r8, pinInput
    mov r9d, 64
    call GetDlgItemTextA
    cmp eax, 17
    jne .bad_value
    call parse_mac
    test eax, eax
    jz .bad_value
    mov edx, 1
    jmp .end_pin
.bad_value:
    mov rcx, rbx
    addr rdx, pinInvalid
    addr r8, title
    mov r9d, 48
    call MessageBoxA
    jmp .pin_handled
.cancel_pin:
    xor edx, edx
.end_pin:
    mov rcx, rbx
    call EndDialog
    jmp .pin_handled
.init_pin:
    mov edx, 110
    addr r8, pinText
    call SetDlgItemTextA
.pin_handled:
    mov eax, 1
    jmp .pin_end
.unrelated:
    xor eax, eax
.pin_end:
    leave_fn

verify_gateway:
    enter_fn
    cmp dword ptr [rip+paused],0
    jne .needs
    cmp dword ptr [r15+FAULT],0
    jne .needs
    cmp dword ptr [r15+GATEWAYS],1
    jne .needs
    xor edi, edi
.find_one:
    cmp edi, [r15+ACTIVE]
    jae .needs
    mov rbx, [r15+VISIBLE+rdi*8]
    inc edi
    cmp byte ptr [rbx+GW],0
    je .find_one
    xor esi, esi
    call format_row
    addr rcx, pinText
    addr rdx, pinTitle
    addr r8, ipText
    addr r9, ifText
    call wsprintfA
    mov rcx, [rip+instance]
    addr rdx, pinTemplate
    mov r8, [rip+hwnd]
    addr r9, pin_proc
    arg 5, 0
    call DialogBoxIndirectParamA
    cmp rax, -1
    je .dialog_error
    cmp eax, 1
    jne .verify_done
    // Refresh before committing. Never apply a reference to a new adapter/IP.
    call read_live
    cmp dword ptr [r15+FAULT],0
    jne .needs
    cmp byte ptr [rbx+SEEN],1
    jne .needs
    cmp byte ptr [rbx+GW],1
    jne .needs
    mov rax, [rip+pinValue]
    mov [rbx+BASE], rax
    mov byte ptr [rbx+PINNED],1
    mov eax, REFERENCE
    call record_event
    mov byte ptr [rbx+STATE],LEARN
    dec dword ptr [r15+SCANS]
    call evaluate
    jmp .verify_done
.dialog_error:
    addr rdx, pinFailed
    jmp .pin_notice
.needs:
    addr rdx, pinNeeds
.pin_notice:
    mov rcx, [rip+hwnd]
    addr r8, title
    mov r9d, 48
    call MessageBoxA
.verify_done:
    leave_fn

// ===== 06   CSV report writer ========================================

.section .rdata,"dr"
filter: .short 67,83,86,32,40,42,46,99,115,118,41,0,42,46,99,115,118,0,0
suffix: .short 99,115,118,0
defaultFile: .short 78,101,116,87,97,116,99,104,46,99,115,118,0
csvHead: .asciz "mode,record,local_date,local_time,interface,role,ipv4,baseline_mac,observed_mac,status,shared_mac,manual_reference\r\n"
csvFmt: .asciz "%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%u,%u\r\n"
saveError: .asciz "Could not finish the CSV file. Check the destination and available space."
saveOK: .asciz "Snapshot and retained events saved. The CSV includes local IP and MAC addresses."
.bss
.p2align 3
ofn: .zero 152
filename: .zero 2048
csvLine: .zero 512
written: .long 0
.text
// Write one bounded line. R12 = handle, RDX = string. EAX = success.
write_line:
    enter_fn
    mov rbx, rdx
    mov rcx, rdx
    call lstrlenA
    mov esi, eax
    mov rcx, r12
    mov rdx, rbx
    mov r8d, eax
    addr r9, written
    arg 5, 0
    call WriteFile
    test eax, eax
    jz .write_end
    xor eax, eax
    cmp esi, [rip+written]
    sete al
.write_end:
    leave_fn

save_csv:
    enter_fn
    addr rdi, ofn
    xor eax, eax
    mov ecx, 19
    rep stosq
    addr rdi, filename
    addr rsi, defaultFile
    mov ecx, 13
    rep movsw
    addr rdi, ofn
    mov dword ptr [rdi], 152
    mov rax, [rip+hwnd]
    mov [rdi+8], rax
    addr rax, filter
    mov [rdi+24], rax
    mov dword ptr [rdi+44], 1
    addr rax, filename
    mov [rdi+48], rax
    mov dword ptr [rdi+56], 1024
    mov dword ptr [rdi+96], 0x8080e  // Explorer, existing path, overwrite prompt, no chdir, hide read-only
    addr rax, suffix
    mov [rdi+104], rax
    mov rcx, rdi
    call GetSaveFileNameW
    test eax, eax
    jnz .create
    call CommDlgExtendedError
    test eax, eax
    jnz .save_fail
    jmp .save_end
.create:
    addr rcx, filename
    mov edx, 0x40000000
    xor r8d, r8d
    xor r9d, r9d
    arg 5, 2
    arg 6, 128
    arg 7, 0
    call CreateFileW
    cmp rax, -1
    je .save_fail
    mov r12, rax
    addr rdx, csvHead
    call write_line
    test eax, eax
    jz .close_failed
    xor esi, esi
.csv_pass:
    xor r13d, r13d
    mov r14d, [r15+ACTIVE]
    test esi, esi
    jz .csv_next
    mov r14d, [r15+EVENTS]
.csv_next:
    cmp r13d, r14d
    jae .pass_done
    mov eax, r13d
    call lookup
    mov rbx, rax
    call format_row
    addr rcx, csvLine
    addr rdx, csvFmt
    addr r8, sLive
    cmp dword ptr [rip+is_demo], 0
    je .csv_role
    addr r8, sDemo
.csv_role:
    addr r9, sCurrent
    test esi, esi
    jz .csv_fields
    addr r9, sHistory
.csv_fields:
    addr rax, dateText
    arg 5, rax
    addr rax, timeText
    arg 6, rax
    addr rax, ifText
    arg 7, rax
    addr rax, sPeer
    cmp byte ptr [rbx+GW], 0
    je .csv_peer
    addr rax, sGateway
.csv_peer:
    arg 8, rax
    addr rax, ipText
    arg 9, rax
    addr rax, baseText
    arg 10, rax
    addr rax, macText
    arg 11, rax
    addr rax, labels
    movzx r10d, byte ptr [rbx+STATE]
    mov rax, [rax+r10*8]
    arg 12, rax
    movzx eax, byte ptr [rbx+SHARED]
    arg 13, rax
    movzx eax, byte ptr [rbx+PINNED]
    test esi, esi
    jz .pin_csv
    movzx eax, byte ptr [rbx+SEEN]
.pin_csv:
    arg 14, rax
    call wsprintfA
    addr rdx, csvLine
    call write_line
    test eax, eax
    jz .close_failed
    inc r13d
    jmp .csv_next
.pass_done:
    inc esi
    cmp esi, 2
    jb .csv_pass
    mov rcx, r12
    call CloseHandle
    test eax, eax
    jz .save_fail
    addr rdx, saveOK
    mov r9d, 64
    jmp .save_msg
.close_failed:
    mov rcx, r12
    call CloseHandle
.save_fail:
    addr rdx, saveError
    mov r9d, 16
.save_msg:
    mov rcx, [rip+hwnd]
    addr r8, title
    call MessageBoxA
.save_end:
    leave_fn

// ===== 07   Terminal commands and JSON output ========================

// One console-format PE serves both terminals and the graphical dashboard.
// Windows splits Unicode command lines. Only command names and a MAC are parsed.
.bss
.p2align 3
argCount: .long 0
outError: .long 0
outHandle: .quad 0
cliBuf: .zero 1024
.section .rdata,"dr"
cmdGUI:   .short 'g','u','i',0
cmdHelp:  .short 'h','e','l','p',0
cmdScan:  .short 's','c','a','n',0
cmdTest:  .short 't','e','s','t',0
cmdWatch: .short 'w','a','t','c','h',0
cmdDemo:  .short 'd','e','m','o',0
cmdJson:  .short 'j','s','o','n',0
cmdReplayJson: .short 'd','e','m','o','-','j','s','o','n',0
cmdCheck: .short 'c','h','e','c','k',0
cliHelp:
.ascii "NetWatch-ASM 3.0  |  IPv4 neighbor monitor  |  Windows x64\r\n\r\n"
.ascii "  netwatch gui             Open the dashboard (default)\r\n"
.ascii "  netwatch demo            Play five offline snapshots in CMD\r\n"
.ascii "  netwatch test            Run the detector checks offline\r\n"
.ascii "  netwatch scan            Inspect current ARP and route tables once\r\n"
.ascii "  netwatch watch           Monitor changes every 2 seconds (Ctrl+C stops)\r\n"
.ascii "  netwatch check MAC       Compare one visible gateway to a trusted MAC\r\n"
.ascii "  netwatch json            Return one live snapshot as JSON\r\n"
.ascii "  netwatch demo-json       Return simulated step 3 as JSON\r\n"
.asciz "  netwatch help            Show this list\r\n"
cliDemo: .asciz "NETWATCH / OFFLINE DEMO     Synthetic observations only\r\n"
cliLive: .asciz "NETWATCH / LIVE     IPv4 cache and default routes\r\n"
cliWatch: .asciz "Monitoring every 2 seconds. Ctrl+C stops. New events follow the first table.\r\n"
cliStep: .asciz "\r\n%s\r\n"
cliHdr: .asciz "IF     IPv4             ROLE      BASELINE           OBSERVED           RESULT\r\n"
cliFmt: .asciz "%-6s %-16s %-9s %-18s %-18s %s\r\n"
cliEvent: .asciz "  %s  %s  %s  %s -> %s  %s  (if %s)\r\n"
cliStat: .asciz "[%02u:%02u:%02u]   rows %u   gateways %u   flagged %u   events %u\r\n"
cliFault: .asciz "[READ ERROR] Windows ARP error %u. No fresh snapshot.\r\n"
cliNoGW: .asciz "[LIMITED] No default gateway in the cache. Check normal IPv4 connectivity.\r\n"
cliRoute: .asciz "[LIMITED] Windows route table error %u.\r\n"
cliLimit: .asciz "[LIMITED] Baseline capacity reached. Some entries are omitted.\r\n"
cliEmpty: .asciz "[EMPTY] No eligible neighbors.\r\n"
cliCheckErr: .asciz "Use check with one unicast MAC such as 02:16:3E:4C:80:01.\r\n"
cliNeed: .asciz "Cannot check. Exactly one visible live gateway is required.\r\n"
cliSame: .asciz "MATCH   The visible gateway agrees with your reference.\r\n"
cliDiff: .asciz "MISMATCH   Verify the router independently. Interception is unconfirmed.\r\n"
cliPass: .asciz "PASS   8/8 detector checks   |   simulated input, no network required\r\n"
cliFail: .asciz "FAIL   Detector check %u\r\n"
cliJson: .asciz "{\"mode\":\"%s\",\"local_time\":\"%04u-%02u-%02uT%02u:%02u:%02u\",\"rows\":%u,\"gateways\":%u,\"flagged\":%u,\"route_error\":%u,\"capacity_limit\":%u,\"neighbors\":["
cliJsonRow: .asciz "{\"interface\":%s,\"ip\":\"%s\",\"role\":\"%s\",\"baseline\":\"%s\",\"observed\":\"%s\",\"status\":\"%s\",\"shared\":%u}"
cliJsonFail: .asciz "{\"arp_error\":%u}\r\n"
cliJsonEnd: .asciz "]}\r\n"
cliComma: .asciz ","
.text
.macro command name, dest
    mov rcx, rdi
    addr rdx, \name
    call lstrcmpiW
    test eax, eax
    jz \dest
.endm
.macro output sym
    addr rcx, \sym
    call stdout_line
.endm
.macro cli_print
    call wsprintfA
    output cliBuf
.endm

stdout_line:
    enter_fn
    mov rdx, rcx
    mov r12, [rip+outHandle]
    call write_line
    test eax, eax
    jnz .printed
    mov dword ptr [rip+outError], 1
.printed:
    leave_fn

.globl start
start:
    enter_fn
    mov ecx, -11                    // STD_OUTPUT_HANDLE
    call GetStdHandle
    mov [rip+outHandle],rax
    call GetCommandLineW
    mov rcx,rax
    addr rdx,argCount
    call CommandLineToArgvW
    test rax,rax
    jz .usage
    mov rsi,rax
    cmp dword ptr [rip+argCount],1
    je .launch
    mov rdi,[rsi+8]
    addr r15,live
    command cmdCheck,.check
    cmp dword ptr [rip+argCount],2
    jne .usage
    command cmdGUI,.launch
    command cmdHelp,.manual
    command cmdScan,.scan_cli
    command cmdTest,.cli_test
    command cmdWatch,.watch_cli
    command cmdDemo,.play_cli
    command cmdJson,.json_live
    command cmdReplayJson,.json_demo
.usage:
    output cliHelp
    mov ecx,2
    jmp .exit_cli
.launch:
    call gui_start
.manual:
    output cliHelp
    jmp .success
.cli_test:
    call self_test
    test eax,eax
    jnz .test_failed
    output cliPass
    jmp .success
.test_failed:
    mov r8d,eax
    addr rcx,cliBuf
    addr rdx,cliFail
    cli_print
    mov ecx,1
    jmp .exit_cli
.play_cli:
    addr r15,demo
    output cliDemo
    xor ebx,ebx
.play_loop:
    mov ecx,ebx
    call replay
    addr rax,steps
    mov r8,[rax+rbx*8]
    addr rcx,cliBuf
    addr rdx,cliStep
    cli_print
    call cli_summary
    xor esi,esi
    call cli_table
    inc ebx
    cmp ebx,5
    jb .play_loop
    jmp .success
.scan_cli:
    output cliLive
    call read_live
    call cli_summary
    cmp dword ptr [r15+FAULT],0
    jne .read_error
    xor esi,esi
    call cli_table
    jmp .success
.watch_cli:
    output cliWatch
    xor ebx,ebx
.watch_loop:
    call read_live
    call cli_summary
    cmp dword ptr [r15+FAULT],0
    jne .sleep
    test ebx,ebx
    jnz .updates
    xor esi,esi
    call cli_table
    inc ebx
    jmp .sleep
.updates:
    mov esi,1
    call cli_table
.sleep:
    cmp dword ptr [rip+outError],0
    jne .read_error
    mov ecx,2000
    call Sleep
    jmp .watch_loop
.json_demo:
    addr r15,demo
    mov dword ptr [rip+is_demo],1
    xor ecx,ecx
    call replay
    mov ecx,1
    call replay
    mov ecx,2
    call replay
    jmp .json_report
.json_live:
    call read_live
    cmp dword ptr [r15+FAULT],0
    je .json_report
    mov r8d,[r15+FAULT]
    addr rcx,cliBuf
    addr rdx,cliJsonFail
    cli_print
    jmp .read_error
.json_report:
    call json_snapshot
    jmp .success
.check:
    cmp dword ptr [rip+argCount],3
    jne .bad_mac
    mov rsi,[rsi+16]
    addr rdi,pinInput
    mov ecx,17
.copy_mac:
    lodsw
    test ax,ax
    jz .bad_mac
    cmp ax,127
    ja .bad_mac
    stosb
    dec ecx
    jne .copy_mac
    cmp word ptr [rsi],0
    jne .bad_mac
    mov byte ptr [rdi],0
    call parse_mac
    test eax,eax
    jz .bad_mac
    call read_live
    cmp dword ptr [r15+FAULT],0
    jne .check_unavailable
    cmp dword ptr [r15+LIMITS],0
    jne .check_unavailable
    cmp dword ptr [r15+GATEWAYS],1
    jne .check_unavailable
    xor edi,edi
.get_gateway:
    cmp edi,[r15+ACTIVE]
    jae .check_unavailable
    mov rbx,[r15+VISIBLE+rdi*8]
    inc edi
    cmp byte ptr [rbx+GW],1
    jne .get_gateway
    mov rax,[rip+pinValue]
    mov [rbx+BASE],rax
    mov byte ptr [rbx+PINNED],1
    dec dword ptr [r15+SCANS]        // re-evaluate the same snapshot
    call evaluate
    call cli_summary
    xor esi,esi
    call cli_table
    mov rax,[rbx+BASE]
    cmp [rbx+MAC],rax
    jne .different
    output cliSame
    jmp .success
.different:
    output cliDiff
    mov ecx,4
    jmp .exit_cli
.bad_mac:
    output cliCheckErr
    mov ecx,2
    jmp .exit_cli
.check_unavailable:
    call cli_summary
    output cliNeed
.read_error:
    mov ecx,3
    jmp .exit_cli
.success:
    xor ecx,ecx
    cmp dword ptr [rip+outError],0
    je .exit_cli
    mov ecx,3
.exit_cli:
    call ExitProcess

cli_summary:
    enter_fn
    cmp dword ptr [r15+FAULT],0
    je .stat_ok
    addr rcx,cliBuf
    addr rdx,cliFault
    mov r8d,[r15+FAULT]
    cli_print
    jmp .stat_done
.stat_ok:
    addr rcx,cliBuf
    addr rdx,cliStat
    movzx r8d,word ptr [r15+CLOCK+8]
    movzx r9d,word ptr [r15+CLOCK+10]
    movzx eax,word ptr [r15+CLOCK+12]
    arg 5,rax
    mov eax,[r15+ACTIVE]
    arg 6,rax
    mov eax,[r15+GATEWAYS]
    arg 7,rax
    mov eax,[r15+ALERTS]
    arg 8,rax
    mov eax,[r15+EVENTS]
    arg 9,rax
    cli_print
    cmp dword ptr [r15+LIMITS],0
    je .stat_route
    output cliLimit
.stat_route:
    cmp dword ptr [r15+ROUTE_ERR],0
    je .stat_gateway
    addr rcx,cliBuf
    addr rdx,cliRoute
    mov r8d,[r15+ROUTE_ERR]
    cli_print
    jmp .stat_done
.stat_gateway:
    cmp dword ptr [r15+GATEWAYS],0
    jne .stat_done
    output cliNoGW
.stat_done:
    leave_fn

// ESI=0 all snapshot rows, ESI=1 only events from this scan, oldest first.
cli_table:
    enter_fn
    xor edi,edi
    mov r12d,[r15+ACTIVE]
    test esi,esi
    jnz .event_count
    test r12d,r12d
    jnz .headings
    output cliEmpty
    jmp .tab_done
.headings:
    output cliHdr
    jmp .tab_next
.event_count:
    mov r12d,[r15+NEW_EVENTS]
    cmp r12d,HIST
    jbe .tab_next
    mov r12d,HIST
.tab_next:
    cmp edi,r12d
    jae .tab_done
    mov eax,edi
    test esi,esi
    jz .tab_read
    mov eax,r12d
    sub eax,edi
    dec eax
.tab_read:
    call lookup
    mov rbx,rax
    call format_row
    addr rcx,cliBuf
    addr rdx,cliFmt
    addr r8,ifText
    addr r9,ipText
    test esi,esi
    jz .tab_role
    addr rdx,cliEvent
    addr r8,timeText
    addr r9,ipText
.tab_role:
    addr rax,sPeer
    cmp byte ptr [rbx+GW],0
    je .tab_fields
    addr rax,sGateway
.tab_fields:
    arg 5,rax
    addr rax,baseText
    arg 6,rax
    addr rax,macText
    arg 7,rax
    addr rax,labels
    movzx edx,byte ptr [rbx+STATE]
    mov rax,[rax+rdx*8]
    arg 8,rax
    addr rax,ifText
    arg 9,rax
    addr rdx,cliFmt
    test esi,esi
    jz .tab_print
    addr rdx,cliEvent
.tab_print:
    cli_print
    inc edi
    jmp .tab_next
.tab_done:
    leave_fn

// Every field is either numeric or drawn from a fixed ASCII vocabulary.
json_snapshot:
    enter_fn
    addr rcx,cliBuf
    addr rdx,cliJson
    addr r8,sLive
    cmp dword ptr [rip+is_demo],0
    je .json_clock
    addr r8,sDemo
.json_clock:
    movzx r9d,word ptr [r15+CLOCK]
    movzx eax,word ptr [r15+CLOCK+2]
    arg 5,rax
    movzx eax,word ptr [r15+CLOCK+6]
    arg 6,rax
    movzx eax,word ptr [r15+CLOCK+8]
    arg 7,rax
    movzx eax,word ptr [r15+CLOCK+10]
    arg 8,rax
    movzx eax,word ptr [r15+CLOCK+12]
    arg 9,rax
    mov eax,[r15+ACTIVE]
    arg 10,rax
    mov eax,[r15+GATEWAYS]
    arg 11,rax
    mov eax,[r15+ALERTS]
    arg 12,rax
    mov eax,[r15+ROUTE_ERR]
    arg 13,rax
    mov eax,[r15+LIMITS]
    arg 14,rax
    cli_print
    xor esi,esi
    xor edi,edi
.json_next:
    cmp edi,[r15+ACTIVE]
    jae .json_end
    test edi,edi
    jz .json_item
    output cliComma
.json_item:
    mov eax,edi
    call lookup
    mov rbx,rax
    call format_row
    addr rcx,cliBuf
    addr rdx,cliJsonRow
    addr r8,ifText
    addr r9,ipText
    addr rax,sPeer
    cmp byte ptr [rbx+GW],0
    je .json_fields
    addr rax,sGateway
.json_fields:
    arg 5,rax
    addr rax,baseText
    arg 6,rax
    addr rax,macText
    arg 7,rax
    movzx r10d,byte ptr [rbx+STATE]
    addr rax,labels
    mov rax,[rax+r10*8]
    arg 8,rax
    movzx eax,byte ptr [rbx+SHARED]
    arg 9,rax
    cli_print
    inc edi
    jmp .json_next
.json_end:
    output cliJsonEnd
    leave_fn

// ===== 08   Dashboard and drawing primitives =========================

// GDI dashboard. All coordinates are logical pixels at 1040 x 640.
// COLORREF values are BGR. Buffered drawing avoids a flash on timer ticks.
.equ WIDTH, 1040
.equ HEIGHT,640
.equ NAVY, 0
.equ NAV2, 1
.equ MINT, 2
.equ PAPER, 3
.equ PANEL, 4
.equ INK, 5
.equ MUTED, 6
.equ LINE, 7
.equ FAINT, 8
.equ TEAL, 9
.equ GREEN, 10
.equ ICE, 11
.equ AMBER, 12
.equ GOLD, 13
.equ RED, 14
.equ ROSE, 15
.equ BLUE, 16
.equ SKY, 17
.equ SUBT, 18
.equ WHITE, 19
.equ PRIMARY, 20
.equ HOVER, 21
.equ EDGE, 22
.equ CHIP, 23
.equ ZEBRA, 24
.equ MIST, 25
.equ NORMAL,0
.equ BOLD,  8
.equ SMALL, 16
.equ LARGE, 24
.equ MONO,  32
.equ BRAND, 40
.equ METRIC,48
.equ PER_PAGE,6
.section .rdata,"dr"
// Colors are resolved before calling GDI. A single paint uses one theme.
.balign 4
dayPalette:
    .long 0x371d10,0x583724,0xd5ed75,0xfaf3ef,0xffffff,0x3c2210,0x745b47,0xefe3da,0xfcf6f2,0x515e05,0x576900,0xeef7dd,0x004390,0xcef0ff,0x381ab0,0xebe5ff,0xd44e24,0xffede5,0xf3d5c3,0xffffff,0xd95627,0xfff3ea,0xf1e1d7,0xfcf7f4,0xfefaf8,0xf4d0ba
nightPalette:
    .long 0x2a150c,0x583724,0xd5ed75,0x21110a,0x351f13,0xfff8f4,0xe3c9b7,0x5d402d,0x4b2f1e,0xd0ed64,0xcbf072,0x3b3f10,0x8cd4ff,0x1e3347,0xa091ff,0x352250,0xffbe9f,0x6c3d26,0xf3d5c3,0xffffff,0xe45e31,0x603c24,0x5a3b28,0x4d311f,0x3f2617,0x906c53
themeDark: .asciz "Dark mode"
themeLight: .asciz "Light mode"
fontName: .asciz "Segoe UI"
monoName: .asciz "Consolas"
brand: .asciz "NetWatch"
tag: .asciz "ASM"
subtitle: .asciz "ARP / MITM monitor     v3.0"
liveTab: .asciz "Live monitor"
demoTab: .asciz "Guided demo"
helpTab: .asciz "?"
liveHeading: .asciz "LIVE   /   IPv4 NEIGHBOR CACHE"
pauseHeading: .asciz "PAUSED   /   LAST LIVE SNAPSHOT"
demoHeading: .asciz "DEMO   /   SIMULATED DATA"
sFine: .asciz "No changes detected"
sNone: .asciz "Waiting for ARP entries"
sWarn: .asciz "Review flagged entries"
sCritical: .asciz "Possible ARP spoofing"
sBad: .asciz "ARP snapshot unavailable"
sGwMiss: .asciz "Gateway not observed"
sPartial: .asciz "Limited coverage"
dFine: .asciz "First-seen baseline. Verify the gateway MAC with your admin."
dNone: .asciz "Use the network normally to populate the local IPv4 cache."
dWarn: .asciz "Check for DHCP changes, proxy ARP or replaced hardware."
dCritical: .asciz "Gateway MAC changed. Confirm the new MAC with your admin."
dBad: .asciz "Windows error %u. Showing the last available snapshot."
dMiss: .asciz "No default next hop in the cache. Peer checks still apply."
dLimit: .asciz "Baseline limit reached. Some observations were skipped."
dRoute: .asciz "Routing table error %u. Gateway classification is unavailable."
mActive: .asciz "ENTRIES"
mGws: .asciz "GATEWAYS"
mAlerts: .asciz "FLAGGED"
trendLabel: .asciz "LAST 32 SCANS"
tabNow: .asciz "ARP table"
tabLog: .asciz "Event history"
tabSave: .asciz "Export CSV"
colIP: .asciz "IPv4 ADDRESS"
colRole: .asciz "ROLE"
colTime: .asciz "LOCAL TIME"
colIf: .asciz "IF ID"
colBase: .asciz "BASELINE MAC"
colMac: .asciz "OBSERVED MAC"
colState: .asciz "STATUS"
colEvent: .asciz "EVENT"
noLog: .asciz "No events yet. Changes and recoveries will appear here."
noRows: .asciz "No eligible IPv4 neighbors in this snapshot."
prevLabel: .asciz "<"
nextLabel: .asciz ">"
pageFmt: .asciz "%u / %u"
scansFmt: .asciz "Rows %u    /    Scans %u    /    Last scan %02u:%02u:%02u    /    Select a row for evidence"
logFmt: .asciz "Events %u    /    Newest first    /    Retains the latest 512 events"
startLabel: .asciz "Resume live"
pauseLabel: .asciz "Pause live"
resetLabel: .asciz "Reset baseline"
restartLabel: .asciz "Restart"
advanceLabel: .asciz "Next step  >"
againLabel: .asciz "Replay"
bottomLive: .asciz "Automatic refresh every 2 seconds"
bottomPaused: .asciz "Monitoring paused"
bottomNote: .asciz "Click a row for details.     T   Theme      F1   Help      F9   Self-test"
bottomDemo: .asciz "Click a row for details. Demo uses simulated data and suspends live sampling."
stepOne: .asciz "1 / 5     Learn the first MAC for each IPv4 address"
stepTwo: .asciz "2 / 5     The gateway moves to an unfamiliar MAC"
stepThree: .asciz "3 / 5     The gateway now shares a peer's MAC"
stepFour: .asciz "4 / 5     The gateway recovers, but a peer changes"
stepFive: .asciz "5 / 5     All mappings recovered. Open Event history."
.p2align 3
steps: .quad stepOne,stepTwo,stepThree,stepFour,stepFive
stateColor: .long GREEN,AMBER,AMBER,RED,TEAL,BLUE
stateBg: .long ICE,GOLD,GOLD,ROSE,ICE,SKY
// Bounding boxes are shared by rendering, mouse hit tests and keyboard focus.
hitboxes:
    .long 703,17,126,38
    .long 832,17,132,38
    .long 977,17,38,38
    .long 40,222,104,34
    .long 150,222,135,34
    .long 874,222,126,34
    .long 832,507,36,28
    .long 964,507,36,28
    .long 856,570,158,46
    .long 692,570,152,46
    .long 705,222,155,34
    .long 568,17,116,38
.bss
.p2align 3
palette: .quad 0
hotRow: .long 0
tracking: .long 0
trackRec: .zero 24
fonts: .zero 56
canvas: .quad 0
rect: .zero 16
total: .long 0
pages: .long 0
focusID: .long 0
hotID: .long 0
.text

.macro font slot, size, weight, name
    imul ecx,[rip+textScale],\size
    add ecx,512
    shr ecx,10
    neg ecx
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    arg 5, \weight
    arg 6, 0
    arg 7, 0
    arg 8, 0
    arg 9, 1
    arg 10, 0
    arg 11, 0
    arg 12, 5
    arg 13, 0
    addr rax, \name
    arg 14, rax
    call CreateFontA
    mov [rip+fonts+\slot], rax
.endm
make_fonts:
    enter_fn
    font NORMAL,15,400,fontName
    font BOLD,15,600,fontName
    font SMALL,13,600,fontName
    font LARGE,26,700,fontName
    font MONO,17,400,monoName
    font BRAND,24,700,fontName
    font METRIC,32,700,fontName
    leave_fn

// R14D is a row offset. The drawing macros preserve all nonvolatiles.
.macro box x, y, w, h, color, radius=0
    mov ecx, \x
    lea edx, [r14+\y]
    mov r8d, \w
    mov r9d, \h
    arg 5, \color
    arg 6, \radius
    call draw_box
.endm
// Snap both edges independently to the nearest physical pixel.
// Use the same mapping for every text rectangle and background primitive.
.macro physical reg,extent,logical
    mov eax,\reg
    imul eax,dword ptr [rip+\extent]
    add eax,(\logical/2)
    xor edx,edx
    mov ecx,\logical
    div ecx
    mov \reg,eax
.endm
draw_box:
    enter_fn
    mov ebx, ecx
    mov esi, edx
    lea edi, [rcx+r8]
    lea r12d, [rdx+r9]
    physical ebx,viewW,WIDTH
    physical edi,viewW,WIDTH
    physical esi,viewH,HEIGHT
    physical r12d,viewH,HEIGHT
    cmp edi,ebx
    ja .box_w
    lea edi,[rbx+1]
.box_w:
    cmp r12d,esi
    ja .box_h
    lea r12d,[rsi+1]
.box_h:
    mov rcx, [rip+canvas]
    mov edx, [rsp+256]
    mov rax,[rip+palette]
    mov edx,[rax+rdx*4]
    call SetDCBrushColor
    mov rcx, [rip+canvas]
    mov edx, ebx
    mov r8d, esi
    mov r9d, edi
    arg 5, r12
    mov eax, [rsp+264]
    imul eax,[rip+textScale]
    add eax,512
    shr eax,10
    test eax, eax
    jz .square
    arg 6, rax
    arg 7, rax
    call RoundRect
    jmp .box_end
.square:
    call Rectangle
.box_end:
    leave_fn

.macro txt x,y,w,h,str,slot=BOLD,color=INK,align=0
    mov dword ptr [rip+rect], \x
    lea eax, [r14+\y]
    mov [rip+rect+4], eax
    mov dword ptr [rip+rect+8], \x+\w
    add eax, \h
    mov [rip+rect+12], eax
    .ifc \str,ptrstr
        mov rcx, r13
    .else
        addr rcx, \str
    .endif
    mov rdx, [rip+fonts+\slot]
    mov r8d, \color
    mov r9d, 0x8824+\align
    call draw_text
.endm
draw_text:
    enter_fn
    mov rbx, rcx
    mov esi, r8d
    mov edi, r9d
    mov rcx, [rip+canvas]
    call SelectObject
    mov rcx, [rip+canvas]
    mov rax,[rip+palette]
    mov edx,[rax+rsi*4]
    call SetTextColor
    mov r8d,[rip+rect]
    physical r8d,viewW,WIDTH
    mov [rip+rect],r8d
    mov r8d,[rip+rect+8]
    physical r8d,viewW,WIDTH
    mov [rip+rect+8],r8d
    mov r8d,[rip+rect+4]
    physical r8d,viewH,HEIGHT
    mov [rip+rect+4],r8d
    mov r8d,[rip+rect+12]
    physical r8d,viewH,HEIGHT
    mov [rip+rect+12],r8d
    mov rcx, [rip+canvas]
    mov rdx, rbx
    mov r8d, -1
    addr r9, rect
    arg 5, rdi
    call DrawTextA
    leave_fn

.macro number x, field, color
    addr rcx, tmpText
    addr rdx, fmtDec
    mov r8d, [r15+\field]
    call wsprintfA
    txt \x,121,123,46,tmpText,METRIC,\color,1
.endm

calculate_pages:
    mov eax, [r15+ACTIVE]
    cmp dword ptr [rip+log_view], 0
    je .count_ok
    mov eax, [r15+EVENTS]
.count_ok:
    mov [rip+total], eax
    add eax, PER_PAGE-1
    xor edx, edx
    mov ecx, PER_PAGE
    div ecx
    test eax, eax
    jnz .pages_ok
    inc eax
.pages_ok:
    mov [rip+pages], eax
    cmp [rip+page], eax
    jb .valid_page
    dec eax
    mov [rip+page], eax
.valid_page:
    ret

dashboard:
    enter_fn
    addr rax,dayPalette
    cmp dword ptr [rip+night],0
    je .palette_ready
    addr rax,nightPalette
.palette_ready:
    mov [rip+palette],rax
    xor r14d, r14d
    mov rcx, [rip+canvas]
    mov edx, 1
    call SetBkMode
    mov ecx, 18                      // DC_BRUSH
    call GetStockObject
    mov rdx, rax
    mov rcx, [rip+canvas]
    call SelectObject
    mov ecx, 8                       // NULL_PEN
    call GetStockObject
    mov rdx, rax
    mov rcx, [rip+canvas]
    call SelectObject
    box 0,0,1040,640,PAPER
    box 0,0,1040,72,NAVY
    box 26,15,42,42,MINT,14
    box 35,31,5,11,NAVY,4
    box 43,23,5,27,NAVY,4
    box 51,28,5,17,NAVY,4
    box 59,33,3,7,NAVY,2
    txt 81,12,117,46,brand,BRAND,WHITE
    txt 201,17,43,38,tag,BOLD,MINT
    box 253,23,1,26,NAV2
    txt 273,15,286,42,subtitle,NORMAL,SUBT
    box 568,17,116,38,NAV2,12
    addr r13,themeDark
    cmp dword ptr [rip+night],0
    je .theme_label
    addr r13,themeLight
.theme_label:
    txt 568,17,116,38,ptrstr,BOLD,WHITE,1
    box 700,14,267,44,NAV2,16
    cmp dword ptr [rip+is_demo],0
    jne .demo_top
    box 703,17,126,38,MINT,12
    txt 703,17,126,38,liveTab,BOLD,NAVY,1
    txt 832,17,132,38,demoTab,BOLD,WHITE,1
    jmp .top_done
.demo_top:
    box 832,17,132,38,MINT,12
    txt 703,17,126,38,liveTab,BOLD,WHITE,1
    txt 832,17,132,38,demoTab,BOLD,NAVY,1
.top_done:
    box 977,17,38,38,NAV2,14
    txt 977,17,38,38,helpTab,BOLD,WHITE,1
    // Summary cards. Separate the health statement from the three counts.
    box 26,90,599,108,EDGE,22
    box 27,91,597,106,PANEL,21
    box 638,90,113,108,EDGE,22
    box 639,91,111,106,PANEL,21
    box 763,90,113,108,EDGE,22
    box 764,91,111,106,PANEL,21
    box 888,90,126,108,EDGE,22
    box 889,91,124,106,PANEL,21
    box 676,177,37,4,BLUE,4
    box 801,177,37,4,TEAL,4
    txt 633,105,123,21,mActive,SMALL,MUTED,1
    txt 758,105,123,21,mGws,SMALL,MUTED,1
    txt 889,105,123,21,mAlerts,SMALL,MUTED,1
    number 633,ACTIVE,INK
    number 758,GATEWAYS,INK
    mov ebx, GREEN
    cmp dword ptr [r15+ALERTS], 0
    je .no_flags
    mov ebx, RED
.no_flags:
    mov eax,ebx
    box 932,177,37,4,rax,4
    number 889,ALERTS,ebx
    addr r13, liveHeading
    cmp dword ptr [rip+paused], 0
    je .live_header
    addr r13, pauseHeading
.live_header:
    cmp dword ptr [rip+is_demo], 0
    je .heading_ready
    addr r13, demoHeading
.heading_ready:
    txt 50,100,555,22,ptrstr,SMALL,MUTED
    mov ebx, AMBER
    cmp dword ptr [r15+FAULT], 0
    je .read_ok
    addr rdi, sBad
    addr rdx, dBad
    mov r8d, [r15+FAULT]
    jmp .show_err
.read_ok:
    cmp dword ptr [r15+ALERTS],0
    je .coverage
    addr rdi, sWarn
    addr rsi, dWarn
    mov rax, [r15+ORDERED]
    cmp byte ptr [rax+STATE], HIGH
    jne .status_done
    mov ebx, RED
    addr rdi, sCritical
    addr rsi, dCritical
    jmp .status_done
.coverage:
    addr rdi, sPartial
    addr rsi, dLimit
    cmp dword ptr [r15+LIMITS], 0
    jne .status_done
    cmp dword ptr [r15+ROUTE_ERR],0
    je .route_ok
    addr rdx, dRoute
    mov r8d, [r15+ROUTE_ERR]
.show_err:
    addr rcx, tmpText
    call wsprintfA
    addr rsi, tmpText
    jmp .status_done
.route_ok:
    addr rdi, sNone
    addr rsi, dNone
    cmp dword ptr [r15+ACTIVE],0
    je .status_done
    addr rdi, sGwMiss
    addr rsi, dMiss
    cmp dword ptr [r15+GATEWAYS],0
    je .status_done
    addr rdi, sFine
    addr rsi, dFine
    mov ebx, GREEN
    mov rax, [r15+ORDERED]
    cmp byte ptr [rax+PINNED],0
    je .status_done
    addr rsi, pinInfo
.status_done:
    mov eax, ebx
    box 35,109,5,70,rax,5
    mov r13, rdi
    txt 50,120,562,38,ptrstr,LARGE,ebx
    mov r13, rsi
    txt 50,158,569,26,ptrstr,NORMAL,MUTED

    call calculate_pages
    box 26,212,988,334,EDGE,22
    box 27,213,986,332,PANEL,21
    txt 316,222,132,34,trendLabel,SMALL,MUTED
    call trend_chart
    cmp dword ptr [rip+log_view], 0
    jne .log_tab
    box 40,222,104,34,SKY,12
    txt 40,222,104,34,tabNow,BOLD,BLUE,1
    txt 150,222,135,34,tabLog,BOLD,MUTED,1
    jmp .show_cols
.log_tab:
    box 150,222,135,34,SKY,12
    txt 40,222,104,34,tabNow,BOLD,MUTED,1
    txt 150,222,135,34,tabLog,BOLD,BLUE,1
.show_cols:
    cmp dword ptr [rip+is_demo],0
    jne .omit_pin
    box 705,222,155,34,EDGE,12
    box 706,223,153,32,CHIP,11
    txt 705,222,155,34,pinBtn,BOLD,INK,1
.omit_pin:
    box 874,222,126,34,PRIMARY,12
    txt 874,222,126,34,tabSave,BOLD,WHITE,1
    box 27,265,986,32,FAINT
    txt 48,265,140,32,colIP,SMALL,MUTED
    txt 199,265,77,32,colIf,SMALL,MUTED
    txt 380,265,173,32,colBase,SMALL,MUTED
    txt 591,265,173,32,colMac,SMALL,MUTED
    mov esi, [rip+log_view]
    test esi, esi
    jnz .log_headers
    txt 275,265,98,32,colRole,SMALL,MUTED
    txt 802,265,178,32,colState,SMALL,MUTED,1
    addr r13, noRows
    jmp .data
.log_headers:
    txt 275,265,98,32,colTime,SMALL,MUTED
    txt 802,265,178,32,colEvent,SMALL,MUTED,1
    addr r13, noLog
.data:
    cmp dword ptr [rip+total], 0
    jne .not_empty
    txt 46,370,947,46,ptrstr,NORMAL,MUTED,1
    jmp .table_bottom
.not_empty:
    imul r12d, [rip+page], PER_PAGE
.data_loop:
    cmp r12d, [rip+total]
    jae .table_bottom
    cmp r14d, PER_PAGE*34
    jae .table_bottom
    mov eax, r12d
    call lookup
    mov rbx, rax
    call format_row
    // Highlight the row under the pointer and keep a colored severity key.
    mov eax,r14d
    xor edx,edx
    mov ecx,34
    div ecx
    inc eax
    cmp eax,[rip+hotRow]
    je .highlight_row
    test eax,1
    jnz .severity_strip
    box 27,297,986,34,ZEBRA
    jmp .severity_strip
.highlight_row:
    box 27,297,986,34,HOVER
.severity_strip:
    movzx ecx,byte ptr [rbx+STATE]
    test ecx,ecx
    jz .no_strip
    addr rax,stateColor
    mov eax,[rax+rcx*4]
    box 32,302,4,23,rax,3
.no_strip:
    box 44,330,952,1,LINE
    txt 48,297,145,33,ipText,MONO
    txt 199,297,73,33,ifText,MONO,MUTED
    test esi, esi
    jne .data_time
    cmp byte ptr [rbx+GW],0
    je .peer
    addr r13, sGateway
    cmp byte ptr [rbx+PINNED], 0
    je .plain_gateway
    addr r13, pinRole
.plain_gateway:
    txt 275,297,100,33,ptrstr,BOLD,BLUE
    jmp .data_base
.peer:
    txt 275,297,100,33,sPeer,NORMAL,MUTED
    jmp .data_base
.data_time:
    txt 275,297,100,33,timeText,MONO,MUTED
.data_base:
    txt 380,297,205,33,baseText,MONO,MUTED
    movzx edi, byte ptr [rbx+STATE]
    addr rax, stateColor
    mov r13d, [rax+rdi*4]
    test edi, edi
    jnz .flag_mac
    mov r13d, INK
.flag_mac:
    txt 591,297,205,33,macText,MONO,r13d
    addr rax, stateBg
    mov eax, [rax+rdi*4]
    box 802,301,178,25,rax,18
    addr rax, labels
    mov r13, [rax+rdi*8]
    addr rax, stateColor
    mov edi, [rax+rdi*4]
    txt 802,301,178,25,ptrstr,BOLD,edi,1
    add r14d, 34
    inc r12d
    jmp .data_loop
.table_bottom:
    xor r14d, r14d
    box 45,500,950,1,LINE
    addr rcx, tmpText
    addr rdx, logFmt
    mov r8d, [rip+total]
    test esi, esi
    jnz .fmt_footer
    addr rdx, scansFmt
    mov r9d, [r15+SCANS]
    movzx eax, word ptr [r15+CLOCK+8]
    arg 5, rax
    movzx eax, word ptr [r15+CLOCK+10]
    arg 6, rax
    movzx eax, word ptr [r15+CLOCK+12]
    arg 7, rax
.fmt_footer:
    call wsprintfA
    txt 48,502,760,37,tmpText,NORMAL,MUTED
    addr rcx, tmpText
    addr rdx, pageFmt
    mov r8d, [rip+page]
    inc r8d
    mov r9d, [rip+pages]
    call wsprintfA
    txt 869,507,94,28,tmpText,BOLD,MUTED,1
    box 832,507,36,28,SKY,10
    box 964,507,36,28,SKY,10
    txt 832,507,36,28,prevLabel,BOLD,BLUE,1
    txt 964,507,36,28,nextLabel,BOLD,BLUE,1
    box 692,570,152,46,EDGE,16
    box 693,571,150,44,PANEL,15
    box 856,570,158,46,PRIMARY,16
    cmp dword ptr [rip+is_demo],0
    jne .demo_footer
    txt 692,570,152,46,resetLabel,BOLD,INK,1
    txt 28,592,660,26,bottomNote,NORMAL,MUTED
    cmp dword ptr [rip+paused],0
    jne .paused_footer
    box 27,573,11,11,GREEN,11
    txt 47,565,635,28,bottomLive
    txt 856,570,158,46,pauseLabel,BOLD,WHITE,1
    jmp .focused
.paused_footer:
    box 27,573,11,11,AMBER,11
    txt 47,565,635,28,bottomPaused,BOLD,AMBER
    txt 856,570,158,46,startLabel,BOLD,WHITE,1
    jmp .focused
.demo_footer:
    addr rax, steps
    mov ecx, [rip+step]
    mov r13, [rax+rcx*8]
    txt 28,565,660,28,ptrstr,BOLD,BLUE
    txt 28,592,660,26,bottomDemo,NORMAL,MUTED
    txt 692,570,152,46,restartLabel,BOLD,INK,1
    addr r13, advanceLabel
    cmp dword ptr [rip+step],4
    jne .step_label
    addr r13, againLabel
.step_label:
    txt 856,570,158,46,ptrstr,BOLD,WHITE,1
.focused:
    mov eax, [rip+focusID]
    test eax, eax
    jnz .outline
    mov eax, [rip+hotID]
    test eax, eax
    jz .draw_done
.outline:
    dec eax
    shl eax, 4
    addr rbx, hitboxes
    add rbx, rax
    mov ecx, [rbx]
    mov edx, [rbx+4]
    add edx, [rbx+12]
    mov r8d, [rbx+8]
    mov r9d, 3
    arg 5, BLUE
    arg 6, 0
    call draw_box
.draw_done:
    leave_fn

// ===== 09   Row inspection ===========================================

// Build an evidence card from the exact row clicked, including historical rows.
// Never borrow evidence from a different scan for a historical event.
.section .rdata,"dr"
inspectTitle: .asciz "NetWatch-ASM  |  Evidence inspector"
detailFmt:
.ascii "%s    /    %s    /    %s %s\r\n\r\n"
.ascii "%s     %s     (interface %s)\r\n"
.ascii "Baseline       %s\r\nObserved    %s\r\n"
.ascii "Shared on this interface     %s\r\n\r\n"
.asciz "%s\r\n\r\n%s"
dYes: .asciz "Yes"
dNo: .asciz "No"
whyMatch: .asciz "This address matches the current baseline and no other eligible row shares its MAC."
whyAlias: .asciz "A second IP on the same adapter had the same MAC. Legitimate proxy ARP can cause this."
whyChanged: .asciz "The IPv4 address was previously associated with another MAC. DHCP reuse or a device replacement can cause this."
whyHigh: .asciz "A default gateway differs from the expected MAC. This could redirect traffic. Interception is unconfirmed."
whyClear: .asciz "This mapping returned to an unflagged state. Earlier events are still retained."
whyPin: .asciz "An operator supplied an independent reference for this interface and IP pair."
nextGw: .asciz "Compare against a trusted LAN-side router record. Export the evidence before resetting."
nextHost: .asciz "Check the IP assignment and hardware inventory for this adapter with the network administrator."
nextDemo: .asciz "Simulated data. Use Next step to continue and Event history to compare earlier observations."
.p2align 3
whyList: .quad whyMatch,whyAlias,whyChanged,whyHigh,whyClear,whyPin
.bss
evidence: .zero 1024
.text
inspect_row:
    enter_fn
    mov esi,[rip+log_view]
    call lookup
    mov rbx,rax
    call format_row
    addr rcx,evidence
    addr rdx,detailFmt
    addr r8,sLive
    cmp dword ptr [rip+is_demo],0
    je .inspect_mode
    addr r8,sDemo
.inspect_mode:
    movzx edi,byte ptr [rbx+STATE]
    addr rax,labels
    mov r9,[rax+rdi*8]
    addr rax,dateText
    arg 5,rax
    addr rax,timeText
    arg 6,rax
    addr rax,sPeer
    addr r12,nextHost
    cmp byte ptr [rbx+GW],0
    je .inspect_role
    addr rax,sGateway
    addr r12,nextGw
.inspect_role:
    arg 7,rax
    addr rax,ipText
    arg 8,rax
    addr rax,ifText
    arg 9,rax
    addr rax,baseText
    arg 10,rax
    addr rax,macText
    arg 11,rax
    addr rax,dNo
    cmp byte ptr [rbx+SHARED],0
    je .inspect_share
    addr rax,dYes
.inspect_share:
    arg 12,rax
    addr rax,whyList
    mov rax,[rax+rdi*8]
    arg 13,rax
    cmp dword ptr [rip+is_demo],0
    je .inspect_live
    addr r12,nextDemo
.inspect_live:
    arg 14,r12
    call wsprintfA
    mov rcx,[rip+hwnd]
    addr rdx,evidence
    addr r8,inspectTitle
    mov r9d,64
    call MessageBoxA
    leave_fn

// Chronological activity strip. Low ticks mark real zeroes. Empty slots stay faint.
trend_chart:
    enter_fn
    mov edi,[r15+SCANS]
    mov esi,32
    cmp edi,esi
    cmova edi,esi
    sub esi,edi
    xor ebx,ebx
.bar:
    mov r9d,3
    mov r12d,MIST
    cmp ebx,esi
    jb .draw_bar
    mov eax,[r15+SCANS]
    add eax,ebx
    and eax,31
    movzx ecx,byte ptr [r15+TREND+rax]
    mov r12d,GREEN
    test ecx,ecx
    jz .draw_bar
    mov r12d,AMBER
    cmp ecx,2
    jb .bar_height
    mov r12d,RED
.bar_height:
    mov eax,4
    cmp ecx,eax
    cmova ecx,eax
    lea r9d,[rcx+rcx*4+4]
.draw_bar:
    imul ecx,ebx,7
    add ecx,453
    mov edx,251
    sub edx,r9d
    mov r8d,5
    arg 5,r12
    arg 6,3
    call draw_box
    inc ebx
    cmp ebx,32
    jb .bar
    leave_fn

// ===== 10   Window, keyboard and mouse dispatch ======================

.equ STYLE, 0xcf0000                  // WS_OVERLAPPEDWINDOW, including resize + maximize
.section .rdata,"dr"
className: .asciz "NetWatchASMWindow"
title: .asciz "NetWatch-ASM  |  ARP Spoofing and MITM Detection"
fatal: .asciz "Unable to initialize the dashboard or its refresh timer."
helpText:
.ascii "NetWatch-ASM   /   Operator guide\r\n\r\n"
.ascii "Live mode reads the local Windows IPv4 neighbor and route tables every two seconds. "
.ascii "The first MAC seen for each adapter and IPv4 address becomes its session baseline.\r\n\r\n"
.ascii "A changed gateway deserves priority. A shared MAC can also occur with proxy ARP. "
.ascii "Verify changes using independent network records. A warning alone cannot establish interception.\r\n\r\n"
.ascii "Guided demo uses synthetic data and suspends live sampling. Switching back preserves the live baseline. "
.ascii "Export before a reset or exit to keep the current session.\r\n\r\n"
.ascii "Click any row to inspect evidence. Bars show flagged counts, capped at four.\r\nL / D     Live or guided demo\r\n1 / 2     ARP table or event history\r\n"
.ascii "Space   Pause, resume or advance the demo\r\nLeft / Right   Change page\r\n"
.ascii "V   Verify gateway       E   Export CSV       R   Reset or restart\r\nT   Light / dark theme     Maximize for larger text\r\nTab then Enter   Select and activate a control\r\n"
.asciz "F1   Help        F9   Detector self-test"
confirmText:
.ascii "Reset the live baseline and clear its history?\r\n\r\n"
.ascii "Export first if you need these records. Only continue after independently verifying "
.asciz "the network. A fresh baseline can accept a spoofed mapping."
passMsg: .asciz "8 of 8 detector checks passed.\r\n\r\nThe self-test used synthetic data. It did not check your router or network."
failFmt: .asciz "Detector self-test failed at check %u."
.bss
.p2align 3
hwnd: .quad 0
instance: .quad 0
wc: .zero 80
msg: .zero 48
ps: .zero 80
work: .zero 16
workW: .long 0
workH: .long 0
viewW: .long 0
viewH: .long 0
busy: .long 0
windowDpi: .long 0
textScale: .long 0
night: .long 0
borderW: .long 0
borderH: .long 0
clientArea: .zero 16
.text
gui_start:
    enter_fn
    // Request per-monitor V2 before registering the first window. The thread
    // call also covers a host that set process awareness before entry.
    mov rcx, -4
    call SetProcessDpiAwarenessContext
    test eax,eax
    jnz .dpi_ready
    mov rcx, -4
    call SetThreadDpiAwarenessContext
.dpi_ready:
    call GetDpiForSystem
    mov [rip+windowDpi],eax
    xor ecx, ecx
    call GetModuleHandleA
    mov [rip+instance], rax
    addr rbx, wc
    mov dword ptr [rbx], 80
    addr rcx, window_proc
    mov [rbx+8], rcx
    mov [rbx+24], rax
    xor ecx, ecx
    mov edx, 32512
    call LoadCursorA
    mov [rbx+40], rax
    xor ecx,ecx
    mov edx,32512
    call LoadIconA
    mov [rbx+32], rax
    addr rax, className
    mov [rbx+64], rax
    mov rcx, rbx
    call RegisterClassExA
    test ax, ax
    jz startup_failure
    // Fit to the desktop work area even on displays with a large scale factor.
    mov ecx, 48
    xor edx, edx
    addr r8, work
    xor r9d, r9d
    call SystemParametersInfoA
    test eax, eax
    jnz .got_area
    mov dword ptr [rip+work+8], 1100
    mov dword ptr [rip+work+12], 720
.got_area:
    mov eax, [rip+work+8]
    sub eax, [rip+work]
    mov [rip+workW], eax
    mov ecx, [rip+work+12]
    sub ecx, [rip+work+4]
    mov [rip+workH], ecx
    // rect starts at zero. Measure the frame at this monitor's DPI before
    // choosing the largest client area that fits the available work area.
    addr rcx,rect
    mov edx,STYLE
    xor r8d,r8d
    xor r9d,r9d
    mov eax,[rip+windowDpi]
    arg 5,rax
    call AdjustWindowRectExForDpi
    mov eax,[rip+rect+8]
    sub eax,[rip+rect]
    mov [rip+borderW],eax
    mov eax,[rip+rect+12]
    sub eax,[rip+rect+4]
    mov [rip+borderH],eax
    imul eax,[rip+windowDpi],WIDTH
    xor edx,edx
    mov ecx,96
    div ecx
    mov ebx,eax
    mov eax,[rip+workW]
    sub eax,[rip+borderW]
    sub eax,20
    cmp ebx,eax
    cmovg ebx,eax
    mov eax,[rip+workH]
    sub eax,[rip+borderH]
    sub eax,16
    imul eax,eax,WIDTH
    xor edx,edx
    mov ecx,HEIGHT
    div ecx
    cmp ebx,eax
    cmovg ebx,eax
    imul eax,ebx,HEIGHT
    xor edx,edx
    mov ecx,WIDTH
    div ecx
    mov [rip+viewW],ebx
    mov [rip+viewH],eax
    mov r8d,[rip+borderW]
    add r8d,ebx
    mov r9d,[rip+borderH]
    add r9d,eax
    arg 7, r8
    arg 8, r9
    mov eax, [rip+workW]
    sub eax, r8d
    sar eax, 1
    add eax, [rip+work]
    arg 5, rax
    mov eax, [rip+workH]
    sub eax, r9d
    sar eax, 1
    add eax, [rip+work+4]
    arg 6, rax
    arg 9, 0
    arg 10, 0
    mov rax, [rip+instance]
    arg 11, rax
    arg 12, 0
    xor ecx, ecx
    addr rdx, className
    addr r8, title
    mov r9d, STYLE
    call CreateWindowExA
    test rax, rax
    jz startup_failure
    mov [rip+hwnd], rax
    addr r15, live
    call read_live
    mov rcx, [rip+hwnd]
    mov edx, 1
    mov r8d, 2000
    xor r9d, r9d
    call SetTimer
    test rax, rax
    jz startup_failure
    mov rcx, [rip+hwnd]
    mov edx, 5
    call ShowWindow
    mov rcx, [rip+hwnd]
    call UpdateWindow
.message_loop:
    addr rcx, msg
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    call GetMessageA
    test eax, eax
    jle .exit
    addr rcx, msg
    call TranslateMessage
    addr rcx, msg
    call DispatchMessageA
    jmp .message_loop
.exit:
    xor ecx, ecx
    call ExitProcess
startup_failure:
    xor ecx, ecx
    addr rdx, fatal
    addr r8, title
    mov r9d, 16
    call MessageBoxA
    mov ecx, 1
    call ExitProcess

// All sizes below refer to physical client pixels. Font height uses the
// smaller viewport ratio so glyphs keep their proportions in wide layouts.
ensure_fonts:
    enter_fn
    imul eax,[rip+viewW],1024
    mov ecx,WIDTH
    xor edx,edx
    div ecx
    mov ebx,eax
    imul eax,[rip+viewH],1024
    mov ecx,HEIGHT
    xor edx,edx
    div ecx
    cmp eax,ebx
    cmova eax,ebx
    cmp eax,[rip+textScale]
    je .fonts_ok
    mov [rip+textScale],eax
    call free_fonts
    call make_fonts
.fonts_ok:
    leave_fn
free_fonts:
    enter_fn
    xor ebx,ebx
    addr rdi,fonts
.drop_font:
    xor ecx,ecx
    xchg [rdi+rbx*8],rcx
    test rcx,rcx
    jz .drop_next
    call DeleteObject
.drop_next:
    inc ebx
    cmp ebx,7
    jb .drop_font
    leave_fn

paint:
    enter_fn
    mov rcx,[rip+hwnd]
    addr rdx,ps
    call BeginPaint
    mov rbx,rax
    test rax,rax
    jz .end_paint
    mov rcx,[rip+hwnd]
    addr rdx,clientArea
    call GetClientRect
    test eax,eax
    jz .end_paint
    mov eax,[rip+clientArea+8]
    mov edx,[rip+clientArea+12]
    test eax,eax
    jz .end_paint
    test edx,edx
    jz .end_paint
    mov [rip+viewW],eax
    mov [rip+viewH],edx
    call ensure_fonts
    mov rcx,rbx
    call CreateCompatibleDC
    mov [rip+canvas],rax
    test rax,rax
    jz .direct
    mov rcx,rbx
    mov edx,[rip+viewW]
    mov r8d,[rip+viewH]
    call CreateCompatibleBitmap
    mov rsi,rax
    test rax,rax
    jz .discard_dc
    mov rcx,[rip+canvas]
    mov rdx,rsi
    call SelectObject
    mov rdi,rax
    test rdi,rdi
    jz .discard_bitmap
    call dashboard
    // 1:1 transfer only. There is no bitmap resampling at any zoom level.
    mov rcx,rbx
    xor edx,edx
    xor r8d,r8d
    mov r9d,[rip+viewW]
    mov eax,[rip+viewH]
    arg 5,rax
    mov rax,[rip+canvas]
    arg 6,rax
    arg 7,0
    arg 8,0
    arg 9,0xcc0020
    call BitBlt
    mov r12d,eax
    mov rcx,[rip+canvas]
    mov rdx,rdi
    call SelectObject
    mov rcx,rsi
    call DeleteObject
    mov rcx,[rip+canvas]
    call DeleteDC
    test r12d,r12d
    jnz .end_paint
    jmp .direct
.discard_bitmap:
    mov rcx,rsi
    call DeleteObject
.discard_dc:
    mov rcx,[rip+canvas]
    call DeleteDC
.direct:
    mov [rip+canvas],rbx
    call dashboard
.end_paint:
    mov rcx,[rip+hwnd]
    addr rdx,ps
    call EndPaint
    leave_fn

// Convert the mouse position back to dashboard coordinates.
hit_test:
    movzx eax, r9w
    imul eax, eax, WIDTH
    xor edx, edx
    div dword ptr [rip+viewW]
    mov r8d, eax
    mov eax, r9d
    shr eax, 16
    imul eax, eax, HEIGHT
    xor edx, edx
    div dword ptr [rip+viewH]
    mov r9d, eax
    addr rcx, hitboxes
    mov eax, 1
.hit:
    mov edx, r8d
    sub edx, [rcx]
    cmp edx, [rcx+8]
    jae .miss
    mov edx, r9d
    sub edx, [rcx+4]
    cmp edx, [rcx+12]
    jb .hit_end
.miss:
    inc eax
    add rcx, 16
    cmp eax, 10
    jbe .hit
    cmp eax,12
    ja .no_more
    je .hit
    cmp dword ptr [rip+is_demo],0
    je .hit
    inc eax
    add rcx,16
    jmp .hit
.no_more:
    xor eax, eax
.hit_end:
    ret

window_proc:
    enter_fn
    addr r15, live
    cmp dword ptr [rip+is_demo], 0
    je .dispatch
    addr r15, demo
.dispatch:
    cmp edx, 0x02e0                // WM_DPICHANGED
    je .dpi_change
    cmp edx, 5                     // WM_SIZE
    je .sized
    cmp edx, 0x24                  // WM_GETMINMAXINFO
    je .limits
    cmp edx, 2
    je .destroy
    cmp edx, 15
    je .paint_now
    cmp edx, 20
    je .erase
    cmp edx, 0x113
    je .timer
    cmp edx, 0x201
    je .click
    cmp edx,0x2a3                 // WM_MOUSELEAVE
    je .mouse_left
    cmp edx, 0x200
    je .move
    cmp edx, 0x100
    je .key
    call DefWindowProcA
    jmp .return
// Default tracking limits still apply to maximization. Keep the minimum
// small enough to fit a compact laptop screen at high monitor scaling.
.limits:
    mov dword ptr [r9+24],854
    mov dword ptr [r9+28],542
    jmp .handled
.sized:
    cmp r8d,1                      // SIZE_MINIMIZED
    je .handled
    movzx eax,r9w
    shr r9d,16
    test eax,eax
    jz .handled
    test r9d,r9d
    jz .handled
    mov [rip+viewW],eax
    mov [rip+viewH],r9d
    xor edx,edx
    xor r8d,r8d
    call InvalidateRect
    jmp .handled
.dpi_change:
    movzx eax,r8w
    mov [rip+windowDpi],eax
    mov r10,r9
    mov r8d,[r10]
    mov r9d,[r10+4]
    mov eax,[r10+8]
    sub eax,r8d
    arg 5,rax
    mov eax,[r10+12]
    sub eax,r9d
    arg 6,rax
    arg 7,0x14                     // SWP_NOZORDER | SWP_NOACTIVATE
    xor edx,edx
    call SetWindowPos
    jmp .handled
.paint_now:
    call paint
    jmp .handled
.erase:
    mov eax, 1
    jmp .return
.timer:
    cmp dword ptr [rip+busy],0
    jne .handled
    cmp dword ptr [rip+paused],0
    jne .handled
    cmp dword ptr [rip+is_demo],0
    jne .handled
    call read_live
    cmp dword ptr [r15+FAULT],0
    jne .refresh
    cmp dword ptr [r15+NEW_EVENTS],0
    je .refresh
    cmp dword ptr [r15+ALERTS], 0
    je .refresh
    mov rax, [r15+ORDERED]
    cmp byte ptr [rax+STATE], HIGH
    jne .refresh
    mov ecx, 48
    call MessageBeep
    jmp .refresh
.mouse_left:
    mov dword ptr [rip+tracking],0
    mov dword ptr [rip+hotID],0
    mov dword ptr [rip+hotRow],0
    jmp .refresh
.move:
    mov rbx,r9
    cmp dword ptr [rip+tracking],0
    jne .already_tracking
    mov dword ptr [rip+trackRec],24
    mov dword ptr [rip+trackRec+4],2
    mov [rip+trackRec+8],rcx
    addr rcx,trackRec
    call TrackMouseEvent
    mov [rip+tracking],eax
.already_tracking:
    mov r9,rbx
    call hit_test
    mov ebx,eax
    xor esi,esi
    test eax,eax
    jnz .hover_ready
    sub r8d,40
    cmp r8d,960
    jae .hover_ready
    mov eax,r9d
    sub eax,297
    cmp eax,PER_PAGE*34
    jae .hover_ready
    xor edx,edx
    mov ecx,34
    div ecx
    imul edx,[rip+page],PER_PAGE
    add edx,eax
    cmp edx,[rip+total]
    jae .hover_ready
    lea esi,[rax+1]
.hover_ready:
    mov eax,ebx
    or eax,esi
    jz .hover_compare
    xor ecx,ecx
    mov edx,32649                  // IDC_HAND
    call LoadCursorA
    mov rcx,rax
    call SetCursor
.hover_compare:
    cmp ebx,[rip+hotID]
    jne .hover_update
    cmp esi,[rip+hotRow]
    je .handled
.hover_update:
    mov [rip+hotID],ebx
    mov [rip+hotRow],esi
    jmp .refresh
.click:
    call hit_test
    test eax,eax
    jnz .button_click
    // Hit test preserves scaled pointer coordinates in R8D and R9D.
    sub r8d,40
    cmp r8d,960
    jae .handled
    mov eax,r9d
    sub eax,297
    cmp eax,34*PER_PAGE
    jae .handled
    xor edx,edx
    mov ecx,34
    div ecx
    imul edx,[rip+page],PER_PAGE
    add eax,edx
    mov edx,[r15+ACTIVE]
    cmp dword ptr [rip+log_view],0
    je .row_check
    mov edx,[r15+EVENTS]
.row_check:
    cmp eax,edx
    jae .handled
    call inspect_row
    jmp .handled
.button_click:
    mov dword ptr [rip+focusID], 0
    jmp .action
.key:
    test r9d, 0x40000000
    jnz .handled
    cmp r8d, 9
    je .tab
    cmp r8d, 13
    je .enter_action
    cmp r8d, 112
    je .help
    cmp r8d, 120
    je .test
    cmp r8d, 'T'
    je .toggle_theme
    cmp r8d, 'L'
    je .live
    cmp r8d, 'D'
    je .demo
    cmp r8d, '1'
    je .view_now
    cmp r8d, '2'
    je .view_log
    cmp r8d, 'E'
    je .export
    cmp r8d, 'V'
    je .verify
    cmp r8d, 'R'
    je .reset
    cmp r8d, 32
    je .advance_ui
    cmp r8d, 37
    je .back
    cmp r8d, 39
    je .forward
    jmp .handled
.tab:
    inc dword ptr [rip+focusID]
    cmp dword ptr [rip+focusID],11
    jne .tab_end
    mov eax,[rip+is_demo]
    add [rip+focusID],eax
.tab_end:
    cmp dword ptr [rip+focusID],12
    jbe .refresh
    mov dword ptr [rip+focusID], 1
    jmp .refresh
.enter_action:
    mov eax, [rip+focusID]
.action:
    cmp eax, 1
    je .live
    cmp eax, 2
    je .demo
    cmp eax, 3
    je .help
    cmp eax, 4
    je .view_now
    cmp eax, 5
    je .view_log
    cmp eax, 6
    je .export
    cmp eax, 7
    je .back
    cmp eax, 8
    je .forward
    cmp eax, 9
    je .advance_ui
    cmp eax, 10
    je .reset
    cmp eax,12
    je .toggle_theme
    cmp eax,11
    jne .handled
    jmp .verify
.toggle_theme:
    xor dword ptr [rip+night],1
    jmp .refresh
.verify:
    cmp dword ptr [rip+is_demo],0
    jne .handled
    mov dword ptr [rip+busy],1
    call verify_gateway
    mov dword ptr [rip+busy],0
    jmp .view_now
.live:
    mov dword ptr [rip+is_demo],0
    addr r15, live
    cmp dword ptr [rip+paused], 0
    jne .view_now
    call read_live
    jmp .view_now
.demo:
    mov dword ptr [rip+focusID],0
    mov dword ptr [rip+hotID],0
    mov dword ptr [rip+is_demo],1
    addr r15, demo
    cmp dword ptr [r15+SCANS],0
    jne .view_now
.restart:
    call reset_session
    mov dword ptr [rip+step],0
    xor ecx, ecx
    call replay
    jmp .view_now
.view_log:
    mov dword ptr [rip+log_view],1
    jmp .first_page
.view_now:
    mov dword ptr [rip+log_view],0
.first_page:
    mov dword ptr [rip+page],0
    jmp .refresh
.back:
    cmp dword ptr [rip+page],0
    je .handled
    dec dword ptr [rip+page]
    jmp .refresh
.forward:
    inc dword ptr [rip+page]
    call calculate_pages
    jmp .refresh
.advance_ui:
    cmp dword ptr [rip+is_demo],0
    jne .step_demo
    xor dword ptr [rip+paused],1
    jne .refresh
    call read_live
    jmp .refresh
.step_demo:
    cmp dword ptr [rip+step],4
    jae .restart
    inc dword ptr [rip+step]
    mov ecx, [rip+step]
    call replay
    jmp .view_now
.reset:
    cmp dword ptr [rip+is_demo],0
    jne .restart
    mov dword ptr [rip+busy],1
    mov rcx, [rip+hwnd]
    addr rdx, confirmText
    addr r8, title
    mov r9d, 0x134
    call MessageBoxA
    mov dword ptr [rip+busy],0
    cmp eax, 6
    jne .refresh
    call reset_session
    mov dword ptr [rip+paused],0
    call read_live
    jmp .view_now
.export:
    mov dword ptr [rip+busy],1
    call save_csv
    mov dword ptr [rip+busy],0
    jmp .refresh
.test:
    call self_test
    addr rdx, passMsg
    test eax, eax
    jz .dialog
    mov r8d, eax
    addr rcx, tmpText
    addr rdx, failFmt
    call wsprintfA
    addr rdx, tmpText
    jmp .dialog
.help:
    addr rdx, helpText
.dialog:
    mov rcx, [rip+hwnd]
    addr r8, title
    mov r9d, 64
    call MessageBoxA
    jmp .refresh
.refresh:
    mov rcx, [rip+hwnd]
    xor edx, edx
    xor r8d, r8d
    call InvalidateRect
.handled:
    xor eax, eax
.return:
    leave_fn
.destroy:
    mov edx, 1
    call KillTimer
    call free_fonts
    xor ecx, ecx
    call PostQuitMessage
    jmp .handled

// ===== 11   Native dialog layout =====================================

// A standard Windows DLGTEMPLATE with six controls. No resource compiler.
.section .rdata,"dr"
.p2align 2
pinTemplate:
    .long 0x80c808c0,0
    .short 6,0,0,294,146,0,0
    .short 78,101,116,87,97,116,99,104,45,65,83,77,32,32,124,32,32,86,101,114,105,102,121,32,103,97,116,101,119,97,121,0
    .short 10
    .short 83,101,103,111,101,32,85,73,0
    .p2align 2
    .long 0x50000000,0
    .short 12,10,270,15,110,65535,130
    .short 71,97,116,101,119,97,121,0
    .short 0
    .p2align 2
    .long 0x50000000,0
    .short 12,30,270,30,112,65535,130
    .short 85,115,101,32,97,32,116,114,117,115,116,101,100,32,114,101,99,111,114,100,32,116,111,32,118,101,114,105,102,121,32,116,104,101,32,77,65,67,46,32,84,104,105,115,32,114,101,102,101,114,101,110,99,101,32,97,112,112,108,105,101,115,32,116,111,32,116,104,105,115,32,103,97,116,101,119,97,121,32,117,110,116,105,108,32,114,101,115,101,116,32,111,114,32,101,120,105,116,46,0
    .short 0
    .p2align 2
    .long 0x50000000,0
    .short 12,64,270,13,113,65535,130
    .short 86,101,114,105,102,105,101,100,32,77,65,67,32,32,40,101,120,97,109,112,108,101,32,32,48,50,58,49,54,58,51,69,58,52,67,58,56,48,58,48,49,41,0
    .short 0
    .p2align 2
    .long 0x50810080,0
    .short 12,80,270,17,111,65535,129
    .short 0
    .short 0
    .p2align 2
    .long 0x50010001,0
    .short 142,112,66,21,1,65535,128
    .short 65,112,112,108,121,0
    .short 0
    .p2align 2
    .long 0x50010000,0
    .short 216,112,66,21,2,65535,128
    .short 67,97,110,99,101,108,0
    .short 0

.text
