# 09 — The EDR Evasion Arms Race: One-Pager

The detection↔evasion race as a chain you can recite, one move per round, each in under a minute. For every move be ready for the two follow-ups: **"what does it defeat?"** and **"what catches it?"** The through-line: every user-mode signal can be spoofed, but **spoofing leaves its own artifact** — that is the defender's edge.

## Round 1: hooks and unhooking
1. **The baseline: EDR inline hooks.** The EDR patches the ntdll/kernel32 `Nt*` stubs with a `jmp` into its own DLL. Rich, synchronous visibility — but it lives in user memory, so it's removable. *(03 §2)*
2. **Unhooking.** Map a fresh ntdll from disk, `\KnownDlls\ntdll.dll`, or a suspended process, then copy its `.text` over the hooked one. Beats the hooks. Caught by: `VirtualProtect` on ntdll `.text`, ntdll read or mapped by a non-loader, and **modified image pages** — a private copy appears where the shared page was. *(01 §3.6)*

## Round 2: syscalls
3. **Direct syscalls** (SysWhispers and friends). The `syscall` instruction lives in the malware, so hooks are bypassed entirely. Caught by: the kernel trap frame's return address isn't inside ntdll/win32u; ETW call stacks end in unbacked or non-ntdll memory; the **instrumentation callback** (`ProcessInstrumentationCallback`) runs on every kernel→user return. *(01 §5)*
4. **Indirect syscalls.** Set `eax`/`r10` yourself, then `jmp` to ntdll's `syscall; ret` — the return address is back inside ntdll. Caught by: the frame *above* ntdll is unbacked, or the ntdll function on the stack doesn't match the SSN (frame says `NtClose`, `eax` says `NtAllocateVirtualMemory`). *(03 §2)*
5. **Runtime SSN resolution** (Hell's / Halo's / Tartarus' Gate). SSNs follow the sorted Zw* export addresses, so the attacker reads them from the stub bytes (or from neighbours when hooked). This is the *how* behind moves 3–4, not a separate detection problem.

## Round 3: call stacks
6. **Kernel call stacks** (the sensor's signature research theme). ETW attaches a kernel-captured stack to process/image/API/file/registry events. Hooks can be removed in user mode, but a kernel-captured stack **can't be erased, only spoofed**. Classify every frame as image-backed (signed? modified?) or **unbacked**; the stack shape names the technique. *(04 §3)*
7. **Call-stack spoofing.** Return-address spoofing through a `jmp [rbx]` gadget, or synthetic frames (SilentMoonwalk, ThreadStackSpoofer). Beats naive stack checks. Caught by: a return address not preceded by a `call`, unwind inconsistencies against `.pdata`, gadget-only modules. *(03 §2)*

## Round 4: memory and sleep
8. **Unbacked → module stomping.** Shellcode in a `VirtualAlloc` region is unbacked and gets flagged. Stomping overwrites a benign DLL's `.text` so the code *looks* image-backed. Caught by: **modified image pages** (private CoW pages inside an image), a disk-vs-memory `.text` compare, or stack frames inside a DLL that was never legitimately called. *(03 §1)*
9. **Sleep obfuscation** (Ekko, Foliage, Zilean, Cronos). While the beacon sleeps, timers/APCs plus a ROP chain flip the image to RW and encrypt it (often `SystemFunction032` = RC4), then restore RX on wake — so a memory scan mid-sleep finds nothing. Caught by the *behaviour*: `NtContinue`/`NtSetContextThread` chains from the thread pool, timer callbacks pointing at `NtContinue`, `VirtualProtect` cycles on one region, sleeping stacks with unbacked return addresses. *(03 §2)*

## Round 5: telemetry tampering
10. **AMSI/ETW patching.** Patch `AmsiScanBuffer` to return clean and `EtwEventWrite` to `ret`. Blinds in-process providers (.NET, PowerShell, AMSI). Caught by memory-integrity checks on amsi.dll, `VirtualProtect` on it, modified pages — and the meta-point: **patching is itself a signal**, which is why good loaders don't do it. *(03 §2)*
11. **Patchless AMSI bypass.** Hardware breakpoint on `AmsiScanBuffer` plus a VEH handler that fakes the result and skips the function — no bytes changed, so no integrity mismatch. Caught by: VEH registration plus `SetThreadContext` writing debug registers. *(01 §18)*

## Where the race is going
12. **The defender's edge and the next moves.** CET shadow stacks break return-address spoofing (`ret` must match the CPU's shadow copy); HVCI enforces kernel W^X so BYOVD can't run unsigned kernel code (data-only attacks remain, e.g. zeroing callback arrays). The full arc: **hooks → direct syscalls → kernel stacks → stack spoofing → CET + sleep-obfuscation detection**. the sensor's call-stack work sits in the middle of it — say it exactly that way.

## Numbers to know cold
| Signal | What |
|---|---|
| ETW-TI events | `ALLOCVM_REMOTE/LOCAL`, `PROTECTVM_*`, `WRITEVM_REMOTE`, `MAPVIEW_*`, `QUEUEUSERAPC_REMOTE`, `SETTHREADCONTEXT_REMOTE`, `READVM_*`/`WRITEVM_*` |
| Unbacked memory | Executable `MEM_PRIVATE`, or executable `MEM_MAPPED` that isn't an image |
| Modified image page | `QueryWorkingSetEx` → `Shared=0` on a `.text` page |
| Direct-syscall tell | Return address not in ntdll/win32u |
| Indirect-syscall tell | Frame above ntdll unbacked, or SSN mismatch on the stack |
| Sleep-obfuscation tell | `NtContinue` chains, `VirtualProtect` cycles, unbacked sleeping stacks |
| Call-stack fields | `process.thread.Ext.call_stack_summary`, `..._contains_unbacked`, `..._final_user_module.*` |
