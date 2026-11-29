# Flashcards: 02 Reverse engineering
# Format: Question ||| Answer

## Calling conventions
x64 Windows argument registers? ||| `rcx, rdx, r8, r9`, then the stack. Floats in `xmm0–3`. Return in `rax`.
What is shadow space? ||| The caller reserves 32 bytes; the 5th argument is at `[rsp+0x28]` at the call site.
Volatile vs non-volatile x64 registers? ||| Volatile: `rax rcx rdx r8–r11 xmm0–5`. Non-volatile: `rbx rbp rdi rsi rsp r12–r15 xmm6–15`.
x86 conventions? ||| cdecl: caller cleans; stdcall: callee cleans (`ret N`); fastcall: `ecx, edx`; thiscall: `this` in `ecx`.
Decompiler shows wrong argument count. First fix? ||| The function signature or calling convention.

## Recognising constructs
Switch statement in assembly? ||| `cmp reg,N; ja default; jmp [table + reg*4]` (jump table).
Virtual call pattern? ||| `mov rax,[rcx]; call [rax+0x18]`: vtable slot 3 of the object in `rcx`.
Stack strings? ||| Runs of `mov byte/dword [rbp-X], imm`, often followed by a decrypt loop.
Compiler division by constant? ||| `imul`/`shr` with magic constants such as `0xCCCCCCCD`.
Manual PE parsing tells? ||| `0x5A4D`, `0x4550`, `+0x3C`, `+0x88` (x64 export dir in the optional header).
PEB walk in assembly? ||| `gs:[0x60]` → `+0x18` → `+0x10/0x20` (module list).
ROR13 hashing? ||| `ror edi,0xD; add edi,eax` in a byte loop (or `rol 0x13`; compilers emit either). VirtualAlloc = `0x91AFCA54`.
DJB2 / FNV-1a / CRC32 constants? ||| DJB2: init `0x1505`, ×33. FNV-1a: `0x811C9DC5`, prime `0x01000193`. CRC32: `0xEDB88320`.
RC4 structure? ||| 256-iteration identity fill, 256-iteration KSA with swaps, then the PRGA loop XORing the keystream.
ChaCha/Salsa and AES markers? ||| `0x61707865` ("expa") for ChaCha/Salsa; S-box `63 7C 77 7B` for AES.

## Obfuscation
How do you defeat API hashing? ||| Find the hash routine, reimplement it, hash all exports of common DLLs, label call sites with a script (HashDB).
How do you defeat string encryption? ||| Find the decrypt function (many xrefs), emulate or reimplement it, annotate results.
What is control-flow flattening? ||| A dispatcher loop with a state variable and big switch (OLLVM). Trace state transitions or use symbolic execution (Miasm, angr).
What are opaque predicates? ||| Conditions always true or always false, e.g. `x*(x+1) % 2 == 0`.
How do you find the OEP of a packed binary? ||| Look for the tail jump to another section; dynamically use ESP-trick/hardware breakpoints; statically emulate the stub and dump.

## Anti-analysis
Debugger checks using the PEB? ||| `BeingDebugged` (+0x2) and `NtGlobalFlag & 0x70`.
NtQueryInformationProcess debug classes? ||| ProcessDebugPort 7, ProcessDebugObjectHandle 0x1E, ProcessDebugFlags 0x1F.
ThreadHideFromDebugger? ||| `NtSetInformationThread` class `0x11`.
Other anti-debug tricks? ||| Heap Flags/ForceFlags, `int 2Dh`/`int 3` with SEH, Dr0–Dr3 via GetThreadContext, rdtsc/GetTickCount timing, TLS callbacks, parent process check.
Anti-VM cpuid checks? ||| Leaf 1 ECX bit 31 (hypervisor present); leaf `0x40000000` vendor string ("VMwareVMware", "Microsoft Hv").
Exception-based tricks to recognise? ||| SEH/VEH used as control flow (int 3 / int 2Dh + handler), and VEH + hardware breakpoint for patchless AMSI bypass / anti-debug. VEH runs before SEH and is process-global.

## Ghidra workflow
Ghidra shortcuts: rename, retype, edit signature? ||| `L`, `Ctrl-L`, `F`.
How to name hash constants and magic numbers? ||| Right-click → Set Equate.
Which analyzer options help Windows binaries? ||| WindowsPE x86 Propagate External Parameters and Decompiler Parameter ID.
How to do dynamic work with no Windows debugger? ||| Ghidra's Emulator (or `EmulatorHelper` in scripts); Unicorn/Qiling for larger jobs.
First triage steps in Ghidra? ||| Defined Strings, Imports, Memory Map permissions, entry point, `.pdata` and TLS.
Interview walkthrough of a sample? ||| Triage → capability hypothesis from imports/strings → entry to main logic (skip CRT) → undo obfuscation → map to ATT&CK/telemetry → produce YARA + behavioural detections.

## .NET and scripts
.NET tooling? ||| dnSpyEx / ILSpy (`ilspycmd`); de4dot for ConfuserEx.
How is in-memory .NET loading visible? ||| DotNETRuntime ETW and AMSI scanning of the assembly buffer (.NET 4.8+).
PowerShell visibility? ||| Script block logging (event 4104) and AMSI.
