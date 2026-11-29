# 02 — Reverse Engineering Cram Sheet

## 1. Calling conventions

**x64 (Windows):**
- Arguments go in `rcx, rdx, r8, r9`, then the stack. Floating-point arguments go in `xmm0–3`.
- The caller reserves **32 bytes of shadow space**. The 5th argument is at `[rsp+0x28]` at the call site.
- The return value is in `rax`.
- Volatile registers: `rax rcx rdx r8–r11 xmm0–5`. Non-volatile: `rbx rbp rdi rsi rsp r12–r15 xmm6–15`.
- RSP is 16-byte aligned before the `call`.
- Prologue and epilogue are described by unwind info in `.pdata`/`.xdata`, so there's usually no frame pointer.

**x86:**
- `cdecl`: the caller cleans the stack.
- `stdcall` (WinAPI): the callee cleans with `ret N`. Ghidra shows this as a stack purge.
- `fastcall`: `ecx, edx`.
- `thiscall` (MSVC C++): `this` in `ecx`.

In the decompiler, if the argument count looks wrong, fix the function signature or the calling convention first.

## 2. Recognising compiled constructs

| You see | It is |
|---|---|
| `cmp reg, N; ja default; jmp [table + reg*4]` (or `movsxd` + add base) | `switch` jump table |
| `mov rax, [rcx]; call [rax+0x18]` | Virtual call: vtable slot 3 of the object in `rcx` |
| `lea rcx, [rbp-X]; mov byte [rbp-X], 'k'; mov byte [rbp-X+1], 'e'...` or large `mov dword` immediates | **Stack strings** (hiding strings from `strings`) |
| Repeated `[rcx+0x10]`, `[rcx+0x18]` offsets off the same base | Struct field access. Create a struct in Ghidra |
| `imul`/`shr` by magic constants (e.g. `0xCCCCCCCD`) | Compiler division by a constant |
| `xor eax, eax; cpuid` / `rdtsc` pairs | Anti-VM / timing anti-debug |
| `0x5A4D` ("MZ"), `0x4550` ("PE"), `+0x3C`, `+0x88` (x64 export dir in the optional header) | Manual PE parsing, e.g. a reflective loader or an API resolver |
| `gs:[0x60]` → `+0x18` → `+0x10/0x20` | PEB → Ldr → module list walk |
| `ror edi, 0xD; add edi, eax` in a byte loop | **ROR13 API hashing** (Metasploit/Cobalt Strike lineage) |
| `hash = hash*33 + c` (`imul 0x21` or `shl 5; add`) with init `0x1505` (5381) | **DJB2** hashing |
| Constants `0x811C9DC5` / `0x01000193` | FNV-1a (32-bit) |
| `0xEDB88320` | CRC32 |
| 256-iteration loop swapping bytes in a 256-byte array (KSA) then a PRGA loop | **RC4** |
| `0x61707865` ("expa") | Salsa20/ChaCha |
| `0x63, 0x7C, 0x77, 0x7B` S-box bytes | AES |

## 3. Obfuscation and anti-analysis

**Dynamic API resolution**
- Walk the PEB loader list, parse each module's export table, hash each name and compare against a constant.
- RE approach: find the hash routine, reimplement it in Python, hash every export of common DLLs, and label each call site. Ghidra scripts and HashDB do this.

**String encryption**
- A single-byte or rolling XOR, RC4, or a custom routine, called with (buffer, key, length).
- RE approach: find the decrypt function (it has many xrefs). Emulate it (Ghidra's emulator, Unicorn, or Qiling) or reimplement it, then annotate the results.

**Control-flow flattening**
- A dispatcher loop with a state variable and a big switch (OLLVM style).
- RE approach: trace state transitions, use symbolic execution (Miasm, angr), or recover the original blocks.

**Opaque predicates**: conditions that are always true or always false, such as `x*(x+1) % 2 == 0`.
- **Exception-based tricks**: SEH/VEH used as control flow (`int 3` / `int 2Dh` with a handler), or a **VEH + hardware breakpoint** for patchless hooking/AMSI bypass. A VEH (`AddVectoredExceptionHandler`) is process-global and runs before SEH, so the handler can single-step, fake a return value and resume — see 01 §18.

**Packers and crypters**
- UPX: `upx -d`.
- Custom packers: find the tail jump to the OEP (original entry point). Statically, find the decrypt and unpack stub, then dump it with an emulator script.
- VMProtect/Themida: virtualised code, a different league. Know what devirtualisation means.

**Anti-debug checks to know**
- `IsDebuggerPresent` / `PEB.BeingDebugged`
- `PEB.NtGlobalFlag & 0x70` (heap-checking flags set under a debugger)
- Heap `Flags`/`ForceFlags`
- `NtQueryInformationProcess` with ProcessDebugPort (7), ProcessDebugObjectHandle (0x1E) or ProcessDebugFlags (0x1F)
- `CheckRemoteDebuggerPresent`
- `NtSetInformationThread(ThreadHideFromDebugger 0x11)`
- `OutputDebugString` tricks, `int 2Dh` / `int 3` with a SEH handler
- Hardware breakpoint checks via `GetThreadContext` (Dr0–Dr3)
- Timing with `rdtsc` / `GetTickCount` / `QueryPerformanceCounter`
- TLS callbacks
- Parent-process checks (explorer vs debugger)

**Anti-VM / anti-sandbox**
- `cpuid` leaf 1 ECX bit 31 (hypervisor present), or leaf 0x40000000 for the vendor string ("VMwareVMware", "Microsoft Hv")
- MAC OUI prefixes, VM driver and registry artifacts
- Low RAM, few CPUs, small disk, no user activity, sleep-skipping checks, username/hostname blocklists

## 4. Ghidra workflow (macOS)

Install with `brew install --cask ghidra` (needs JDK 21: `brew install --cask temurin@21`). Ghidra 11.x ships **PyGhidra** (CPython 3) alongside Jython.

1. **Import** (PE is auto-detected). Accept the analysis defaults. On Windows binaries also enable "WindowsPE x86 Propagate External Parameters" and "Decompiler Parameter ID".
2. **Triage**:
   - Window → *Defined Strings*
   - *Symbol Tree → Imports*
   - *Memory Map* (section permissions and sizes)
   - Entry point
   - Look for `.pdata` and TLS.
3. **Navigate from imports**: check xrefs (Ctrl-Shift-F / "Show References to") on `VirtualAlloc`, `CreateRemoteThread`, `LoadLibraryA`, `GetProcAddress`, `InternetOpenA`, `CryptDecrypt` and the like.
4. **Name and type everything you understand**:
   - Rename with `L`, retype with `Ctrl-L`, edit the function signature with `F`.
   - Create structs with the Data Type Manager, or right-click a pointer var → *Auto Create Structure*.
   - Apply Windows types: `PEB`, `IMAGE_DOS_HEADER`, `IMAGE_NT_HEADERS64`, `IMAGE_EXPORT_DIRECTORY` (in the windows_vs12 archives).
5. **Equates**: right-click a constant → *Set Equate* to name hashes and magic numbers.
6. **Scripting**: the Script Manager has Python/Java scripts. Write a small one that walks call sites of the resolver function, reads the hash argument, and sets a comment or label.
7. **Function ID / BSim**: match library functions so you can skip statically linked CRT code.
8. **Bookmarks and comments** give you a running narrative. That's what you'd present in an interview.

There's no Windows debugger on the Mac, so do dynamic work with Ghidra's **Emulator** (the Emulator tab, or the `EmulatorHelper` API in scripts). For larger jobs, use **Unicorn/Qiling** in Python.

## 5. How to talk through a sample in an interview

1. **Triage**: hashes, file type, compiler, packer and entropy, signature, imports, strings, PDB path, resources, timestamps (often faked).
2. **Capability hypothesis** from the imports and strings: injection? persistence? C2? crypto?
3. **Entry → main logic**: skip the CRT (`__scrt_common_main_seh` → `main`/`WinMain`).
4. **Undo the obfuscation**: API hashing, string decryption, unpacking.
5. **Map the behaviour to ATT&CK** and to the telemetry an EDR would see.
6. **Produce detections**: a YARA rule on stable code and bytes (not strings that change per build), plus a behavioural rule on what it *does*.

## 6. .NET / scripts (likely brief)

- .NET: dnSpyEx / ILSpy (ILSpy works on macOS via AvaloniaILSpy, or use `ilspycmd`). Obfuscators: ConfuserEx, which de4dot handles.
- In-memory .NET loading (`Assembly.Load(byte[])`, execute-assembly) is visible through DotNETRuntime ETW and AMSI scanning of the assembly buffer (.NET 4.8+).
- PowerShell: script block logging (4104) and AMSI. Deobfuscate by letting PowerShell decode the layers, replacing `iex` with output.
