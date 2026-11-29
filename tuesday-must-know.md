# Tuesday Must-Know: Interview 1 at 4:00 pm

**Tuesday 24 November, 4:00 pm.** Windows internals, reverse engineering, tradecraft.
**Interviewers:** Interviewer 1 (Windows EDR sensor engineer) (builds Windows EDR features in the EDR sensor) and Interviewer 2 (offensive/kernel specialist) (offensive / kernel / debugger background).

Read this twice on Tuesday: once in the morning, once at 2:30 pm. Nothing new after 1:00 pm.

---

## If you read nothing else

1. **Use the formula for every question:** *mechanism → what Windows does → what the sensor sees → how I'd detect it → how an attacker bypasses that → what catches the bypass.*
2. **Never stop at "I don't know."** Say: *"Let me reason it through from what the attacker has to do."* Then walk the steps. That earns credit even when you miss details.
3. **The sensor's best sources are in the kernel:** callbacks (process, thread, image load, handle, registry, file) and **ETW-TI** for memory. Everything in user mode can be patched.
4. **The arms race in one breath:** hooks → direct syscalls → return-address check → indirect syscalls → **call stacks** → stack spoofing → CET shadow stacks.
5. **"Unbacked" = executable memory with no file behind it.** It's the thread through injection, syscalls and call stacks. The false positives are JIT engines (.NET, browsers, Java).

---

## Tuesday plan

| Time | Do |
|---|---|
| Morning | Read this sheet once. Say the **8 core answers** below out loud, timed at about 2 minutes each |
| Late morning | Lessons 6–7 in [09-internals-lessons.md](09-internals-lessons.md) (PPL/HVCI, drivers): Interviewer 2's area |
| Lunch → 1:00 pm | Recite the arms race ([09-arms-race-one-pager.md](09-arms-race-one-pager.md)) top to bottom once |
| **1:00 pm** | **Stop learning.** Walk, eat, rest |
| 2:30 pm | Second read of this sheet. Only the bold lines |
| 3:30 pm | Set up (checklist at the bottom). Paper and pen next to you for drawing |
| 3:50 pm | Read "If you read nothing else" one last time. Breathe |

---

## When you blank: scripts that buy time and earn credit

- *"Let me think about what the attacker actually has to do here, step by step."*
- *"I don't remember the exact API name, but the kernel has to see X at that point, so I'd expect a callback or an ETW event there."*
- *"I haven't worked with that directly. Here's how I'd find out: I'd check it in WinDbg with … / I'd look at it in Ghidra by …"*
- *"Can I draw this?"* Then draw the process creation steps or the memory types. Drawing slows you down in a good way.
- *"Let me make sure I've understood the question: you're asking whether …"*

Saying what you don't know, then reasoning from first principles, is what strong candidates do. It's not a failure.

---

## The 8 core answers (say each out loud on Tuesday morning)

Full spoken versions, with skeletons and likely follow-ups: [tuesday-model-answers.md](tuesday-model-answers.md).

### 1. "What happens when you double-click an EXE?"
`CreateProcessW` → `CreateProcessInternalW` → `NtCreateUserProcess`. The kernel builds an **image section** from the file, creates **EPROCESS**, maps the EXE and ntdll, builds the **PEB**, creates the initial thread **suspended**. **The process-notify callback fires here**, when the thread is inserted, not when the file is opened. Then `LdrInitializeThunk` loads imports, runs TLS callbacks and DllMains, and `BaseThreadInitThunk` calls the entry point.
**Land it with:** *"That timing gap is what doppelgänging, herpaderping and ghosting exploit: the file changes between section creation and the callback, so the sensor should inspect what was mapped, not what's on disk."*

### 2. "Classic remote injection: what does the sensor see at each step?"
| Step | Sensor source |
|---|---|
| `OpenProcess` with VM_WRITE `0x20`, VM_OPERATION `0x8`, CREATE_THREAD `0x2` | **Handle callback** (`ObRegisterCallbacks`) |
| `VirtualAllocEx` → `WriteProcessMemory` → `VirtualProtectEx` | **ETW-TI** `ALLOCVM_REMOTE`, `WRITEVM_REMOTE`, `PROTECTVM_REMOTE` |
| `CreateRemoteThread` | **Thread callback**: creator ≠ owner, start address **unbacked** |

**Land it with:** *"The memory steps have no kernel callback, only ETW-TI. And without a new thread, ETW-TI still shows the alternatives: `QUEUEUSERAPC_REMOTE`, `SETTHREADCONTEXT_REMOTE`, `MAPVIEW_REMOTE`."*

### 3. "What is ETW-TI and why does it matter?"
A provider emitted **from inside the kernel's** memory and thread functions. Consumers must be **PPL-Antimalware** (via an **ELAM** driver). User mode can't patch it, unlike `EtwEventWrite`. To blind it you need a kernel write, for example clearing the provider's enable state with a vulnerable driver.
**Land it with:** *"It's the backbone of injection detection, because memory operations have no callback."*

### 4. "Direct vs indirect syscalls: how do you detect them?"
Stub: `mov r10, rcx; mov eax, SSN; syscall; ret`. **Direct**: the `syscall` instruction is in the malware, so the return address isn't in ntdll. **Indirect**: the malware jumps to ntdll's own `syscall`, so the return address is clean, **but the frame above it is unbacked**, the expected `kernelbase` frame is missing, or the stub doesn't match the SSN in `eax`.
**Land it with:** *"Indirect syscalls fool the top frame, not the whole stack. That's why detection moved to full call stacks."*

### 5. "How does call-stack detection work, and how do attackers beat it?"
ETW captures a stack with the event; each return address is classified by its memory region: **image-backed** (name it, check signature and whether its pages were modified) or **unbacked**. x64 unwinding needs `.pdata`; shellcode has none. Attackers **spoof** stacks (return-address gadgets like `jmp [rbx]`, synthetic frames). Counters: a return address not preceded by a `call`, unwind inconsistencies, **CET shadow stacks** (the CPU's protected copy of return addresses).

### 6. "Hollowing vs stomping vs doppelgänging vs herpaderping vs ghosting?"
Focus on **what each one fools**:
| Technique | Fools | Caught by |
|---|---|---|
| **Hollowing** (create suspended → replace image → `SetThreadContext` → resume) | The **image path**: name and path are legit, code isn't | Main image no longer matches the file; ETW-TI writes + set-context into a suspended child |
| **Module stomping** (overwrite a loaded DLL's `.text`) | The **"unbacked" check**: code looks image-backed | **Modified image pages** (copy-on-write made them private); memory ≠ disk |
| **Doppelgänging / herpaderping / ghosting** | The **file scan at callback time** | File transacted / overwritten after section creation / deleted or delete-pending at creation |

### 7. "You get an unknown x64 PE. Your first 30 minutes?"
1. **Triage**: hashes, compiler, packer/entropy (>7 = packed), signature, imports, strings, PDB path, resources, timestamps (often faked).
2. **Hypothesis** from imports and strings: injection? persistence? C2? crypto?
3. **Skip the CRT** to the real `main`.
4. **Undo obfuscation**: API hashing (PEB walk `gs:[0x60]` → `+0x18` → module list, export parse `+0x3C` → `+0x88`, a per-character hash loop like `ror 0xD`), encrypted strings (find the function with many xrefs, emulate or reimplement it), unpacking (find the tail jump to the OEP).
5. **Map behaviour to ATT&CK and to telemetry.**
6. **Write detections**: YARA on stable code with wildcards, plus a behaviour rule on what it does.

### 8. "How do you reverse a driver to see if it's usable for BYOVD?"
`DriverEntry` → find `MajorFunction[IRP_MJ_DEVICE_CONTROL]` → map the **switch on IOCTL codes**. Look for: **physical memory** mapping (`MmMapIoSpace`, `\Device\PhysicalMemory`), **arbitrary read/write** (`memcpy` to a caller-supplied address), **MSR writes** (`__writemsr`), **process killing** (`ZwOpenProcess` + `ZwTerminateProcess` on a caller PID). Check `METHOD_NEITHER` buffers (raw user pointers) and **who can open the device** (`IoCreateDeviceSecure`, `FILE_DEVICE_SECURE_OPEN`).
**Land it with:** *"Under HVCI it can't run unsigned kernel code, but it can still do data-only attacks: zero callback arrays, clear lsass's `Protection`, swap tokens, flip `PreviousMode`."*

---

## Interviewer 1: likely angles (sensor builder)

She builds the sensor's Windows features, so expect **"how would you build it?"** not just "what is it?"

- **"Which source would you use to see X?"** Process/thread/image/handle/registry/file → the matching **kernel callback**. Memory or APC or thread context → **ETW-TI**. Network per process → **WFP**.
- **"What does it cost?"** Callbacks run **inline** on the thread doing the action, so every millisecond slows every process start or DLL load. Keep callbacks thin: filter early, **cache** expensive results (signature verification per file ID + change marker, system-DLL inventory), and hand heavy work (hashing, scanning) to a worker thread. Stack capture on every event is expensive, so capture stacks on the **events that need them** (API, memory, image load), not everything.
- **"How would an attacker blind your sensor?"** User mode: unhook, direct/indirect syscalls, patch AMSI/ETW. Kernel (with a vulnerable driver): zero callback entries, disable ETW-TI, kill the process. **Counter:** kernel sources, PPL, self-integrity checks, and noticing **telemetry going quiet**.
- **"How do you see through PPID spoofing?"** The process callback gets the **real creating process**; the "parent" is just an attribute the creator chose.

## Interviewer 2: likely angles (kernel, drivers, debuggers)

If he's who the notes think he is (author of GEF, kernel tooling), expect **debugger and driver internals**, and **"how would you build a tool to observe X?"**

- **Software breakpoint:** the debugger replaces the first byte of the instruction with **`0xCC` (`int3`)**. On hit, the CPU raises a breakpoint exception, the debugger restores the original byte, moves RIP back by one, single-steps (the **trap flag**), then re-inserts `0xCC`. That byte change is why anti-debug code checksums its own code.
- **Hardware breakpoint:** **DR0–DR3** hold up to 4 addresses, **DR7** enables them and sets the condition (execute, write, read/write) and size; **DR6** says which one hit. They're **per thread** (set through the thread context), change no code, and are the basis of **patchless AMSI bypass** (DR0 on `AmsiScanBuffer` + a vectored exception handler). Detect with `GetThreadContext` checks on the debug registers, and `SetThreadContext` calls that write them.
- **How Windows user-mode debugging works:** `DebugActiveProcess` (or `CreateProcess` with `DEBUG_PROCESS`) attaches a **debug object**; the debugger loops on `WaitForDebugEvent` / `ContinueDebugEvent`. The debug object is what `ProcessDebugPort` (class 7) reveals to anti-debug checks.
- **IRQL:** at `DISPATCH_LEVEL` the scheduler can't run, so **no waiting and no page faults**; touching paged memory there bugchecks with **0xA / 0xD1**.
- **`PreviousMode`:** the kernel only probes pointers for calls from user mode. Flip a thread's `PreviousMode` to KernelMode with a write primitive, and `NtWriteVirtualMemory` writes anywhere in the kernel.
- **Callback arrays in WinDbg:** `dps nt!PspCreateProcessNotifyRoutine L40`. Each entry is an `EX_FAST_REF`: mask the **low 4 bits**, then the function pointer is at offset `0x8` of the block it points to.
- **Have one story ready** about a tool, script or debugger extension you've written (template below).

## Tradecraft quick answers

- **"Dump lsass on a modern box with the sensor."** First say the defaults: **LSA protection (PPL)** and **Credential Guard** are on by default on many new Windows 11 machines, so often there's nothing useful to dump. Techniques: `MiniDumpWriteDump` (procdump, `comsvcs.dll,MiniDump`), duplicating an existing lsass handle, custom memory reading. Caught by: **handle callback** (VM_READ `0x10` to lsass from an unusual process), **call stack** through `dbghelp`/`dbgcore`, **ETW-TI `READVM_REMOTE`**, dump-file creation. Getting past PPL needs a **driver**, so watch driver loads.
- **"AMSI bypass: patch vs patchless?"** Patch: overwrite `AmsiScanBuffer` to return clean; caught by modified image pages and `VirtualProtect` on amsi.dll. Patchless: **hardware breakpoint + VEH**; caught by debug-register writes via `SetThreadContext` and VEH registration. *"Patching is itself a signal, so good loaders avoid it."*
- **"Sleep obfuscation?"** While the beacon sleeps, timers + a ROP chain make its memory RW and encrypt it (often RC4 via `SystemFunction032`), then restore it on wake. A scan mid-sleep finds nothing, so detect the **behaviour**: `NtContinue` timer chains, repeated `VirtualProtect` cycles on one region, sleeping threads with unbacked return addresses.
- **"Early Bird?"** Create suspended → write shellcode → **queue an APC** to the initial thread → resume. It runs during `LdrInitializeThunk`, **before the entry point**. Caught by ETW-TI `QUEUEUSERAPC_REMOTE` to unbacked memory, in a process created suspended.

---

## Numbers to know cold

| What | Value |
|---|---|
| PEB / TEB (x64) | `gs:[0x60]` / `gs:[0x30]` |
| PEB fields | `+0x2` BeingDebugged · `+0x18` Ldr · `+0xBC` NtGlobalFlag (`& 0x70` under a debugger) |
| PE | `e_lfanew` at `0x3C`; export dir at NT headers `+0x88`; data dirs 0 export · 1 import · 3 `.pdata` · 9 TLS |
| `KUSER_SHARED_DATA` | `0x7FFE0000` |
| Process rights | VM_READ `0x10` · VM_WRITE `0x20` · VM_OPERATION `0x8` · CREATE_THREAD `0x2` · DUP_HANDLE `0x40` |
| Memory types | `MEM_IMAGE 0x1000000` · `MEM_MAPPED 0x40000` · `MEM_PRIVATE 0x20000` |
| Anti-debug | `NtQueryInformationProcess` class `7` DebugPort, `0x1E` DebugObjectHandle, `0x1F` DebugFlags; `ThreadHideFromDebugger 0x11` |
| Hash constants | ROR13 `ror 0xD`; DJB2 init `5381` (`0x1505`); FNV-1a `0x811C9DC5`; CRC32 `0xEDB88320` |
| Bugchecks | `0xA` / `0xD1` IRQL; `0x109` PatchGuard |
| ETW-TI | `ALLOCVM_REMOTE` · `PROTECTVM_*` · `WRITEVM_REMOTE` · `READVM_REMOTE` · `MAPVIEW_*` · `QUEUEUSERAPC_REMOTE` · `SETTHREADCONTEXT_REMOTE` |

---

## Lines that show you're current (drop one or two)

- *"With HVCI and the vulnerable driver blocklist on by default in Windows 11, BYOVD is getting harder, but data-only attacks still work, so integrity-checking callback arrays and watching for telemetry gaps still matter."*
- *"After the July 2024 CrowdStrike outage, Microsoft is pushing security vendors to do more outside the kernel. That changes how you'd design a sensor."*
- *"Call stacks are where the arms race is right now: attackers spoof them, CET shadow stacks break return-address spoofing."*

---

## Your story (fill this in on Monday, say it out loud twice)

One project, about 90 seconds:
- **Situation:** what problem were you solving?
- **What you built:** tool, script, rule, analysis. Name the tech.
- **One hard part** and how you solved it.
- **A trade-off** you made (speed vs accuracy, coverage vs false positives).
- **What you'd change** now.

My story: ______________________________________________

## Questions to ask them (pick two)

- *For Interviewer 1:* "When you add a new sensor feature, like a new enrichment, how do you decide its performance budget?"
- *For Interviewer 2:* "What does the research-to-protection handoff look like: how does a finding become a sensor feature or a rule?"
- "What's the hardest technique class for the sensor right now?"
- "How much of this role is sensor work vs rule writing vs research publishing?"

---

## 3:30 pm checklist

- [ ] Camera, mic, internet checked; notifications off
- [ ] Water, paper and pen for diagrams
- [ ] Ghidra open on lab 1 in case they ask you to share your screen (only if you've built it)
- [ ] This sheet closed by 3:55. You know more than you think.
