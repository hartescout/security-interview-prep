# Windows Internals for Detection Engineers

A plain-language lesson series on the Windows internals that endpoint detection is built on: how programs start, how memory is labelled, how an EDR sees what happens, and how attackers try to hide from it. Each lesson ends with a short quiz and in-depth answers, written the way you'd say them in a technical interview.

**Who it's for:** people with a security background who need to explain Windows internals out loud, for example in a detection-engineering or security-research interview. No kernel programming experience needed.

**How to use it:** read one lesson, answer the quiz in your head or out loud, then open the answers. Each lesson builds on the ones before it.

| # | Lesson | You'll be able to explain |
|---|---|---|
| 1 | [What happens when a program starts](#lesson-1-what-happens-when-a-program-starts) | Process vs thread, the creation steps, when the EDR is told |
| 2 | [Memory, and spotting code that shouldn't be there](#lesson-2-memory-and-how-the-edr-spots-code-that-shouldnt-be-there) | Image/mapped/private memory, RW→RX, copy-on-write |
| 3 | [How the EDR sees what happens](#lesson-3-how-the-edr-sees-what-happens-callbacks-and-etw) | Kernel callbacks, ETW, ETW Threat-Intelligence |
| 4 | [Syscalls and call stacks](#lesson-4-syscalls-and-how-call-stacks-catch-attackers-who-skip-the-hooks) | Direct and indirect syscalls, unbacked frames |
| 5 | [How DLLs load, and DLL sideloading](#lesson-5-how-dlls-load-and-dll-sideloading) | Search order, KnownDLLs, sensor-side enrichment |
| 6 | [Protected processes, VBS and HVCI](#lesson-6-protected-processes-vbs-and-hvci) | PPL, ELAM, Credential Guard, what HVCI does and doesn't stop |
| 7 | [Drivers, BYOVD and EDR killers](#lesson-7-drivers-byovd-and-edr-killers) | IOCTLs, reversing a vulnerable driver, data-only kernel attacks |
| 8 | [IRQL, APCs and APC injection](#lesson-8-irql-apcs-and-apc-injection) | Why DISPATCH_LEVEL is special, alertable waits, Early Bird |
| 9 | [Putting it together: one attack, end to end](#lesson-9-putting-it-together-one-attack-end-to-end) | Telling a full attack-and-detection story |

---

## Lesson 1: What happens when a program starts

### The two words you need first

- **Process**: a container, like an empty office. It holds the program's memory, its open handles, and its security token (who it runs as). **A process never runs any code itself.**
- **Thread**: a worker inside the office. Threads are what actually run code. Every process starts with exactly one: the **initial thread**.

So "starting a program" really means building the office, then putting the first worker inside and telling it to go.

### Who does the work

Windows code runs in two places:
- **User mode**: normal programs plus Windows' helper DLLs (`kernel32`, `kernelbase`, `ntdll`). They can't touch hardware or other processes directly.
- **Kernel mode**: the core of the operating system. It has full control, and **the EDR's sensor driver runs here**.

`ntdll.dll` is the doorway between them. Every request to the kernel leaves user mode through ntdll.

### The steps

```
 USER MODE (the program that wants to start something, e.g. Explorer)
   CreateProcessW              "please start notepad.exe"
     → CreateProcessInternalW  (kernelbase prepares the request)
       → NtCreateUserProcess   (ntdll sends it into the kernel)
 ─────────────────────────────────────────────────────────────
 KERNEL MODE
   1. Open notepad.exe and make an IMAGE SECTION from it    (the blueprint)
   2. Create EPROCESS                                       (the office)
   3. Map the EXE and ntdll into its memory                 (furniture in)
   4. Build the PEB                                         (the notice board, see below)
   5. Create the initial thread, paused                     (the worker, not working yet)
   6. ★ PROCESS-NOTIFY CALLBACK FIRES ★                     (the EDR is told)
 ─────────────────────────────────────────────────────────────
 USER MODE (inside the new process now)
   7. LdrInitializeThunk: the loader loads the imported DLLs,
      runs TLS callbacks, runs each DLL's DllMain
   8. BaseThreadInitThunk calls the program's entry point → main() runs
```

**EPROCESS** is the kernel's record of the process, and user programs can't edit it. **The PEB** (Process Environment Block) is a copy of key details (loaded DLLs, command line) kept *inside the process* for the program's own use. That's why malware can edit the PEB but not EPROCESS.

### The three points interviewers care about

1. **The EDR is told at step 6, not step 1.** The callback fires when the initial thread is created, not when the file is opened. Between those moments the file can be changed or deleted. Process doppelgänging, herpaderping and ghosting all use that gap: the EDR scans the file on disk, but what's in memory came from a different version.
2. **Step 7 runs before the program's own code.** DLLs' `DllMain` and TLS callbacks run first. That's why a malicious DLL placed next to a trusted EXE (sideloading, Lesson 5) gets to run before the real program does anything.
3. **The EDR trusts kernel data over PEB data.** If the PEB says one thing and EPROCESS another, the kernel is right.

### Quiz

1. A process and a thread: which one actually runs code?
2. At which step does the EDR's process callback fire: when the file is opened, or when the initial thread is created?
3. Malware changes its own command line so it looks harmless. Does it edit the PEB or EPROCESS, and why that one?

<details>
<summary><b>Answers, in depth</b></summary>

**Q1. The thread.** A process is only a container: an address space (described by the kernel's VAD tree and page tables), a handle table and a security token. Threads hold what the CPU needs to run code: register state, a stack, and a TEB (Thread Environment Block). The scheduler schedules threads, never processes, and a process ends when its last thread exits.

*Interview angle:* this is why almost every injection technique is really about **getting a thread to run your code**. You either create a new one (`CreateRemoteThread`), borrow an existing one (APCs, Lesson 8), or redirect one (`SetThreadContext`).

**Q2. When the initial thread is created** (inserted into the process), not when the file is opened. The kernel has already built the image section from the file by then. That gap is the whole basis of a family of techniques:
- **Process doppelgänging**: write the payload into the file inside an NTFS transaction, create the section from the transacted file, then roll the transaction back. The file on disk is clean again.
- **Process herpaderping**: create the section, then overwrite the file on disk before the initial thread is created.
- **Process ghosting**: put the file into a delete-pending state, create the section, and let the file be deleted. By the time the callback fires, there's no file left to scan.

*Interview angle:* the fix is to **inspect what was actually mapped** (the section or the image in memory), not the file on disk, and to check the state of the file object (deleted, transacted, modified since the section was made).

**Q3. The PEB.** It lives in the process's own user-mode memory, so the process (or anyone with a write handle to it) can change it. EPROCESS lives in kernel memory, which user-mode code can't write.

The nuance that impresses: the EDR records the command line **at creation time** from the process callback, so a process that rewrites its PEB *later* doesn't fool the EDR's record. Attackers flip that around with **argument spoofing**: create the process suspended with harmless arguments (that's what the callback logs), write the real arguments into the PEB, then resume it. The program runs with the real arguments while the log shows the harmless ones. Detection: a process created suspended, followed by another process writing into its memory (see the ETW-TI events in Lesson 3).

</details>

---

## Lesson 2: Memory, and how the EDR spots code that shouldn't be there

### Every block of memory has a "where did this come from" label

When Windows hands out memory to a process, it records **what the memory is backed by**. There are three kinds:

| Type | Comes from | Analogy | Example |
|---|---|---|---|
| **Image** (`MEM_IMAGE`) | An EXE or DLL file on disk | A book from the library: it has a title and you can check where it came from | `notepad.exe`'s code, `kernel32.dll` |
| **Mapped** (`MEM_MAPPED`) | A data file or shared memory | A photocopy of a document | A memory-mapped log file |
| **Private** (`MEM_PRIVATE`) | Nothing, it's blank memory the process asked for | A blank notepad | `VirtualAlloc`, the heap, the stack |

**The key idea:** normal programs run code from **image** memory, because code comes from EXE and DLL files. Shellcode has no file, so it's written into **private** memory and run from there.

So **"executable private memory"** is the first thing a scanner looks for. Code running from there is called **unbacked**: no file stands behind it.

### Permissions: read, write, execute

Each block also has permissions, a mix of **R**ead, **W**rite and e**X**ecute:
- Normal code: **RX** (it can run, but nothing can change it)
- Normal data: **RW** (it can change, but it can't run)
- **RWX** (writable *and* runnable) is rare in legitimate software and a big red flag.

Careful loaders avoid RWX with a two-step trick:
```
1. VirtualAlloc(..., RW)      allocate writable memory
2. copy the shellcode in
3. VirtualProtect(..., RX)    flip it to executable
```
But Windows remembers **both** the original permission (`AllocationProtect`) and the current one (`Protect`). **Private memory that started RW and is now RX** is the fingerprint of that trick.

### Catching changes to real DLLs

Some attackers avoid private memory by overwriting code inside a real DLL ("module stomping"), or by patching out EDR hooks.

Windows shares a DLL's code pages between every process that loads it. The moment one process **writes** to its copy, Windows gives that process its own **private copy of that page** (this is called **copy-on-write**). So a scanner asks: *"Is this DLL code page still shared?"* If not, someone wrote to it. (`QueryWorkingSetEx` reports this per page.)

### Putting it together: what a memory scanner looks for

1. Executable **private** memory (unbacked code)
2. Memory that went **RW → RX**, or is **RWX**
3. An **EXE header (`MZ`)** sitting in private memory (a whole DLL loaded by hand)
4. DLL code pages that are **no longer shared** (patched)
5. **Threads whose start address** is in any of the above

### Quiz

1. Shellcode is usually found in which type of memory: image, mapped or private?
2. A block of memory was allocated as RW and is now RX. What does that suggest?

<details>
<summary><b>Answers, in depth</b></summary>

**Q1. Private**, most of the time: `VirtualAlloc`/`VirtualAllocEx` returns private memory, and that's the simplest way to get space for shellcode.

The complete answer covers all three types, because attackers move between them to dodge "executable private memory" checks:
- **Mapped**: section-based injection creates a shared section, maps it into both processes (`NtMapViewOfSection`), and writes through the local view. The code ends up in executable *mapped* memory that isn't an image. Scanners treat that the same as private.
- **Image**: module stomping loads a harmless DLL and overwrites its code with the payload. The memory is labelled image, but the pages are no longer shared (copy-on-write), and they no longer match the file on disk.

**Q2. The "write, then flip to executable" pattern**, most likely a shellcode loader. Windows keeps the original protection (`AllocationProtect`) next to the current one (`Protect`), so the history is visible even after the flip.

On its own it's not proof. **JIT compilers** (.NET, JavaScript engines, Java) do exactly this, on purpose, to avoid RWX memory. So a good detection combines it with other signals: no file behind the memory, a thread starting there, a PE header inside it, or an unusual process doing it.

</details>

---

## Lesson 3: How the EDR sees what happens (callbacks and ETW)

Lessons 1 and 2 covered *what* happens. This one covers *how the EDR finds out*.

### Two ways the EDR gets information

**1. Kernel callbacks: "call me when X happens."**
The EDR's driver tells the kernel "run my function whenever X happens." The kernel then calls it **inline**: the action waits until the EDR's function returns. Like a doorbell: it rings while the visitor is still at the door, so the EDR can sometimes **stop** the action, not just record it.

**2. ETW (Event Tracing for Windows): a news feed.**
Parts of Windows publish events, and anyone allowed can subscribe. The EDR reads them, slightly after the fact. Like a CCTV recording: very detailed, but you're watching, not holding the door.

### The callbacks to know (one line each)

| Callback | Rings when… | Can it block? |
|---|---|---|
| **Process** (`PsSetCreateProcessNotifyRoutineEx`) | A process starts or exits (step 6 in Lesson 1) | Yes |
| **Thread** (`PsSetCreateThreadNotifyRoutine`) | A thread starts or exits, **including one started in another process** | No |
| **Image load** (`PsSetLoadImageNotifyRoutine`) | An EXE or DLL is mapped into memory, before its code runs | No |
| **Handle** (`ObRegisterCallbacks`) | Someone opens a handle to a process or thread | It can **remove rights** from the handle (e.g. strip "read memory" from handles to lsass) |
| **Registry** (`CmRegisterCallbackEx`) | A registry key or value is changed | Yes |
| **File** (minifilter) | Files are created, written, renamed, deleted | Yes |

### The gap: memory has no callback

Allocating memory, writing to it, flipping it to executable: **there is no kernel callback for any of those.** The kernel never rings a doorbell when one process writes into another's memory.

That gap is filled by one special ETW feed: **ETW Threat-Intelligence (ETW-TI)**.
- The kernel itself publishes it, from inside the memory functions. So malware in user mode **can't switch it off** by patching anything.
- It reports events like `ALLOCVM_REMOTE` (memory allocated in another process), `WRITEVM_REMOTE` (written), `PROTECTVM_REMOTE` (permissions changed), `QUEUEUSERAPC_REMOTE` and `SETTHREADCONTEXT_REMOTE` (ways to run code without a new thread).
- **Only protected processes can subscribe** (PPL-Antimalware, Lesson 6). An antivirus gets that status by shipping a special early-boot driver (**ELAM**).

### Why not just hook functions in user mode?

Older EDRs patched functions inside `ntdll.dll` in every process to watch calls. But that code lives **inside the attacker's own process**, so the attacker can undo the patch ("unhooking") or skip ntdll and call the kernel directly ("direct syscalls", Lesson 4). The same goes for user-mode ETW: patch `EtwEventWrite` to return immediately and in-process events (like .NET's) go silent.

**That's why modern sensors lean on kernel sources**, which the attacker can't touch without a kernel driver of their own (Lesson 7).

### Worked example: classic remote injection

| Attacker does | EDR sees it via |
|---|---|
| Opens the target process | **Handle callback**: asks for write-memory (`0x20`), memory-operation (`0x8`) and create-thread (`0x2`) rights |
| Allocates, writes, flips to RX | **ETW-TI**: `ALLOCVM_REMOTE`, `WRITEVM_REMOTE`, `PROTECTVM_REMOTE` |
| Starts a thread there | **Thread callback**: creator ≠ owner, start address in unbacked memory |

The hardest steps to see are the memory ones, because only ETW-TI covers them. And if the attacker never creates a thread, ETW-TI still reports the alternatives: `QUEUEUSERAPC_REMOTE` (APC injection), `SETTHREADCONTEXT_REMOTE` (thread hijacking), `MAPVIEW_REMOTE` (mapping instead of writing).

### Quiz

1. Which data source reports one process writing into another process's memory: a kernel callback or ETW-TI?
2. Why can't malware just switch ETW-TI off the way it can patch user-mode ETW?
3. The thread callback fires for a new thread. What two things would make you suspicious of it?

<details>
<summary><b>Answers, in depth</b></summary>

**Q1. ETW-TI.** There's no kernel callback for memory operations. ETW-TI is emitted from inside the kernel's own implementations of the memory and thread functions (`NtAllocateVirtualMemory`, `NtWriteVirtualMemory`, `NtProtectVirtualMemory`, `NtMapViewOfSection`, `NtQueueApcThread`, `NtSetContextThread` and others). It separates *remote* events (one process acting on another) from *local* ones. Not every local event is enabled by default, because they're so frequent.

**Q2. Because it's published by the kernel, not by code inside the malware's process.** User-mode ETW is written through `ntdll!EtwEventWrite`, a function in the malware's own address space, so the malware can overwrite it with `ret`. ETW-TI events are raised inside the kernel's implementation of the call, and user-mode code can't write kernel memory.

To blind it, an attacker needs kernel write access, typically through a vulnerable driver (Lesson 7). Then they can clear the provider's "enabled" state in kernel memory. And because only PPL-Antimalware processes can subscribe, ordinary malware can't even read the feed.

**Q3.**
1. **It's a remote thread**: the process creating it isn't the process the thread belongs to.
2. **Its start address is in unbacked memory**: private or mapped executable memory with no file behind it.

Bonus points:
- A start address **exactly at `LoadLibraryA/W`** is classic DLL injection: the thread's argument is the path of the DLL to load. That address is backed (it's in kernel32), but the pattern is still suspicious.
- Check `Win32StartAddress` (the address tools display), not `StartAddress`, which is usually the generic `ntdll!RtlUserThreadStart`.

</details>

---

## Lesson 4: Syscalls, and how call stacks catch attackers who skip the hooks

Lesson 3 ended with "attackers skip ntdll and call the kernel directly." This lesson explains what that means, and how call-stack telemetry catches it anyway.

### What a syscall is

User-mode code can't do anything important itself. To allocate memory or open a file, it asks the kernel. That request is a **system call (syscall)**.

Every Windows API call ends up in a tiny function in `ntdll.dll` called a **stub**. On 64-bit Windows each one looks like this:

```
NtAllocateVirtualMemory:
    mov  r10, rcx
    mov  eax, 0x18     ; the SYSCALL NUMBER: which kernel function to run
    syscall            ; jump into the kernel
    ret
```

The number in `eax` is the **system service number (SSN)**. It tells the kernel *which* function you want. These numbers change between Windows versions.

### The cat-and-mouse game

**Round 1: EDR hooks ntdll.** The EDR overwrites the start of these stubs to jump into its own code first, so it can inspect every call.

**Round 2: attacker uses direct syscalls.** The attacker copies the stub into their own code (`mov eax, SSN; syscall`) and never touches ntdll's hooked version. To find the right SSN at runtime, tricks like **Hell's Gate** read the numbers out of ntdll.

**Round 3: EDR checks where the syscall came from.** When the kernel receives a syscall, it knows the **return address**: where execution will go back to. Legitimately that's always inside `ntdll.dll`. If it's inside the malware's own memory, that's a **direct syscall**, and it's easy to flag.

**Round 4: attacker uses indirect syscalls.** The attacker sets up the registers, then **jumps to the real `syscall` instruction inside ntdll**. Now the return address is inside ntdll, and it looks clean.

**Round 5: EDR looks at the whole call stack.**

### Call stacks

A **call stack** is the chain of "who called whom" that led to this moment, read from the top down:

```
Legitimate:                         Indirect syscall from shellcode:
  ntdll!NtAllocateVirtualMemory        ntdll!NtAllocateVirtualMemory
  kernelbase!VirtualAlloc              <unbacked memory 0x1f2a0000>   ← !!
  myapp.exe!LoadConfig                 <unbacked memory 0x1f2a0000>
  kernel32!BaseThreadInitThunk         ...
```

The top frame is ntdll in both. But one level down, the shellcode's stack shows a frame **in unbacked memory** (Lesson 2). Real programs don't call the kernel from there.

A sensor can capture a call stack alongside an event (ETW can attach one) and summarise it, for example as "this stack contains an unbacked frame." Rules then match things like *"memory made executable, and the stack contains an unbacked frame."* the EDR sensor exposes this through call-stack fields such as `process.thread.Ext.call_stack_summary`.

### How the stack is read, and how attackers fake it

- On 64-bit Windows, walking the stack needs **unwind information** stored in each EXE/DLL (the **`.pdata`** section). Shellcode in private memory has **no `.pdata`**, which is part of why unbacked frames stand out.
- Attackers try **stack spoofing**: faking return addresses so the stack looks like it passes through legitimate DLLs.
- The hardware defence is **CET shadow stacks**: the CPU keeps a second, protected copy of return addresses, and a `ret` that doesn't match crashes the program. That breaks return-address spoofing (in programs that opt in).

### The whole story in one line

**Hooks → direct syscalls → return-address check → indirect syscalls → call-stack check → stack spoofing → CET.** If you can tell this chain in order, you've answered most "how do you detect syscall evasion?" questions.

### Quiz

1. What does the number in `eax` in a syscall stub tell the kernel?
2. Why does an indirect syscall beat a simple "is the return address in ntdll?" check?
3. In a call stack, what makes a frame "unbacked", and why is that suspicious?

<details>
<summary><b>Answers, in depth</b></summary>

**Q1. Which kernel function to run.** It's the **system service number (SSN)**: an index into the kernel's table of system-call functions (`KiServiceTable`, reached through `KeServiceDescriptorTable`). When the `syscall` instruction runs, the CPU jumps to the kernel's entry point (`KiSystemCall64`). That code reads `eax`, looks up the entry, and calls the matching kernel function, such as `NtAllocateVirtualMemory`.

What interviewers want to hear:
- **SSNs change between Windows builds**, so malware can't hard-code them reliably. It has to find them at runtime.
- **How it finds them:** the ntdll stubs are in SSN order. Sort the `Zw*` exports by address and their position is the SSN; that's the FreshyCalls / SysWhispers2 trick. Hell's Gate instead reads the `mov eax, <SSN>` bytes straight out of the stub. If the EDR has overwritten those bytes with a hook, Halo's Gate reads a neighbouring stub and adds or subtracts 1.
- **Graphics and window calls** go to a second table (the "shadow" table, through `win32u.dll`).

**Q2. It fools the top frame, but not the whole stack.** The `syscall` instruction saves the address of the next instruction, and the kernel uses it to know where to return. With a **direct** syscall, the `syscall` instruction sits in the malware's own memory, so the saved address points there. That's easy to flag.

With an **indirect** syscall, the malware sets up `r10` and `eax` itself, then **jumps** to the real `syscall` instruction inside ntdll's stub. The saved address now points into ntdll, right after `syscall`, exactly like a legitimate call. A check that looks at that **single address** passes.

The evidence is still there, **one level up the stack**. After the kernel returns, ntdll's `ret` goes back to whatever address is on the stack, which is the malware's code. So:
- **The next frame is unbacked**, or in an unusual module.
- **The expected middle frames are missing.** A real `NtAllocateVirtualMemory` call normally comes through `kernelbase!VirtualAlloc`. Here, ntdll is called straight from unknown code.
- **Possible mismatch:** if the malware borrows the `syscall` instruction from a *different* stub (for example, `NtClose`'s), the stub the return address belongs to doesn't match the SSN in `eax`. A sensor can check for that. Careful malware borrows the matching stub to avoid it.

**Q3. Its return address is in memory with no file behind it.** Each frame in a call stack is a return address. The sensor asks: **which memory region holds this address, and what type is it?** If it's `MEM_IMAGE` (an EXE or DLL loaded from a file on disk), the frame is **backed**, and the sensor can name it, like `kernelbase.dll+0x1234`. If it's **private** memory, or mapped memory that isn't an image, no file stands behind it. That frame is **unbacked**.

Why that's suspicious:
- Normal code arrives through the loader, from files. Code in private memory was **written there at runtime**, which is what shellcode and reflective loaders do.
- Unbacked code has no unwind information (`.pdata`), so stack walks through it are unreliable. A stack that's cut short or looks odd is itself a signal.

The caveat that shows you know the field: **JIT compilers** legitimately run code from private memory. That includes .NET, JavaScript engines in browsers, Java and PowerShell (through .NET). Those are the main false-positive sources, so rules exclude known JIT hosts, or combine "unbacked" with something stronger. Examples: an unbacked frame **plus** memory being made executable, or **plus** a sensitive API such as `ReadProcessMemory` on lsass.

</details>

---

## Lesson 5: How DLLs load, and DLL sideloading

### What happens when a program loads a DLL

When a program calls `LoadLibrary("version.dll")`, the loader in ntdll does four things:

1. **Find the file.** Which `version.dll`? There could be several on disk (the search order is below).
2. **Map it into memory** as an image. ★ **The image-load callback fires here**, before any of the DLL's code has run.
3. **Wire it up.** Fix addresses if it couldn't load at its preferred address (relocations), and load the DLLs *it* needs (imports).
4. **Run its `DllMain`.** This runs while the loader holds a lock (the **loader lock**), so `DllMain` is supposed to stay small. Malicious DLLs usually just **start a new thread** there, and the payload runs in that thread once the lock is released.

The important point: **a DLL's code runs as soon as it loads**, before the program uses it for anything.

### The search order: where Windows looks

When the name isn't a full path, Windows checks, in order:

```
0. Special cases: already loaded? API set? KnownDLLs? (and a few others)
1. THE APPLICATION'S OWN FOLDER     ← the problem
2. C:\Windows\System32
3. C:\Windows\System
4. C:\Windows
5. The current directory
6. Folders in PATH
```

The application's folder comes **before System32**. So if `program.exe` loads `version.dll` by name, a `version.dll` placed next to `program.exe` wins.

**KnownDLLs** are the exception. Core DLLs like `kernel32.dll` and `ntdll.dll` are pre-loaded by Windows at boot and always come from System32, so they **can't be hijacked by name**. Attackers target the ones that aren't on that list: `version.dll`, `dbghelp.dll`, `winmm.dll`, `mscoree.dll`.

### DLL sideloading

1. Take a **legitimate, signed EXE** that loads a DLL by name.
2. Put it in a folder next to a **malicious DLL with the expected name**.
3. Run the EXE. It loads the malicious DLL from its own folder, and the payload runs **inside a signed, trusted process**.

To keep the program from crashing, the malicious DLL often **copies every function name the real DLL offers** ("exports") and passes calls through to the real one (a "proxy DLL").

**Why attackers like it:** the process doing the bad things is **signed by a trusted vendor**. Rules or analysts who trust signed processes look right past it.

### Case study: from a big rule to a sensor-side label

the vendor's research team described this evolution in *"From 88 lines to 1: Detecting DLL hijacking with an EDR sensor"* (Interviewer 3 (detection engineering)). The campaign in that post sideloaded a fake `mscoree.dll` (mirroring the real DLL's exports) into Microsoft's signed `vb7to8.exe`, then used process hollowing to run an infostealer (Lesson 9 walks through it).

**Before (one big rule):** a list of thousands of DLL names known to be abusable, plus folder exclusions, signature checks and "the DLL was created in the last 15 minutes." That rule was hard to maintain and slow to evaluate, and **every new abusable DLL meant editing the rule**.

**After (the sensor v9.5+):** the **sensor** does the work and labels each DLL load. If a DLL is **not signed by Microsoft**, but its **name matches a real Windows system DLL** (from an inventory the sensor keeps of system DLLs), the event gets:

```
dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

The rule becomes one condition:

```eql
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

**The lesson to take away:** *move complexity out of the rule and into the sensor.* New abusable DLLs need no rule change, the rule is cheap to run, and maintenance drops.

### The follow-ups to expect

**"How would you bypass it?"**
- Hijack a DLL name that **isn't a Windows system DLL**: one that only belongs to that application.
- Use a **signed but vulnerable** third-party DLL.
- Avoid a normal DLL load entirely: **load the code by hand** (reflective loading), so no load event fires.

**"How would you catch those?"** Look at **how common** the combination of process, DLL name and folder is across your fleet (rare = suspicious). Flag **signed programs running from user-writable folders** (Downloads, AppData). Use the memory checks from Lesson 2 to catch hand-loaded code.

**"What does the sensor have to cache, and what does that cost?"** The list of system DLL names (built at startup, refreshed after Windows updates), and signature check results (cached per file, so each file is verified once, not on every load).

**How developers prevent it:** load DLLs by full path, or tell Windows to search only System32 (`SetDefaultDllDirectories` / `LOAD_LIBRARY_SEARCH_SYSTEM32`).

### Quiz

1. Why does a DLL placed next to an EXE get loaded instead of the real one in System32?
2. What two facts does the sensor check before labelling a load "DLL Hijack: Masquerading"?
3. Give one way an attacker could get around that label.

<details>
<summary><b>Answers, in depth</b></summary>

**Q1. Because the application's folder is searched before System32.** When a program loads a DLL by name only (not a full path), and the DLL isn't already loaded, an API set or a KnownDLL, Windows looks in the application's own folder first. A DLL with the right name there wins.

Two details that show depth:
- **KnownDLLs can't be hijacked this way**: they're pre-mapped at boot from System32 (as section objects in `\KnownDlls`) and used regardless of what's in the folder.
- **Delay-loaded DLLs** are only loaded the first time one of their functions is called, so a hijack can trigger long after the program started, not just at launch.

**Q2.**
1. **The DLL is not signed by Microsoft.**
2. **Its file name matches a genuine Windows system DLL**, from an inventory of system DLLs the sensor keeps.

Together they mean "something is pretending to be a Windows DLL." Neither is enough alone: plenty of legitimate DLLs are unsigned, and system DLL names are loaded all the time from System32.

*False-positive guidance:* unsigned is suspicious but not proof, and installers legitimately run from AppData or ProgramData. Make exclusions narrow (publisher + path + loading process), and check how common the combination is in your environment.

**Q3.** Any one of these:
- **Hijack an application-specific DLL name** that isn't in the system inventory. The name check never matches.
- **Use a legitimately signed DLL that has its own weakness** (for example, one that loads a further DLL from a path the attacker controls). The signature check passes.
- **Skip the loader**: reflective loading or module stomping puts code in memory without a normal DLL load event.

Then name the counter: rarity of the (process, DLL name, path) combination, rules for signed binaries running from user-writable folders, and memory scanning for code with no file behind it.

</details>

---

## Lesson 6: Protected processes, VBS and HVCI

### The problem: admin is too powerful

On plain Windows, an administrator with `SeDebugPrivilege` can open **any** process with full rights. That means an attacker who gets admin can:
- read `lsass.exe`'s memory and steal credentials, and
- kill or tamper with the antivirus.

Windows added two layers to fix that: **protected processes** (a rule enforced by the kernel) and **virtualisation-based security** (rules enforced by the hypervisor, which even the kernel can't break).

### Layer 1: Protected Process Light (PPL)

Every process has a **protection level** stored in its EPROCESS (`PS_PROTECTION`). It has two parts:
- **Type**: none, Protected Light (PPL), or Protected (full PP)
- **Signer**: who vouched for it. From lowest to highest: Authenticode, CodeGen, **Antimalware**, **Lsa**, Windows, WinTcb, WinSystem

**The rule:** a process can open a protected process with full rights **only if its own level is equal or higher** (it "dominates"). Everything else, **including SYSTEM and admins with SeDebugPrivilege**, gets only limited rights, such as "query basic information." No reading memory, no writing, no terminating.

Protected processes also only load DLLs signed at a suitable level, so you can't just inject a DLL into them.

**How an antivirus becomes PPL-Antimalware:**
1. The vendor ships an **ELAM** (Early Launch Anti-Malware) driver, signed by Microsoft. Its resources list the certificate hashes the vendor's service binaries are signed with.
2. The service is started as a protected antimalware service (`SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT`).
3. Now malware running as admin **can't kill or tamper with it**, and it can **subscribe to ETW-TI** (Lesson 3).

**LSA protection:** turning on `RunAsPPL` makes `lsass.exe` run as PPL-Lsa. Credential dumpers running as admin can no longer read its memory.

**How attackers get around PPL:** mostly with a **vulnerable kernel driver** (Lesson 7). From the kernel they can simply overwrite the `Protection` byte in EPROCESS: zero it on lsass, or raise it on their own process. Older user-mode tricks (PPLdump, PPLFault) existed but have largely been patched.

### Layer 2: VBS, the hypervisor as referee

**Virtualisation-Based Security (VBS)** uses Hyper-V to split the machine into two worlds:
- **VTL0**: normal Windows, including the normal kernel.
- **VTL1**: a small **Secure Kernel** and a few trusted processes ("trustlets").

Even code running in the VTL0 kernel **can't read or change VTL1 memory**. The hypervisor enforces this using the CPU's second-level page tables, which the kernel doesn't control.

Three features build on it:

| Feature | What it protects | Effect on attackers |
|---|---|---|
| **HVCI** (Memory Integrity) | Kernel code. A kernel page can't be writable and executable at the same time, and only signed code can become executable | A kernel exploit or vulnerable driver **can't run its own unsigned code in the kernel** |
| **Credential Guard** | Secrets. NTLM hashes and Kerberos keys live in `LsaIso.exe` in VTL1 | Dumping lsass **doesn't yield those secrets** |
| **KDP** (Kernel Data Protection) | Selected kernel data, made read-only by VTL1 | Specific security settings can't be overwritten even with a kernel write |

### What HVCI does *not* stop

HVCI protects **code**, not most **data**. An attacker with a kernel write primitive (from a vulnerable driver) can still change ordinary kernel data:
- set lsass's `Protection` to 0,
- zero the EDR's entries in the kernel callback arrays (Lesson 7),
- swap a process's token for SYSTEM's.

These are called **data-only attacks**, and they're why BYOVD is still popular even on HVCI systems. Microsoft's answer is the **vulnerable driver blocklist** (on by default with HVCI and on Windows 11 22H2+), which stops known-bad drivers from loading in the first place.

### Quiz

1. Why can't an admin with `SeDebugPrivilege` read lsass's memory when `RunAsPPL` is on?
2. What does HVCI stop a vulnerable-driver attacker from doing, and what can they still do?
3. How does an antivirus get to run as PPL-Antimalware?

<details>
<summary><b>Answers, in depth</b></summary>

**Q1. Because the kernel checks protection levels before it checks privileges.** With `RunAsPPL`, lsass runs as PPL with the Lsa signer. When any process asks for a handle to it, the kernel compares protection levels: the caller must be protected at an equal or higher level. An ordinary admin process isn't protected at all, so it only gets limited rights (like `PROCESS_QUERY_LIMITED_INFORMATION`), and `PROCESS_VM_READ` is refused. `SeDebugPrivilege` overrides security descriptors, not protection levels.

*Bypass and detection:* the practical bypass is a kernel driver that writes 0 to lsass's `EPROCESS.Protection`, or a driver that reads its memory directly. So you watch for **vulnerable driver loads**, **new kernel-driver services**, and any handle to lsass with read rights from an unexpected process.

**Q2. HVCI stops new unsigned code from running in the kernel.** The hypervisor enforces that a kernel page is never writable and executable at once, and that only signed code is marked executable. So a vulnerable driver can't be used to load a rootkit or run shellcode in the kernel.

**It can still read and write most kernel data.** That allows data-only attacks: removing process protection, zeroing EDR callback entries, disabling ETW-TI's "enabled" state, or swapping tokens. Defences against those are KDP (for specific data), the vulnerable driver blocklist, and EDR self-checks (Lesson 7).

**Q3. Through an ELAM driver.**
1. The vendor gets an **Early Launch Anti-Malware driver** signed by Microsoft (this requires being part of Microsoft's antimalware programme).
2. That driver's resources declare the **certificate hashes** allowed for the vendor's user-mode service.
3. The service is registered to launch as **protected antimalware** (`SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT`), and Windows checks its signature against the ELAM list.

What it gets: **tamper resistance** (admins can't kill it, inject into it or read its memory) and the right to **consume ETW-TI**. That's a big part of why an EDR wants to be PPL.

</details>

---

## Lesson 7: Drivers, BYOVD and EDR killers

### Why attackers want a driver

Lessons 3 and 6 kept ending with "unless the attacker gets into the kernel." Kernel code can do anything: kill protected processes, blind callbacks, read any memory. The way in is a **kernel driver**.

But Windows only loads **signed** drivers. Since Windows 10 1607, new drivers need **Microsoft's attestation signature**, which attackers can't easily get. Older drivers signed under the previous rules **still load**, though.

**BYOVD (Bring Your Own Vulnerable Driver):** bring an old, legitimately signed driver that has a security bug, load it, and use the bug to get kernel powers. The driver is "legitimate," so signature checks pass.

### How user-mode programs talk to a driver

```
 USER MODE                                    KERNEL MODE (the driver)
 h = CreateFile("\\.\Foo")       ─────────►   device object \Device\Foo
 DeviceIoControl(h, IOCTL_CODE,               (linked as \??\Foo)
                 inBuf, outBuf)  ─────────►   IRP_MJ_DEVICE_CONTROL handler:
                                                switch (IoControlCode) {
                                                  case 0x222004: ... read memory
                                                  case 0x222008: ... kill process
                                                }
```

- In `DriverEntry`, the driver fills in a table of handler functions (`MajorFunction[...]`) and creates a **device** that user-mode programs can open.
- A program opens the device and sends **IOCTLs** (I/O control codes) with input and output buffers.
- An IOCTL code packs four fields: device type, function number, **transfer method** and required access.

The **transfer method** matters for bugs:

| Method | How buffers are passed | Risk |
|---|---|---|
| `METHOD_BUFFERED` | The kernel copies data into a safe kernel buffer | Low |
| `METHOD_IN/OUT_DIRECT` | Locked memory pages (an MDL) | Medium |
| **`METHOD_NEITHER`** | **Raw user-mode pointers** handed to the driver | High: the driver must validate them itself, and often doesn't |

### Reversing a driver for BYOVD potential

1. Find `DriverEntry`, then the function stored for `IRP_MJ_DEVICE_CONTROL`.
2. Map out its **switch on the IOCTL code**: each case is one feature the driver offers.
3. Look for dangerous features reachable from user input:
   - **Physical memory access**: `MmMapIoSpace`, or mapping `\Device\PhysicalMemory`
   - **Arbitrary read/write**: `memcpy` to or from an address the caller supplies
   - **CPU register writes**: `__writemsr`
   - **Process killing**: `ZwOpenProcess` + `ZwTerminateProcess` on a PID the caller supplies (an "EDR killer")
4. Check **who can open the device**. Was it created with a restrictive ACL (`IoCreateDeviceSecure`)? Without `FILE_DEVICE_SECURE_OPEN`, the ACL may not apply to paths under the device name, a classic bug.

### What attackers do with kernel access

**Kill the EDR outright.** A driver can terminate any process from the kernel, protected or not. This is the simplest "EDR killer."

**Blind the EDR without killing it** (stealthier, because the EDR looks healthy):
- **Remove its callbacks.** The kernel keeps registered process-creation callbacks in an array (`PspCreateProcessNotifyRoutine`, up to 64 entries). Each entry is a pointer with a reference count packed into its **low 4 bits** (`EX_FAST_REF`), so you mask those off to get the real pointer. It points to a small block whose second field (offset `0x8`) is the callback function. Zero the EDR's entry and it never hears about new processes again. Thread and image-load callbacks have similar arrays.
- **Disable ETW-TI** by clearing the provider's "enabled" state in kernel memory.

**Other data-only attacks** (all still possible under HVCI, Lesson 6):
- Clear `EPROCESS.Protection` on lsass, then dump it.
- Copy SYSTEM's token pointer into your own process (privilege escalation).
- Set the current thread's **`PreviousMode`** to KernelMode. The kernel only checks pointers for calls coming from user mode, so normal APIs like `NtWriteVirtualMemory` will then write anywhere in kernel memory.

In WinDbg you can look at the callback array yourself:
```
dps nt!PspCreateProcessNotifyRoutine L40
```

### How defenders fight back

- **Prevent the load**: the vulnerable driver blocklist, plus rules on driver loads (known-vulnerable hashes or certificates, drivers written to disk shortly before loading).
- **Watch the setup**: a new kernel-driver service (`sc create ... type= kernel`, System event **7045**), or calls to `NtLoadDriver`.
- **Self-checks**: the EDR periodically verifies its own callbacks are still registered.
- **Notice the silence**: a host that suddenly stops sending process events while still online is a signal in its own right.

### Quiz

1. Why do attackers bring an old driver instead of writing their own?
2. Which IOCTL transfer method is the classic source of bugs, and why?
3. Name two ways an EDR killer can blind an EDR without stopping its process, and one way to notice.

<details>
<summary><b>Answers, in depth</b></summary>

**Q1. Because Windows only loads signed drivers, and new drivers need Microsoft's signature.** Since Windows 10 1607, new kernel drivers must be attestation-signed through Microsoft. An attacker can't easily get their own malicious driver signed. But old drivers signed under earlier rules (or legitimately attestation-signed drivers that happen to be buggy) still load. If one of them exposes a dangerous feature, like reading physical memory or killing any process, the attacker borrows it. The signature is genuine; it's the driver's behaviour that's the problem.

*Counter:* the vulnerable driver blocklist (by hash and certificate), detection rules on the load itself, and HVCI to limit what the driver can achieve.

**Q2. `METHOD_NEITHER`.** With the other methods, the I/O manager copies or locks the caller's buffers, so the driver works with memory the kernel has already validated. With `METHOD_NEITHER`, the driver receives the **raw user-mode pointers**. It must check them itself (`ProbeForRead`/`ProbeForWrite` inside a `try/except`), and handle the user changing the buffer while the driver is reading it. Drivers that skip those checks can be tricked into reading or writing kernel addresses the attacker chose.

**Q3.** Two blinding techniques:
1. **Zero the EDR's entries in the kernel callback arrays** (process, thread, image-load). The EDR's driver stays loaded but is never called again.
2. **Disable ETW-TI** (clear the provider's "enabled" state), so memory and thread events stop. Others: remove its `ObRegisterCallbacks` registration, or detach its file-system minifilter.

How to notice:
- The EDR **self-checks** its registrations and reports when one disappears.
- The backend notices **telemetry going quiet** from a host that's still online.
- Earlier in the chain: alert on the **vulnerable driver being loaded**, or on a new kernel-driver service being created.

</details>

---

## Lesson 8: IRQL, APCs and APC injection

### IRQL: how urgent is the CPU's current work?

Every CPU core always runs at an **IRQL** (Interrupt Request Level), a number that says how urgent its current work is. Code can only be interrupted by something *more* urgent.

| IRQL | Name | What runs here |
|---|---|---|
| 0 | `PASSIVE_LEVEL` | Normal threads, user-mode code, most driver code |
| 1 | `APC_LEVEL` | Asynchronous procedure calls (below) |
| 2 | `DISPATCH_LEVEL` | **The scheduler** and deferred work (DPCs) |
| 3+ | DIRQL, HIGH_LEVEL | Hardware interrupts |

**The rule that matters:** at `DISPATCH_LEVEL` and above, **the scheduler can't run**, so code there **can't wait** for anything. Reading memory that has been paged out to disk requires waiting for the disk. So **touching pageable memory at DISPATCH_LEVEL crashes the machine**, with bugcheck `IRQL_NOT_LESS_OR_EQUAL` (0xA) or `DRIVER_IRQL_NOT_LESS_OR_EQUAL` (0xD1).

*Why a detection engineer cares:* EDR callbacks run in the context of the thread doing the action, and that thread waits for them. Every millisecond a callback spends adds delay to every process start or DLL load on the machine. Heavy work (hashing files, verifying signatures) is usually cached or handed off to a worker thread. That's the "what does it cost the sensor?" question.

### DPCs: deferred work

A **DPC** (Deferred Procedure Call) is work queued to run soon at `DISPATCH_LEVEL`. Hardware interrupts do the bare minimum and queue a DPC for the rest. Timers use them too.

### APCs: "run this in that particular thread"

An **APC** (Asynchronous Procedure Call) is a function queued to run **in the context of one specific thread**.
- **Kernel APCs**: used by Windows itself, for example to finish I/O in the thread that started it, or to suspend a thread.
- **User APCs**: run in user mode, but **only when the thread enters an alertable wait**: it calls `SleepEx`, `WaitForSingleObjectEx` with "alertable" set, or similar. A busy thread that never waits alertably never runs them.
- **Special user APCs** (Windows 10 1809+, `NtQueueApcThreadEx2`) run **without** an alertable wait.

### APC injection

APCs give attackers a way to run code in another process **without creating a new thread**, so the thread-creation callback (Lesson 3) never fires:

1. Allocate and write the shellcode into the target (same as Lesson 3).
2. Queue a user APC pointing at it to one or more of the target's threads (`QueueUserAPC` / `NtQueueApcThread`).
3. Wait for one of those threads to enter an alertable wait.

Step 3 is unreliable, which led to **Early Bird** injection:

1. Create a new process **suspended** (Lesson 1, step 5: its initial thread hasn't started).
2. Write the shellcode into it and queue an APC to that initial thread.
3. Resume it. While the thread initialises (step 7 in Lesson 1, `LdrInitializeThunk`), ntdll processes pending APCs, so the shellcode runs **before the program's entry point**, and before some user-mode EDR hooks are in place.

### Detecting it

- **ETW-TI `QUEUEUSERAPC_REMOTE`**: one process queued an APC into another.
- **The APC's target address is unbacked** (private executable memory).
- **The Early Bird pattern**: a process created suspended, then another process allocates and writes into it (`ALLOCVM_REMOTE`, `WRITEVM_REMOTE`), then queues an APC, then resumes it.
- The close cousin, **thread hijacking**, uses `SetThreadContext` to point a suspended thread at the shellcode instead of queuing an APC. ETW-TI reports that as `SETTHREADCONTEXT_REMOTE`.

### Quiz

1. Why can't code running at `DISPATCH_LEVEL` touch pageable memory?
2. When does a normal user APC actually run?
3. Why does Early Bird inject into a brand-new suspended process instead of an existing one?

<details>
<summary><b>Answers, in depth</b></summary>

**Q1. Because paging memory in requires waiting, and nothing can wait at `DISPATCH_LEVEL`.** If memory has been paged out to disk, touching it causes a page fault. Handling that fault means starting a disk read and putting the thread to sleep until it finishes, which needs the scheduler. The scheduler itself runs at `DISPATCH_LEVEL`, so at that level or above it can't switch threads, and the wait is impossible. Windows bugchecks instead: `IRQL_NOT_LESS_OR_EQUAL` (0xA), or `DRIVER_IRQL_NOT_LESS_OR_EQUAL` (0xD1) when a driver did it. Drivers must use non-paged memory for anything they touch at `DISPATCH_LEVEL`.

**Q2. When its target thread enters an alertable wait.** For example `SleepEx(..., TRUE)`, `WaitForSingleObjectEx(..., TRUE)`, `MsgWaitForMultipleObjectsEx` with the alertable flag, or a call to `NtTestAlert`. Until then the APC just sits in the thread's queue. The exception is the **special user APC** (Windows 10 1809+), which is delivered without waiting for an alertable state.

*Interview angle:* that's why APC injection into existing processes often targets **many threads at once**, hoping one of them waits alertably. Each extra APC is another `QUEUEUSERAPC_REMOTE` event, which makes it noisier.

**Q3. Because a new thread is guaranteed to process APCs, and it does so before the program, and some defences, start.** A brand-new process's initial thread runs ntdll's initialisation code (`LdrInitializeThunk`) before the program's entry point, and that code processes the thread's pending APCs. So queuing the APC while the process is suspended guarantees it runs, early, without waiting for an alertable state.

It also runs **before the program's own code**, and possibly before user-mode EDR hooks are installed in that process. The payload also hides inside a process with a legitimate-looking name and path.

*Detection:* the sequence itself. A process created suspended by an unusual parent, then remote allocation and writes into it, then a remote APC, then a resume. Every step after the creation is visible through ETW-TI.

</details>

---

## Lesson 9: Putting it together: one attack, end to end

Interviewers often ask you to **walk one technique or campaign from start to finish**: what the attacker does, what Windows does underneath, what the sensor sees, how you'd detect it, how the attacker would get around that, and what you'd do next. This lesson practises that on the campaign from Lesson 5's case study (described in the vendor's research team' DLL-hijacking post).

### The campaign

```
 1. ClickFix lure: the user is tricked into pasting a command into the Run dialog
 2. PowerShell downloads and drops two files into a user-writable folder:
      vb7to8.exe   (legitimate, Microsoft-signed)
      mscoree.dll  (malicious, mirrors the real DLL's exports)
 3. vb7to8.exe runs and SIDELOADS mscoree.dll          ← Lesson 5
 4. The DLL starts PROCESS HOLLOWING into ServiceModelReg.exe
 5. The infostealer runs inside ServiceModelReg.exe
 +  The campaign also ships a vulnerable driver to kill EDRs  ← Lesson 7
```

### Process hollowing, explained

The one new technique here. Goal: run malware **inside a process whose name and path look legitimate**.

1. Start a legitimate program **suspended** (`CREATE_SUSPENDED`). Its image is mapped, but its initial thread hasn't run (Lesson 1, step 5).
2. Remove or overwrite its original code in memory.
3. Write the malware into the process (often a full PE).
4. Point the suspended thread at the malware's entry point (`SetThreadContext`), and fix up the image base in the PEB if needed.
5. Resume the thread. The process list shows `ServiceModelReg.exe`, but the code running is the infostealer.

**What it fools:** anything that trusts the process's **image path**. The kernel records which file the process was created from, and that never changes. But the code in memory no longer matches that file.

### Step by step: mechanism → telemetry → detection

| Step | What Windows sees | Detection idea |
|---|---|---|
| 1–2. ClickFix + PowerShell drop | Process creation: `explorer.exe` → `powershell.exe` with a download command; file creation events for an EXE and a DLL in a user folder | Script interpreter started from the Run dialog with download/execute patterns; executables written to user-writable folders |
| 3. Sideload | Image load: an **unsigned `mscoree.dll`** loaded by a signed Microsoft binary **from a user folder** | The sensor's **"DLL Hijack: Masquerading"** label (not Microsoft-signed + system DLL name) |
| 4. Hollowing | Process created **suspended**; ETW-TI `WRITEVM_REMOTE` and `SETTHREADCONTEXT_REMOTE` from the sideloaded process into the child | Suspended child + remote writes + thread context change from a process that just sideloaded a DLL |
| 5. Stealer runs | Memory: **executable private memory or modified image pages** in the main image; call stacks with **unbacked frames**; file reads of browser credential stores | Memory scan (Lesson 2); call-stack rules (Lesson 4); credential-store access by an unexpected process |
| +. EDR killer | Driver service creation (event 7045); **driver load** of a known-vulnerable driver; then EDR process termination or callbacks disappearing | Vulnerable driver blocklist; driver-load rules; self-checks and "telemetry went quiet" (Lesson 7) |

### Where to put your effort

**Layer the detections, so the attacker has to beat all of them.** The earliest reliable point is usually the best one:
- **Step 3 (the sideload)** happens before any payload runs, and the masquerading label catches it with a cheap rule.
- **Step 4 (the hollowing)** is caught by kernel-sourced telemetry (ETW-TI), which the attacker can't patch from user mode.
- **The driver** must be stopped **before** it loads, because once it's running it can blind everything after it.

### Bypass and counter-detection

| If the attacker… | …then you rely on |
|---|---|
| Sideloads an application-specific DLL (no masquerading label) | Rarity of the process + DLL + path combination; signed binaries running from user folders |
| Uses module stomping instead of hollowing | Non-shared (modified) image pages; image in memory ≠ file on disk |
| Uses indirect syscalls for the injection | Call stacks with unbacked frames (Lesson 4); ETW-TI still fires, because it's raised in the kernel |
| Uses a driver that isn't on the blocklist yet | Driver-load rules (new kernel service, driver written to disk shortly before), EDR self-checks |

### The story template

For any technique, practise saying these six beats in about five minutes:

1. **Mechanism**: what the attacker does, step by step.
2. **Internals**: which Windows mechanism makes it work (search order, suspended threads, copy-on-write...).
3. **Telemetry**: which callback or ETW event sees each step.
4. **Detection**: the rule or sensor feature you'd build, and its false positives.
5. **Bypass**: how a capable attacker gets around that.
6. **Counter**: what catches the bypass, and what it costs.

### Quiz

1. Process hollowing fools which piece of information about a process, and why doesn't the kernel notice?
2. In this campaign, which single step would you make sure you detect first, and why?
3. Tell the whole campaign out loud in five minutes using the six-beat template. (No written answer: record yourself and listen back.)

<details>
<summary><b>Answers, in depth</b></summary>

**Q1. The process's image path (and its name).** The kernel records which file the process was created from, and that record is accurate: `ServiceModelReg.exe` really was the file mapped at creation. Hollowing doesn't change that record; it changes **what's in memory afterwards**, using ordinary cross-process memory and thread APIs. The kernel doesn't track whether the code in memory still matches the original file, so anything that trusts "process name + path + signature" is fooled.

What does notice:
- **ETW-TI** sees the remote writes and the `SetThreadContext` into a suspended child.
- **Memory scanning** finds the image's code pages no longer shared, or executable private memory holding a PE.
- **Call stacks** from the running payload contain unbacked frames.

**Q2. A good answer picks one step and justifies it. A strong default is the sideload (step 3)**, because:
- it's the **first point where malicious code is about to run**, so stopping it there prevents everything after it;
- the masquerading label makes the rule **cheap and precise**, with low false positives;
- it happens **before** the stealer runs and before the driver is loaded.

Then say what you'd layer behind it: the hollowing detection (kernel-sourced, hard to evade) and driver-load prevention. Detection in depth means the attacker has to beat every layer, not just one.

An equally defensible answer is **the driver load**, because once an EDR killer is running, everything later can go blind. The interviewer cares more about the reasoning than about which step you pick.

**Q3.** Use the table above as your checklist. You've done it well if you:
- named a specific Windows mechanism for each step,
- named the telemetry source (callback or ETW-TI event) for each detection,
- gave at least one false-positive source and one bypass,
- said what each layer costs the sensor.

</details>

---

## Further reading

- *Windows Internals, 7th edition* (Yosifovich, Ionescu, Russinovich, Solomon; Allievi for Part 2): the reference for everything here.
- the vendor's research team (the vendor's research blog), including *"From 88 lines to 1: Detecting DLL hijacking with an EDR sensor"*.
- `the vendor's protections-artifacts repo` on GitHub: real endpoint behaviour rules and YARA rules.
- Microsoft documentation on kernel callbacks (`PsSetCreateProcessNotifyRoutineEx`, `ObRegisterCallbacks`), protected processes and VBS/HVCI.
