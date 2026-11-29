# Tuesday Model Answers: the 8 Core Questions

Spoken-style answers to the 8 core questions in [tuesday-must-know.md](tuesday-must-know.md), each about 2 minutes out loud.

**How to study each one (about 10 minutes per question):**
1. **Read the answer out loud** once.
2. **Cover it and say the skeleton** (the one-line chain under each answer) in your own words.
3. **Read the follow-up**, try answering it, then check.
4. Next day: say the skeleton cold, then glance at the answer for anything you dropped.

You don't need to memorise the wording. If you can say the skeleton, the details come back as you talk.

---

## Q1. "I double-click notepad.exe. What happens until Notepad's own code runs, and when does our sensor first find out?"

> "When you double-click, Explorer calls **`CreateProcessW`**. That goes through **`CreateProcessInternalW`** in kernelbase, and ntdll sends it into the kernel as **`NtCreateUserProcess`**.
>
> In the kernel, Windows opens `notepad.exe` and creates an **image section** from it, the parsed, ready-to-map version of the PE file. Then it creates the **EPROCESS**, the kernel's record of the process. It maps the image and **ntdll** into the new address space, builds the **PEB**, and creates the **initial thread in a suspended state**.
>
> **That's when the sensor first finds out.** The **process-notify callback** fires when the initial thread is inserted, not when the file is opened. With the Ex version, the sensor gets the image file, the command line and the real creating process, and it can block the creation.
>
> Then the thread starts in user mode in **`LdrInitializeThunk`**. The loader resolves imports, loading each DLL, and the **image-load callback** fires for each one as it's mapped. It runs **TLS callbacks** and each DLL's **`DllMain`** under the loader lock. Finally **`BaseThreadInitThunk`** calls Notepad's entry point.
>
> Two things matter for detection. First, the gap between creating the section and the callback: **doppelgänging, herpaderping and ghosting** change or delete the file in that window, so the sensor should inspect what was mapped, not what's on disk. Second, DLL code runs **before** the program's own code, which is why **DLL sideloading** works."

**Skeleton:** CreateProcessW → NtCreateUserProcess → section, EPROCESS, map, PEB, suspended thread → **callback** → LdrInitializeThunk (imports, TLS, DllMain) → entry point → why the gap matters.

**Likely follow-up:** *"What if the attacker spoofs the parent process?"*
> "PPID spoofing uses `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` to name a different parent. But the process callback runs in the context of the **real creating thread**, so the sensor still knows who actually created it. You compare the claimed parent with the real creator, and a mismatch from an unusual process is a signal."

---

## Q2. "Classic remote injection: allocate, write, create a remote thread. What does our sensor see at each step, and which step is hardest to see?"

> "I'd walk through it step by step.
>
> First, the attacker needs a **handle** to the target with `OpenProcess`, asking for **VM_OPERATION, VM_WRITE and CREATE_THREAD**. The sensor sees that through **`ObRegisterCallbacks`**. A process asking for write-memory and create-thread rights on another process is already suspicious, and the callback can strip rights if the target is sensitive.
>
> Second, **`VirtualAllocEx`**, which becomes `NtAllocateVirtualMemory`. There's **no kernel callback for memory**. The sensor sees it through **ETW Threat-Intelligence**, as **`ALLOCVM_REMOTE`**, including the protection. RWX is a red flag.
>
> Third, **`WriteProcessMemory`**: ETW-TI **`WRITEVM_REMOTE`**. If they allocate RW and flip it, **`PROTECTVM_REMOTE`** shows that too.
>
> Fourth, **`CreateRemoteThread`**. The **thread-notify callback** fires, and two things stand out: the creating process **isn't the process that owns the thread**, and the start address is in **unbacked memory**, private executable memory with no file behind it.
>
> **The hardest steps are the memory ones**, because only ETW-TI covers them, and only a PPL-Antimalware process can consume it. That's one reason an EDR runs as a protected process."

**Skeleton:** handle callback (rights) → ETW-TI ALLOCVM / WRITEVM / PROTECTVM → thread callback (creator ≠ owner, unbacked start) → memory is hardest, only ETW-TI.

**Likely follow-up:** *"What if they never create a thread?"*
> "Then they have to make an existing thread run the code, and each way has its own ETW-TI event: **APC injection** shows as `QUEUEUSERAPC_REMOTE`, **thread hijacking** with `SetThreadContext` as `SETTHREADCONTEXT_REMOTE`, and **mapping a section** instead of writing shows as `MAPVIEW_REMOTE`. The code still has to get into memory and run, so the ETW-TI events are the most reliable signal."

---

## Q3. "What is ETW Threat-Intelligence, and why does it matter so much?"

> "ETW is Windows' event tracing system: providers publish events, and consumers subscribe. **ETW Threat-Intelligence** is a special provider that's emitted **from inside the kernel**, in the implementations of the memory and thread functions: allocating, protecting, reading and writing virtual memory, mapping views, queuing APCs, setting thread context, suspending and resuming.
>
> It matters for three reasons.
>
> First, **it covers what callbacks don't.** There's no kernel callback for memory operations, so without ETW-TI the sensor is blind to most injection steps.
>
> Second, **user mode can't patch it.** Normal ETW is written through `EtwEventWrite` in ntdll, inside the attacker's own process, so they can patch it to return immediately. ETW-TI is raised in the kernel, and user-mode code can't write kernel memory.
>
> Third, **only protected processes can consume it.** The consumer must run as **PPL-Antimalware**, which a vendor gets through an **ELAM driver** signed by Microsoft. So ordinary malware can't even read the feed.
>
> It separates **remote** events, one process acting on another, from **local** ones, and not every local event is on by default because of the volume."

**Skeleton:** kernel-emitted from memory/thread functions → covers the callback gap → can't be patched from user mode → consumer must be PPL-Antimalware (ELAM) → remote vs local.

**Likely follow-up:** *"So how would an attacker blind it?"*
> "They need kernel write access, usually through a **vulnerable signed driver**. Then they can clear the provider's enable state in kernel memory, so events simply stop. Defences: block the driver from loading in the first place with the **vulnerable driver blocklist** and driver-load rules, have the sensor **self-check** its sources, and treat a host that **goes quiet** while still online as an alert."

---

## Q4. "Direct versus indirect syscalls: what are they, and how do you detect each?"

> "Every native API call ends in a small stub in ntdll: **`mov r10, rcx`, `mov eax` with the syscall number, `syscall`, `ret`.** The number in `eax` tells the kernel which function to run, and it changes between Windows builds.
>
> EDRs used to **hook** those stubs in user mode. Attackers responded with **direct syscalls**: they put the stub in their own code and execute `syscall` themselves, so the hooks never run. To get the right numbers at runtime they use tricks like **Hell's Gate**, reading them from ntdll.
>
> Direct syscalls are detectable because when the kernel receives the call, it knows the **return address**, and legitimately that's always inside ntdll. With a direct syscall it's in the malware's memory.
>
> So attackers moved to **indirect syscalls**: they set up the registers, then **jump to the real `syscall` instruction inside ntdll**. Now the return address is in ntdll and looks clean.
>
> The way to catch that is to look at the **whole call stack**, not just the top frame. Above ntdll, the next frame is **unbacked**, or the expected `kernelbase` frame is missing, because a real call to `NtAllocateVirtualMemory` normally comes through `VirtualAlloc`. And if they borrow another function's `syscall` instruction, the stub doesn't match the number in `eax`.
>
> So: indirect syscalls fool the top frame, not the whole stack. That's why detection moved to full call stacks."

**Skeleton:** stub (mov eax SSN; syscall) → hooks → direct (return address not in ntdll) → indirect (jump into ntdll) → whole stack: unbacked frame, missing kernelbase, stub ≠ SSN.

**Likely follow-up:** *"How does malware find the syscall numbers?"*
> "The ntdll stubs are laid out in syscall-number order, so you can **sort the `Zw*` exports by address** and use their position as the number; that's the SysWhispers2 / FreshyCalls approach. **Hell's Gate** reads the `mov eax` bytes straight from the stub. If the EDR has hooked that stub and overwritten the bytes, **Halo's Gate** reads a neighbouring stub and adds or subtracts one."

---

## Q5. "How does call-stack-based detection work, and how do attackers try to beat it?"

> "A call stack is the chain of return addresses that led to an event, who called whom. ETW can **capture a stack with an event**, so for an API call or an image load, the sensor gets the stack at that moment, captured by the kernel.
>
> The sensor then classifies **each frame by the memory it sits in**. If it's in an image, an EXE or DLL loaded from disk, the frame is **backed**: you can name it, check its signature, and check whether its pages were modified. If it's in private or non-image memory, it's **unbacked**: code with no file behind it.
>
> The **shape of the stack** tells you a lot. A memory allocation whose stack goes through an unbacked frame is shellcode doing work. An lsass read whose stack goes through `dbghelp`'s `MiniDumpWriteDump` is a dump. Unbacked code also has no **`.pdata`** unwind information, so stack walks through it look odd.
>
> Attackers respond with **stack spoofing**: faking return addresses so the stack looks like it passes through legitimate DLLs, using gadgets like `jmp [rbx]`, or building synthetic frames.
>
> Defenders catch spoofing through inconsistencies: a return address that **isn't preceded by a `call` instruction**, frames that **don't unwind** correctly against `.pdata`, or modules that only appear as gadgets. And on the hardware side, **CET shadow stacks** keep a protected copy of return addresses, so return-address spoofing crashes in programs that opt in.
>
> The key point: a kernel-captured stack **can't be erased, only faked**, and faking leaves its own artifacts."

**Skeleton:** stack captured with the event → classify each frame (backed: name, signature, modified? / unbacked) → stack shape names the technique → spoofing → caught by no-call-before-return, unwind mismatch, CET.

**Likely follow-up:** *"What are the false positives for unbacked frames?"*
> "**JIT compilers**. .NET, JavaScript engines in browsers, Java, and PowerShell through .NET all legitimately run code from private memory. So you exclude known JIT hosts carefully, or require something stronger alongside the unbacked frame: memory being made executable, a sensitive API like reading lsass, or network activity from an unusual process."

---

## Q6. "Compare process hollowing, module stomping, doppelgänging, herpaderping and ghosting."

> "The useful way to compare them is **what each one fools**.
>
> **Process hollowing** fools the **image path**. You create a legitimate process suspended, replace its code in memory with your payload, point the thread at the new entry point with `SetThreadContext`, and resume. The process list shows a legitimate name and path, but the code isn't that file. You catch it because the **main image no longer matches the file**, and because ETW-TI shows **remote writes and a set-context into a suspended child**.
>
> **Module stomping** fools the **"unbacked memory" check**. You load a harmless DLL and overwrite its code with the payload, so the code looks image-backed. You catch it with **copy-on-write**: image code pages are normally shared, and writing to them makes a **private copy**, so non-shared code pages, or memory that differs from the file on disk, give it away.
>
> **Doppelgänging, herpaderping and ghosting** fool the **file scan at process-creation time**. They all use the gap between creating the image section and the process callback firing. **Doppelgänging** writes the payload inside an NTFS transaction, creates the section, then rolls the transaction back. **Herpaderping** overwrites the file after the section is created. **Ghosting** puts the file in a delete-pending state, so by the time the callback fires there's no file to scan. You catch these by inspecting **what was mapped**, not the file, and by checking the file's state: **transacted, modified after section creation, or deleted**."

**Skeleton:** hollowing → image path · stomping → unbacked check · doppelgänging / herpaderping / ghosting → file scan at callback time. For each: how it works in one line, how it's caught.

**Likely follow-up:** *"How would you detect ghosting specifically?"*
> "At process creation, check the image's **file object**: for ghosting, it's **delete-pending or already deleted**, so the process has no file on disk behind it. Supporting signals: a file created, marked for deletion and used to create a section in quick succession by the same process, and a new process whose image path no longer exists."

---

## Q7. "I hand you an unknown x64 PE. Walk me through your first 30 minutes."

> "I'd go in six steps.
>
> **One, triage**, without running anything: hashes, file type and compiler, **entropy** (above about 7 suggests packing), whether it's **signed** and by whom, **imports**, **strings**, the **PDB path** if it's there, resources, and timestamps, which are often faked. I'd also check the sections: odd names, or a section with no raw size but a big virtual size.
>
> **Two, a hypothesis** from imports and strings. `VirtualAllocEx` plus `WriteProcessMemory` suggests injection; registry Run keys suggest persistence; `WinHttp` or socket APIs suggest C2; `BCrypt` suggests crypto. A **tiny import table** is itself a clue: it probably resolves APIs dynamically.
>
> **Three, find the real code.** Skip the C runtime startup to the actual `main` or `WinMain`.
>
> **Four, undo the obfuscation.** For **API hashing**, I'd look for the PEB walk, `gs:[0x60]` then `+0x18` to the loader data, then an export-table parse, `+0x3C` then `+0x88`, and a loop hashing each name, like `ror 0xD`. I'd reimplement the hash in Python, hash every export of the common DLLs, and label the call sites with a script. For **encrypted strings**, I'd find the decrypt function, usually the one with lots of cross-references, and emulate or reimplement it. If it's **packed**, I'd find the tail jump to the original entry point, or emulate the stub and dump.
>
> **Five, map the behaviour to ATT&CK** and to what an EDR would see: which callbacks and ETW events each behaviour triggers.
>
> **Six, write detections**: a **YARA rule on stable code**, with wildcards for registers and offsets, not strings that change per build, plus a **behaviour rule** on what it actually does."

**Skeleton:** triage → hypothesis from imports/strings → skip CRT → undo obfuscation (API hashing, strings, packing) → ATT&CK + telemetry → YARA + behaviour rule.

**Likely follow-up:** *"How do you identify which hash algorithm it uses?"*
> "From the **constants and operations** in the loop. `ror 0xD` with an add is **ROR13**, the Metasploit and Cobalt Strike lineage. Multiply by 33 with a starting value of **5381** is **DJB2**. **`0x811C9DC5`** with `0x01000193` is **FNV-1a**. **`0xEDB88320`** is **CRC32**. If it's custom, I just reimplement exactly what the loop does and brute-force against export names; tools like HashDB already have most known algorithms."

---

## Q8. "How would you reverse a driver to decide whether it's usable for BYOVD?"

> "BYOVD means bringing an old, **legitimately signed but vulnerable** driver, because Windows only loads signed drivers and new ones need Microsoft's signature. So the question is: what can a user-mode program make this driver do?
>
> I'd start at **`DriverEntry`**. It fills in the driver's dispatch table, `MajorFunction`, and creates a **device** with a symbolic link that user mode can open. I'd find the handler for **`IRP_MJ_DEVICE_CONTROL`**, because that's where user-mode requests, **IOCTLs**, arrive.
>
> Inside that handler there's usually a **switch on the IOCTL code**, and each case is a feature. I'd map them all and look for dangerous ones reachable with user-controlled input: **physical memory access**, like `MmMapIoSpace` or mapping `\Device\PhysicalMemory`; **arbitrary read or write**, like a `memcpy` to an address the caller supplies; **MSR writes** with `__writemsr`; or **process killing**, `ZwOpenProcess` and `ZwTerminateProcess` on a caller-supplied PID, which is the classic EDR killer.
>
> I'd check **how buffers are passed**. `METHOD_NEITHER` hands the driver raw user pointers, and if it doesn't probe them, that's the classic bug. And I'd check **who can open the device**: whether it uses `IoCreateDeviceSecure` with a restrictive ACL, and `FILE_DEVICE_SECURE_OPEN`. If a non-admin can open it, it's even worse.
>
> Finally, impact. Under **HVCI**, the attacker can't run unsigned code in the kernel, but with read/write they can still do **data-only attacks**: zero the EDR's callback entries, clear lsass's protection, swap tokens, or flip `PreviousMode`."

**Skeleton:** why BYOVD (signing) → DriverEntry → IRP_MJ_DEVICE_CONTROL → IOCTL switch → dangerous features (physical memory, arbitrary R/W, MSR, kill process) → METHOD_NEITHER + device ACL → impact under HVCI (data-only attacks).

**Likely follow-up:** *"How do we defend against it?"*
> "Layers. **Stop the load**: the vulnerable driver blocklist, plus rules on driver loads, known-bad hashes and certificates, and drivers written to disk shortly before loading. **Watch the setup**: a new kernel-driver service, System event **7045**, or `NtLoadDriver` calls. **Limit the damage**: HVCI and KDP. And **notice tampering**: the sensor self-checks its callbacks, and the backend alerts when a host's telemetry **goes quiet** while it's still online."
