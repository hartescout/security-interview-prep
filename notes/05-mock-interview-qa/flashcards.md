# Flashcards: 05 Mock interview Q&A (short model answers; full ones are in 05-mock-interview-qa.md)
# Format: Question ||| Answer

## Windows internals
What happens when you double-click an EXE? ||| ShellExecuteEx → CreateProcessW → NtCreateUserProcess: SEC_IMAGE section, EPROCESS, PEB, initial thread; process-notify fires at thread insert; csrss; LdrInitializeThunk, TLS, DllMain, BaseThreadInitThunk, entry point. Mention where EDR sees each step.
Process vs thread, and where each lives? ||| Process: VA space, handle table, token, PEB. Thread: scheduled unit with context, kernel stack, TEB, APC queues. EPROCESS/ETHREAD in kernel pool; PEB/TEB in user space.
How does an x64 syscall work and why can SSNs be resolved at runtime? ||| `mov r10,rcx; mov eax,SSN; syscall`. SSNs follow the sorted order of Zw* export addresses.
What is PPL and how does an AV become one? ||| Type + signer in EPROCESS. AV ships an ELAM driver whose resource lists cert hashes, then starts as protected antimalware light. Gets tamper resistance and ETW-TI.
Which kernel callbacks does an EDR use? ||| Process/thread/image notify, ObRegisterCallbacks, CmRegisterCallbackEx, minifilter, WFP, ETW (including ETW-TI).
What is ETW-TI and why does it matter? ||| Kernel-emitted memory/thread telemetry only PPL-Antimalware may consume. Unpatchable from user mode; backbone of injection detection.
What is a VAD and how do you find injected code with it? ||| Per-process tree of regions with type/protection/backing. Look for executable private or non-image mapped regions, image regions with private pages, and threads or frames inside them.
What happens when paged memory is touched at DISPATCH_LEVEL? ||| Page fault can't be serviced: bugcheck 0xA / 0xD1.
How does the loader resolve an import? What's a forwarder? ||| Snaps the IAT via export tables; a forwarder is an export whose RVA lies inside the export directory and names another DLL's function.
What does VBS/HVCI change for attacks? ||| VTL1 enforces kernel W^X and protects secrets (Credential Guard). BYOVD can still do data-only attacks (zero callbacks) but can't run unsigned kernel code.
How does ObRegisterCallbacks protect lsass and how is it bypassed? ||| Strips access bits at handle create/dup. Bypass: reuse an existing high-access handle, a kernel driver, or an allowlisted process; PPL considerations.
Reserve vs commit; MEM_IMAGE/MAPPED/PRIVATE? ||| Reserve = address space only; commit = charged. Image = SEC_IMAGE PE; mapped = data section; private = VirtualAlloc. AllocationProtect ≠ Protect is a loader fingerprint.
How to detect a patched or unhooked ntdll? ||| Image pages are shared copy-on-write; a write makes a private page (`QueryWorkingSetEx` Shared=0). Also on-disk compare and ETW-TI PROTECTVM on ntdll.
Where can malware persist in HKCU without admin? ||| Run/RunOnce, COM hijack (HKCR merge), `Environment\UserInitMprLogonScript`, ms-settings/file-association hijacks, `COR_PROFILER`.
How can a registry key be hidden from regedit? ||| Embedded NULs via native APIs, volatile keys, deny ACLs. Detect with native enumeration and kernel registry callbacks.
How do you extract local hashes offline? ||| SAM + SYSTEM hives; boot key from class names of `Lsa\JD/Skew1/GBG/Data`; SECURITY gives LSA secrets and DCC2.
Three memory-forensics checks for injected code? ||| malfind (private RX/RWX), ldrmodules (unlinked DLLs), modified image pages / threads starting in unbacked memory.

## Reverse engineering
First 30 minutes with an unknown x64 PE? ||| Hashes/type/packer/entropy → imports/strings/PDB/resources → capability hypothesis → entry to main (skip CRT) → undo obfuscation → ATT&CK/telemetry → detections.
How do you identify and defeat API hashing? ||| PEB walk + export parse + per-character loop. Identify algorithm from constants, reimplement, build a lookup over DLL exports, apply by script (HashDB).
Static defeat of anti-debug? ||| Find checks via imports, PEB offset accesses and rdtsc; patch branches or emulate. ScyllaHide for live debugging.
How do you find the OEP of a packed sample? ||| Tail jump to another section; ESP trick/hardware BPs dynamically; or emulate the stub and dump.
Is a driver exploitable as BYOVD? ||| DriverEntry → IRP_MJ_DEVICE_CONTROL → IOCTL switch → arbitrary R/W, MSR writes, process kill → device ACL.
What's in .pdata and why does a defender care? ||| RUNTIME_FUNCTION unwind info for stack walks. Unbacked code has none, which is what call-stack telemetry and spoof detection exploit.
How do you write a YARA rule that survives recompilation? ||| Wildcard registers/offsets on algorithm-defining code plus structural conditions; avoid campaign strings; test against goodware.

## Tradecraft
Compare hollowing, stomping, doppelgänging, herpaderping, ghosting. ||| Hollowing fools image path; stomping fools unbacked checks; the other three fool file scans at process-callback time.
Why direct/indirect syscalls and how are they caught? ||| To bypass user-mode hooks. Caught by return address not in ntdll, mismatched stacks, instrumentation callbacks.
How does sleep obfuscation work and get caught? ||| Timer/ROP chain encrypts the image while sleeping. Catch NtContinue chains, VirtualProtect cycles, unbacked sleeping stacks.
Dump LSASS on a modern box with the sensor; how is it caught? ||| MiniDump variants/handle dup/direct reads; caught by ObCallbacks, ETW-TI READVM, call stacks. PPL and Credential Guard change the outcome.
AMSI bypasses and detection? ||| Patch AmsiScanBuffer, amsiInitFailed, or HWBP+VEH patchless. Detect amsi.dll integrity, VirtualProtect on it, debug-register changes.
How does a kernel sensor see through PPID spoofing? ||| Creating process/thread in the callback differs from the attribute-specified parent.
How do BYOVD EDR killers work and how do you defend? ||| Vulnerable signed driver kills processes or zeroes callbacks. Defend with blocklist/HVCI, driver-load detection, heartbeats, integrity checks.

## Building protections
Design a protection against shellcode loaders. ||| Primitive: allocate/protect executable memory then execute from it. Sensors: ETW-TI, thread-start callbacks, call stacks, memory YARA. Then FP/evasion/rollout per the 9-step template.
Write EQL: Office spawns script host then network within 30s. ||| `sequence with maxspan=30s [process where event.type=="start" and process.parent.name : ("winword.exe","excel.exe") and process.name : ("wscript.exe","cscript.exe","mshta.exe","powershell.exe")] by process.entity_id [network where event.type=="start"] by process.entity_id`
New prevention rule kills a popular game's anti-cheat? ||| Revert to diagnostic, find the matching condition, exclude on robust attributes (signer+path+behaviour), tighten on the malicious invariant, add to the FP corpus.
How do you test and measure a rule? ||| TPs across technique variants, FP rate on large benign telemetry, robustness to mutations, performance cost, time-to-detect.
How do you detect an EDR being silenced? ||| Heartbeat gaps, WFP filters, vulnerable driver loads, callback-array integrity, killed/downgraded agent, volume drop.
Why publish rules openly? ||| Behaviour primitives stay robust; community trust and review; pushes attackers toward costlier, noisier techniques.

## Questions to ask them
Good questions to ask the interviewers? ||| Research→protections handoff; the sensor's biggest blind spot; diagnostic→prevention promotion criteria; split of driver/sensor, rule writing and research publishing work.
