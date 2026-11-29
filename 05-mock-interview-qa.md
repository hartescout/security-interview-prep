# 05 — Mock Interview Q&A

Cover the answer, say yours out loud (about 2 minutes), then compare. ★ marks a likely deeper follow-up.

## Windows internals

**Q1. What happens, end to end, when you double-click an EXE?** ★
Explorer calls `ShellExecuteEx` → `CreateProcessW` → `NtCreateUserProcess`. The kernel opens the file and creates a SEC_IMAGE section, then creates EPROCESS, maps the image and ntdll, builds the PEB and the initial thread (suspended). Process-notify callbacks fire when that thread is inserted. csrss is notified, and the thread resumes in `LdrInitializeThunk`. The loader maps imports, runs TLS callbacks and DllMains, and then `BaseThreadInitThunk` calls the entry point. Mention where the EDR sees it: process callback, image-load callbacks for each DLL, ETW.

**Q2. Difference between a process and a thread? Where do they live in memory?**
A process is a container: VA space (VADs, page tables), a handle table, a token, and the PEB in user space. A thread is the scheduled unit: context, kernel stack, TEB, APC queues. EPROCESS/ETHREAD are in kernel pool; PEB/TEB are in user space.

**Q3. How does a syscall work on x64? Why can SSNs be resolved at runtime?**
See 01 §5. SSNs follow the sorted order of the Zw* export addresses, and each stub contains `mov eax, SSN`.

**Q4. What is PPL and how does an AV become one?** ★
Protection type plus signer level stored in EPROCESS, and access between protected processes depends on which level dominates. The AV ships an ELAM driver whose resource lists the certificate hashes for its service binary, then starts the service as `SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT`. That gives it tamper resistance and lets it consume ETW-TI.

**Q5. Name the kernel callbacks an EDR uses and what each gives you.** See 01 §12.

**Q6. What is ETW-TI and why does it matter?** ★
A kernel-emitted provider covering memory and thread manipulation APIs. Its consumers must be PPL-Antimalware. User-mode patching can't blind it, so it's the backbone of injection detection.

**Q7. What is a VAD? How would you find injected code?**
A per-process tree of memory regions with type, protection and backing. Look for executable regions that are private or mapped-but-not-image, image regions with private (modified) pages, and threads whose start address or stack frames sit in those regions.

**Q8. Explain IRQL. What happens if you access paged memory at DISPATCH_LEVEL?**
A page fault can't be serviced at DISPATCH, so you get bugcheck 0xA / 0xD1.

**Q9. How does the loader resolve an import? What's a forwarder?** See 01 §2 and §14.

**Q10. What is VBS/HVCI and how does it change attacks?**
VTL1 enforces W^X on kernel code and protects secrets (Credential Guard) and data (KDP). BYOVD can still read and write data (e.g. zero callback arrays) but can't run unsigned kernel code. Data-only attacks remain possible.

**Q11. How does ObRegisterCallbacks protect lsass, and how is it bypassed?**
It strips access bits at handle create or duplicate time. Bypasses: reuse an existing handle with enough rights from another process (dup from a process that already has one; note the callback also fires on dup), use a kernel driver, or get a process the callback allowlists to do the read. Also PPL considerations.

**Q11a. Reserve vs commit? What are MEM_IMAGE, MEM_MAPPED and MEM_PRIVATE?** See 01 §3.2. Bonus points: `AllocationProtect` vs `Protect` as a loader fingerprint.

**Q11b. How would you detect that ntdll has been patched or unhooked in a process?** ★
Image pages are copy-on-write and shared. A write creates a private page, so `QueryWorkingSetEx` shows `Shared=0` on .text. You can also compare against the on-disk image (relocated), or watch ETW-TI PROTECTVM on ntdll. See 01 §3.6.

**Q11c. Where can malware persist in the registry without admin rights?** HKCU Run/RunOnce, HKCU COM hijacks (HKCR merging), HKCU `Environment\UserInitMprLogonScript`, file-association/`ms-settings` hijacks, and `COR_PROFILER` in HKCU\Environment. See 01 §8.6.

**Q11d. How can a registry key be hidden from regedit?** ★ Embedded NULs in names created through the native API (counted `UNICODE_STRING`). Also volatile keys (never on disk), and deny ACLs. Detect with native enumeration and kernel registry callbacks. See 01 §8.5.

**Q11e. How do you get local password hashes from an offline system?** The SAM + SYSTEM hives. The boot key comes from the class names of `Lsa\JD/Skew1/GBG/Data`, and it decrypts the SAM. SECURITY gives LSA secrets and DCC2. See 01 §8.7.

**Q11f. Name three memory-forensics checks for injected code.** See 01 §16: malfind (private RX/RWX), ldrmodules (unlinked DLLs), and modified image pages / threads starting in unbacked memory.

## Reverse engineering

**Q12. You get an unknown x64 PE. Walk me through your first 30 minutes.** ★ See 02 §5.

**Q13. How do you identify and defeat API hashing?**
Recognise the PEB walk plus the export parse plus a per-character arithmetic loop. Identify the algorithm from its constants or operations, reimplement it, build a lookup table over the exports of kernel32/ntdll/etc., and apply it with a script. HashDB plugins exist.

**Q14. What anti-debug techniques do you know, and how do you defeat them statically?**
See 02 §3. Statically: find the checks via imports, PEB offset accesses and rdtsc, then patch the branches or note them for emulation. ScyllaHide applies when you're debugging live.

**Q15. How do you find the OEP of a packed sample?**
Look for the tail jump (a far jump to another section), use ESP-trick/hardware breakpoints dynamically, or watch for writes followed by execution of the same region. With static tools only, emulate the stub and dump.

**Q16. How do you reverse a driver to see whether it's exploitable as BYOVD?** ★ See 01 §15.

**Q17. What's in .pdata and why does a defender care?**
RUNTIME_FUNCTION entries with unwind info. Stack walking on x64 needs them. Unbacked code has none, which is how call stack telemetry and spoofing detection work.

**Q18. How would you write a YARA rule that survives recompilation?**
Anchor on algorithm-defining code with wildcards for registers and offsets, combined with structural conditions (PE characteristics, imports). Avoid campaign-specific strings. Test against goodware corpora for FPs.

## Tradecraft

**Q19. Explain process hollowing vs module stomping vs doppelgänging vs herpaderping vs ghosting.** ★ See 03 §1. Focus on *what each fools*:
- Hollowing fools the process image path.
- Stomping fools the "unbacked memory" check.
- Doppelgänging, herpaderping and ghosting fool the file scan at process-callback time.

**Q20. Direct vs indirect syscalls: why do they exist and how are they detected?** ★ See 03 §2 and 04 §3.

**Q21. How does sleep obfuscation work and how do you catch it?** See 03 §2.

**Q22. How would you dump LSASS on a modern box with the EDR sensor? How would the sensor catch you?** ★ See 03 §3 and 04 §7. Discuss PPL and Credential Guard (when there's nothing worth dumping).

**Q23. What's AMSI? How do patch and patchless bypasses work, and how would you detect them?** See 03 §2.

**Q24. What is PPID spoofing and how does a kernel sensor see through it?** The creating thread and process in the callback context vs the attribute-specified parent.

**Q25. How do BYOVD EDR killers work? How do you defend?** See 03 §2 and 04 §7.

## Building protections

**Q26. Design a protection against shellcode loaders.** ★ Use the 04 §9 template. Primitives: allocate or protect executable memory, then execute from it. Sensors: ETW-TI, thread-start callbacks, call stacks, memory YARA.

**Q27. Write an EQL rule for Office spawning a script host, then outbound network within 30s.**
```eql
sequence with maxspan=30s
  [process where event.type == "start" and process.parent.name : ("winword.exe","excel.exe") and
     process.name : ("wscript.exe","cscript.exe","mshta.exe","powershell.exe")] by process.entity_id
  [network where event.type == "start"] by process.entity_id
```

**Q28. Your new prevention rule kills a popular game's anti-cheat. What now?** ★
Revert it to diagnostic mode immediately. Find which condition matched. Exclude on robust attributes (signer plus path plus behaviour detail), not the process name. Then work out whether the anti-cheat legitimately does what malware does, and whether the rule can be tightened on the *malicious* invariant instead. Add the anti-cheat to the FP corpus.

**Q29. How do you test and measure a rule's quality?**
True positives across technique variants (emulations, real samples), FP rate on large benign telemetry, robustness to trivial mutations, performance cost, and time-to-detect.

**Q30. User-mode hooks vs kernel telemetry: what would you build on?** See 04 §8.

**Q31. How would you detect an EDR being silenced?**
Heartbeat gaps; WFP filter events naming the agent; vulnerable driver loads; callback-array integrity checks from the driver; an agent process killed or downgraded; event volume dropping on a host.

**Q32. Why publish protection rules openly? Doesn't that help attackers?**
Rules built on behaviour primitives stay robust even when public. Publishing earns community trust and review, and it pushes attackers into techniques that cost them more and leave more artifacts.

## Questions to ask them

- How do the research team (Security Labs) and the protections team hand off? Does a research finding become a behaviour rule?
- What's the current biggest blind spot or hardest technique class for the sensor?
- How do you decide when a diagnostic rule gets promoted to prevention?
- How much of the role is driver/sensor work vs rule writing vs research publishing?
