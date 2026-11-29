# Flashcards: 01 Windows internals
# Format: Question ||| Answer   (## headings become Anki tags)

## Processes and threads
What does EPROCESS embed as its first member, and ETHREAD? ||| KPROCESS (`Pcb`) and KTHREAD (`Tcb`).
Which EPROCESS field does DKOM unlink to hide a process? ||| `ActiveProcessLinks`. Pool-tag scanning (psscan) still finds the process.
How do you read EPROCESS.Token correctly? ||| It's an `EX_FAST_REF`: mask off the low 4 bits to get the pointer.
Which thread start address should you check for an unbacked start? ||| `Win32StartAddress` (what tools display). `StartAddress` is usually `ntdll!RtlUserThreadStart`.
How do you reach the TEB and PEB on x64? ||| `gs:[0x30]` is the TEB self pointer; `gs:[0x60]` is the PEB. On x86: `fs:[0x18]` and `fs:[0x30]`.
x64 PEB offsets: BeingDebugged, ImageBaseAddress, Ldr, ProcessParameters, ProcessHeap, ApiSetMap, NtGlobalFlag ||| +0x2, +0x10, +0x18, +0x20, +0x30, +0x68, +0xBC.
Name the three PEB loader lists. ||| `InLoadOrderModuleList`, `InMemoryOrderModuleList`, `InInitializationOrderModuleList`.
Why trust VADs over the PEB module lists? ||| The PEB is user-writable (modules can be unlinked, command line rewritten). VADs are kernel-owned.
Which LDR_DATA_TABLE_ENTRY fields matter? ||| `DllBase`, `EntryPoint`, `SizeOfImage`, `FullDllName`, `BaseDllName`.
Which API chain does CreateProcessW end in? ||| `CreateProcessInternalW` (kernelbase) then `NtCreateUserProcess`.
When do process-notify callbacks fire? ||| When the initial thread is inserted, not when the file is opened. That gap is abused by doppelgänging, herpaderping and ghosting.
Where does the initial thread start and what runs first? ||| `ntdll!RtlUserThreadStart`; before it, `LdrInitializeThunk` runs loader init, imports, TLS callbacks and DllMain. Then `BaseThreadInitThunk` calls the entry point.
Why does Early Bird APC injection work? ||| An APC queued to a suspended new thread runs in `LdrInitializeThunk`, before the entry point and before some EDR user-mode hooks are in place.
Which attribute does PPID spoofing use? ||| `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` (via STARTUPINFOEX + UpdateProcThreadAttribute). The kernel callback still shows the real creating process.
What happens with `bInheritHandles=TRUE`? ||| Every inheritable handle is copied into the child at the same handle value (handle-leak abuse).
What are server silos and AppContainers? ||| Silos: job objects with their own object namespace and registry view (containers). AppContainer: lowbox token with capability SIDs (UWP, browser sandboxes).

## Image loader
Name the DLL search order (SafeDllSearchMode on). ||| Redirection/API sets/SxS/loaded modules/KnownDLLs, then application dir, System32, System, Windows, current dir, PATH.
Why can't KnownDLLs be sideloaded by name? ||| They are pre-mapped section objects in `\KnownDlls`, always loaded from System32.
Which DLL names do hijackers target? ||| Non-KnownDLLs such as `version.dll`, `dbghelp.dll`, `winmm.dll`, `mscoree.dll`.
How do you harden DLL loading? ||| `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, `LoadLibraryEx` with `LOAD_LIBRARY_SEARCH_SYSTEM32 (0x800)`, or fully qualified paths.
What are API sets? ||| Virtual names (`api-ms-win-*`, `ext-ms-*`) resolved through the schema in `PEB.ApiSetMap` to real host DLLs (kernelbase, ucrtbase).
Why create a thread from DllMain? ||| DllMain runs under the loader lock. Payload threads run after the lock is released.
Why can injected code use local API addresses in a remote process? ||| System DLLs are relocated once per boot, so ntdll/kernel32 share the same base in every process.
When is the image-load callback raised? ||| At section map time, before any of the DLL's code runs.

## Memory
What is the VirtualAlloc allocation granularity? ||| 64 KB (page size is 4 KB).
Reserved vs committed memory? ||| Reserve claims address space only. Commit is charged against the commit limit; physical pages arrive on first touch (demand-zero).
Name the memory types and values. ||| `MEM_IMAGE 0x1000000` (image section), `MEM_MAPPED 0x40000` (data section), `MEM_PRIVATE 0x20000` (VirtualAlloc, heaps, stacks).
What fingerprint do AllocationProtect and Protect give? ||| Private memory with AllocationProtect=RW but Protect=RX means "write then flip to executable" (loader pattern).
What is unbacked code? ||| Executable `MEM_PRIVATE`, or executable `MEM_MAPPED` that isn't an image. JITs cause legitimate false positives.
Name the 4-level page walk. ||| CR3 → PML4 → PDPT → PD → PT → 4 KB page (9+9+9+9+12 bits). LA57 adds a 5th level.
Which PTE bits matter? ||| 0 Valid, 1 Write, 2 User/Supervisor, 5 Accessed, 6 Dirty, 7 Large page (PDE), 63 NX.
What is a prototype PTE? ||| A shared PTE for section pages, used by every process mapping that page.
What does KVA Shadow do? ||| Meltdown mitigation: user mode gets a separate CR3 that maps only a minimal kernel transition stub.
What is the standby list? ||| Pages still in RAM but unowned; most "cached" memory. Soft faults reclaim from it.
Name the page-fault types. ||| Demand-zero, soft (transition), hard (I/O), copy-on-write, guard page, access violation.
What does PAGE_GUARD (0x100) do? ||| Raises `STATUS_GUARD_PAGE_VIOLATION` once on first touch. Used for stack growth, anti-debug, access tracing.
What is a VAD and where is it rooted? ||| An AVL-tree node per allocation/mapping, rooted at `EPROCESS.VadRoot`. Records type, initial protection, and (for mapped) the backing file via Subsection → ControlArea → FileObject.
Section object structure? ||| Section → Segment → Control Area → Prototype PTEs. SEC_IMAGE parses a PE and maps each PE section with its own protection.
Why can NtMapViewOfSection inject without WriteProcessMemory? ||| A section can be mapped into any process you hold a handle to, so writes through one view show up in the other.
How do you detect a modified image page? ||| `QueryWorkingSetEx`: an executable image page with `Shared=0` was written to (hook, unhook, AMSI/ETW patch, stomping). Caveat: relocation and breakpoints also cause private pages.
Which pool is default since Windows 8, and why? ||| `NonPagedPoolNx` (non-executable). `ExAllocatePool2` (2004+) also zeroes memory.
Why do pool tags matter? ||| 4-char tags (`Proc`, `Thre`, `File`) enable pool-scan forensics (psscan finds unlinked EPROCESS).
How big is a user stack and kernel stack by default? ||| User: 1 MB reserve with a guard page. Kernel: about 24 KB on x64.
Why do frames in unbacked code break stack walks? ||| The x64 unwinder needs `.pdata` unwind info; shellcode has none.

## Mitigations
What does CFG check? ||| Indirect calls against a bitmap of valid targets (`LdrpValidateUserCallTarget`).
What does CET shadow stack break? ||| ROP and return-address spoofing: `ret` must match the CPU-kept shadow copy. Opt-in per binary (`/CETCOMPAT`).
ACG vs CIG? ||| ACG: no new executable memory or W→X flips (blocks shellcode loaders). CIG: only Microsoft/Store-signed images load (blocks injection and sideloading; same as "blockdlls").
What do DEP and ASLR force an attacker to do? ||| DEP: need RX memory (VirtualProtect/ROP/JIT). ASLR: need an information leak.

## System calls
Show the x64 ntdll syscall stub. ||| `mov r10, rcx; mov eax, SSN; test byte ptr [7FFE0308h],1; jne int2e; syscall; ret`.
Why can SSNs be recovered at runtime? ||| SSNs follow the sorted order of Zw* export addresses (Hell's/Halo's Gate, FreshyCalls), or can be read from neighbouring stubs.
Why is SSDT hooking dead on x64? ||| PatchGuard. EDRs moved to callbacks, ETW, minifilters and ntdll inline hooks.
How is a direct syscall detected? ||| The syscall's return address is not inside ntdll/win32u (visible in the trap frame, ETW call stacks, instrumentation callbacks).
Why do indirect syscalls still leak? ||| The frame above the ntdll `syscall` is unbacked or doesn't match the SSN (e.g. NtClose on the stack, eax says NtAllocateVirtualMemory).
What is PreviousMode abuse? ||| Flip `KTHREAD.PreviousMode` to KernelMode with a write primitive so Nt* calls skip pointer probing and can write kernel memory.
What is the instrumentation callback? ||| `NtSetInformationProcess(ProcessInstrumentationCallback)` runs a user callback on every kernel→user return. Catches direct syscalls; also abused as a stealth primitive.
Where is KUSER_SHARED_DATA? ||| `0x7FFE0000` (user, read-only) and `0xFFFFF78000000000` (kernel).

## Objects and handles
When is access checked for a handle? ||| At open time. The handle stores the granted mask, so DuplicateHandle'd handles inherit it (LSASS dump trick).
Key process access masks? ||| VM_READ 0x10, VM_WRITE 0x20, VM_OPERATION 0x8, CREATE_THREAD 0x2, DUP_HANDLE 0x40, QUERY_LIMITED 0x1000, ALL_ACCESS 0x1FFFFF.
What does ObRegisterCallbacks do for EDR? ||| Pre/post callbacks on process/thread/desktop handle create/duplicate; strips access bits (e.g. VM_READ to lsass). Needs `/INTEGRITYCHECK`.
How do you enumerate every handle on the system? ||| `NtQuerySystemInformation(SystemExtendedHandleInformation, 0x40)`.
Name object-namespace locations. ||| `\Device`, `\Driver`, `\KnownDlls`, `\BaseNamedObjects`, `\Sessions\N\...`, `\GLOBAL??`, `\RPC Control`, `\REGISTRY`.
Which named objects are common IOCs? ||| Mutexes (`Global\...`), events, named pipes (Cobalt Strike default pipe names). Sysmon 17/18 cover pipes.

## Security model
Integrity levels and values? ||| Untrusted, Low 0x1000, Medium 0x2000, High 0x3000, System 0x4000, Protected.
Which privileges lead to SYSTEM or bypass ACLs? ||| `SeImpersonatePrivilege` (Potato family), `SeDebugPrivilege`, `SeBackupPrivilege`/`SeRestorePrivilege` (ignore DACL), `SeLoadDriverPrivilege`, `SeTcbPrivilege`.
Token theft call chain? ||| `OpenProcessToken` → `DuplicateTokenEx` → `CreateProcessWithTokenW` / `ImpersonateLoggedOnUser`.
PPL signer order? ||| Authenticode, CodeGen, Antimalware, Lsa, Windows, WinTcb, WinSystem. A process opens a protected one with full rights only if its level dominates.
How does an AV become PPL-Antimalware? ||| An ELAM driver whose resource lists the service's cert hashes, then the service starts as `SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT`. This also unlocks ETW-TI.
Which technologies does VBS provide? ||| Credential Guard (secrets in `LsaIso.exe`), HVCI (kernel W^X), KDP (read-only data), all enforced from VTL1.
What does PatchGuard do on failure? ||| Bugchecks with 0x109 CRITICAL_STRUCTURE_CORRUPTION.
Classic DSE bypass and its mitigations? ||| BYOVD write to `g_CiOptions`; now KDP-protected, plus the Microsoft vulnerable-driver blocklist and HVCI.

## Registry
Why does COM hijacking work from HKCU? ||| HKCR is a merged view where `HKCU\Software\Classes` overrides `HKLM\Software\Classes`.
Why doesn't CurrentControlSet exist in an offline SYSTEM hive? ||| It's a symlink built at runtime. Read `SYSTEM\Select\Current` for the live ControlSet.
What do cell sizes mean in the regf format? ||| Negative = allocated, positive = free. Deleted keys/values linger in free cells until overwritten.
Which cell types make up a hive? ||| `nk` key node, `vk` value, `sk` security descriptor, `lf/lh/li/ri` subkey lists, `db` big data.
Do registry values have timestamps? ||| No, only keys (`LastWriteTime`), and those can be timestomped with `NtSetInformationKey(KeyWriteTimeInformation)`.
Why must forensic tools replay `.LOG1/.LOG2`? ||| They hold dirty data not yet flushed to the primary hive file.
Where does a hive sit in memory (Win10 1803+)? ||| Mapped into the minimal `Registry` process; Configuration Manager caches Key Control Blocks (KCBs).
How can a registry key be hidden from regedit? ||| Embedded NULs in names via native APIs (counted UNICODE_STRING); volatile keys; deny ACLs.
Native bulk hive operations and privileges? ||| `NtSaveKey` (SeBackup), `NtLoadKey`/`NtRestoreKey` (SeRestore+SeBackup), `NtReplaceKey` (swap hive at next boot).
How does Tarrask hide a scheduled task? ||| Deletes the `SD` value under `...\Schedule\TaskCache\Tree\<task>`. The task still runs but schtasks/UI don't list it.
Which value forces cleartext creds into lsass? ||| `HKLM\SYSTEM\CCS\Control\SecurityProviders\WDigest\UseLogonCredential = 1`.
Which key value disables LSA protection? ||| `HKLM\SYSTEM\CCS\Control\Lsa\RunAsPPL = 0` (reboot needed).
How is the SAM boot key assembled? ||| From the class names of `JD`, `Skew1`, `GBG`, `Data` under `SYSTEM\CCS\Control\Lsa`.
Which hive holds LSA secrets and cached domain creds? ||| `SECURITY` (`Policy\Secrets`, `Cache` = DCC2).
Run key locations (HKCU/HKLM)? ||| `...\Windows\CurrentVersion\Run`, `RunOnce`, `RunOnceEx`, plus `Policies\Explorer\Run`.
Winlogon persistence values? ||| `Userinit` and `Shell` under `...\Windows NT\CurrentVersion\Winlogon`.
IFEO persistence values? ||| `Image File Execution Options\<exe>\Debugger`; also `GlobalFlag=0x200` + `SilentProcessExit\<exe>\MonitorProcess`.
Where is a svchost service DLL set? ||| `Services\<svc>\Parameters\ServiceDll`.
Which COM persistence paths? ||| `HKCU\Software\Classes\CLSID\{GUID}\InprocServer32` or `LocalServer32`.
Which key enables .NET profiler hijack? ||| `COR_ENABLE_PROFILING` / `COR_PROFILER` in `HKCU\Environment`.
UAC bypass via registry? ||| e.g. `ms-settings\shell\open\command` hijack for fodhelper.
Which hive stores ShellBags and per-user COM? ||| `UsrClass.dat` (`HKU\<SID>_Classes`).
ShimCache vs Amcache? ||| ShimCache (`AppCompatCache`): executables seen, path+mtime, written at shutdown. Amcache: execution/install records with SHA-1.
UserAssist encoding? ||| Value names are ROT13; counts GUI program launches.
Registry kernel callback and blocking? ||| `CmRegisterCallbackEx` pre/post classes (e.g. `RegNtPreSetValueKey`, `PreLoadKey`, `PreRestoreKey`) can block or modify; registered at an altitude.
Which Sysmon events cover the registry? ||| 12 (create/delete), 13 (value set), 14 (rename).
What are the WOW64 registry flags? ||| `KEY_WOW64_64KEY 0x100`, `KEY_WOW64_32KEY 0x200`. Hunts must check both views.
Which ETW provider covers registry? ||| Microsoft-Windows-Kernel-Registry.

## NTFS
How do you spot timestomping in NTFS? ||| `$STANDARD_INFORMATION` times are user-settable; `$FILE_NAME` times are kernel-only. SI earlier than FN, or zero sub-second precision, is suspicious.
What is MOTW and how is it bypassed? ||| `Zone.Identifier` ADS (`ZoneId=3` = Internet). Containers (ISO/VHD, some archivers) that don't propagate it bypass SmartScreen/Office checks.
What does the USN journal give you? ||| A log of creates, renames, deletes (`$Extend\$UsnJrnl:$J`). Cleared with `fsutil usn deletejournal`.
Why do reparse points and oplocks matter for LPEs? ||| Reparse points redirect privileged file ops; oplocks pause the privileged process to win TOCTOU races.
What is the delete-pending state used for? ||| A file opened with DELETE disposition can still be written and mapped. Process ghosting builds on it.
Why do attackers read shadow copies? ||| To copy locked hives and `NTDS.dit`. Ransomware deletes them (`vssadmin delete shadows`).

## Services
Service `Start` values? ||| 0 boot, 1 system, 2 auto, 3 demand, 4 disabled.
Service `Type` values? ||| 0x1 kernel driver, 0x2 FS driver, 0x10 own process, 0x20 shared process.
Service creation events? ||| System 7045 and Security 4697.
How does BYOVD load a driver? ||| `sc create type= kernel` + `sc start`, or `NtLoadDriver` (needs SeLoadDriverPrivilege).

## IRQL, DPC, APC
IRQL ladder? ||| PASSIVE 0, APC 1, DISPATCH 2 (no page faults, no waiting), DIRQL, HIGH.
Bugchecks for paged memory at DISPATCH? ||| 0xA IRQL_NOT_LESS_OR_EQUAL and 0xD1 DRIVER_IRQL_NOT_LESS_OR_EQUAL.
When do user APCs run? ||| Only in an alertable wait (`SleepEx`, `WaitForSingleObjectEx` alertable, `NtTestAlert`). Special user APCs (RS5+) run without one.
What does ETW-TI log for APC injection? ||| `QUEUEUSERAPC_REMOTE`.

## Kernel callbacks
Which callback lets you block process creation? ||| `PsSetCreateProcessNotifyRoutineEx`: set `CreateInfo->CreationStatus`.
How do thread-create callbacks reveal remote threads? ||| Creator PID ≠ owner PID.
Where is the process-notify array and how do BYOVD EDR killers abuse it? ||| `PspCreateProcessNotifyRoutine` (up to 64 EX_FAST_REF entries). Killers zero entries; defenders integrity-check or alert on silence.
What are minifilters used for? ||| IRP_MJ_CREATE/WRITE/SET_INFORMATION telemetry, ransomware protection. AV altitudes are 320000–329999.

## ETW
What is ETW-TI and who may consume it? ||| Kernel-emitted Microsoft-Windows-Threat-Intelligence (alloc/protect/map/APC/context/read/write/suspend). Consumers must be PPL-Antimalware or higher.
Why can't user-mode ETW patching blind kernel ETW? ||| `EtwEventWrite` patches only affect in-process providers (e.g. DotNETRuntime). Kernel providers emit from the kernel.
What are ETW sessions' filters? ||| Per-provider keyword bitmask and level. Autologgers start at boot (`Control\WMI\Autologger`).

## PE format
Data directory indices 0,1,2,3,4,5,6,9,10,12,13,14 ||| Export, Import, Resource, Exception, Security (file offset), BaseReloc, Debug, TLS, LoadConfig, IAT, DelayImport, CLR.
RVA to file offset? ||| `off = rva - section.VirtualAddress + section.PointerToRawData`.
How do you spot an export forwarder? ||| The export RVA points inside the export directory and is a string like `NTDLL.RtlAllocateHeap`.
OriginalFirstThunk vs FirstThunk? ||| INT/ILT (names/ordinals) vs IAT (overwritten with resolved addresses).
What is imphash? ||| MD5 of the normalised import list; used for clustering.
What do TLS callbacks do? ||| Run before the entry point (anti-debug, early code).
What is .pdata? ||| `RUNTIME_FUNCTION` + `UNWIND_INFO` for x64 stack unwinding.
What is the Rich header? ||| Undocumented linker/compiler metadata between DOS stub and PE header; useful for clustering.
What does Authenticode not cover? ||| The checksum, the security directory entry and the certificate table (appended data in the cert table historically didn't break signatures).
Indicators of packing? ||| Entropy above 7, tiny imports, odd section names (UPX0), RawSize 0 with large VirtualSize, entry point in the last section.

## Drivers
Basic driver skeleton? ||| `DriverEntry` sets `MajorFunction[]`, `DriverUnload`, then `IoCreateDevice` + `IoCreateSymbolicLink`.
Which IOCTL method is the classic bug source? ||| `METHOD_NEITHER` (raw user pointers; missing ProbeForRead / try-except).
Missing `FILE_DEVICE_SECURE_OPEN` means? ||| The device ACL may not apply to `\Device\Foo\anything` (classic bug).
BYOVD triage steps? ||| Find DriverEntry → IRP_MJ_DEVICE_CONTROL → IOCTL switch → look for arbitrary R/W (MmMapIoSpace, PhysicalMemory, MSR writes, ZwTerminateProcess) → check device ACL.
How are new kernel drivers signed since Win10 1607? ||| Microsoft attestation signing. Old cross-signed drivers still load, so old vulnerable drivers remain useful.

## Memory forensics
psscan vs pslist? ||| A process in psscan but not pslist was DKOM-unlinked (or exited).
What does malfind look for? ||| Private executable VADs (especially RWX) starting with MZ or code.
What does ldrmodules detect? ||| DLLs present in VADs but missing from the PEB loader lists (unlinked/hidden), or the reverse.
Which plugins give callbacks/SSDT? ||| `windows.callbacks`, `windows.ssdt`.
Seven injected-code checks? ||| Exec private/mapped non-image; AllocationProtect ≠ Protect or RWX; PE header in private memory; modified image pages; image from deleted/transacted/different file; VAD vs PEB mismatch; threads/stacks in those regions.

## WinDbg
Find an EPROCESS and switch context? ||| `!process 0 0 lsass.exe`, then `.process /i /p <eproc>; g`.
Page-table and physical page commands? ||| `!pte <va>`, `!pfn <pfn>`.
Registry in the kernel debugger? ||| `!reg querykey`, `!reg hivelist`, `!reg kcb`.
Pool commands? ||| `!poolused`, `!pool <addr>`.
Dump the process-notify array? ||| `dps nt!PspCreateProcessNotifyRoutine L40` (mask the low 4 bits of each entry).

## Debugger internals
What does attaching a debugger set in the target? ||| A DebugObject in `EPROCESS.DebugPort`; the debugger waits via `DbgUiWaitStateChange` → `NtWaitForDebugEvent`.
Which thread appears right after attaching, and why? ||| `DbgUiRemoteBreakin` — the injected remote thread that runs `DebugBreak` in the target.
Why do BeingDebugged and the NtGlobalFlag heap flags get set under a debugger? ||| The DebugObject sets BeingDebugged (classes 7 / 0x1E / 0x1F); the loader sets the `FLG_HEAP_*` flags (`& 0x70`) at init, changing CRT heap behaviour.
Software vs hardware breakpoints? ||| Software: `0xCC` (int 3) replaces an opcode, restored to single-step. Hardware: DR0–DR3 addresses, DR7 enables/conditions, DR6 status — up to 4, invisible to memory scans.
Why does the patchless AMSI bypass use a hardware breakpoint + VEH? ||| HW breakpoints can't be found by memory scan, and a VEH runs before SEH (and before the function body), so the handler fakes the result and skips AmsiScanBuffer.
What is the single-step flag? ||| `EFLAGS.TF` (bit 8) → `STATUS_SINGLE_STEP` after one instruction.
First-chance vs second-chance exceptions? ||| `KiDispatchException` offers to the debugger first; unhandled → SEH/VEH → second chance → terminate. WinDbg `sxe`/`sxd`/`gn`.
VEH vs SEH order and scope? ||| VEH (`AddVectoredExceptionHandler`) runs first and is process-global; SEH is per stack frame and runs after.
How is the kernel debugged, and what is disabled while attached? ||| WinDbg over KDNET (network) / KDCOM (serial); PatchGuard is disabled while the kernel debugger is attached.

## WFP minifilters ALPC
WFP architecture in one line? ||| A kernel filter engine; callout drivers register callouts + filters on layers; each filter has conditions + an action.
Which WFP layers carry process context, and why does it matter? ||| The ALE layers (ALE_AUTH_CONNECT / ALE_AUTH_RECV_ACCEPT); they expose process/credential context, enabling per-process attribution of connections.
How does an EDRSilencer-style attack blind an EDR? ||| It adds a WFP filter (FwpmEngineOpen + FwpmFilterAdd) matching the EDR process that blocks its outbound traffic.
Minifilter stack and altitude? ||| FltMgr sits between the I/O manager and the filesystem; a minifilter registers with FltRegisterFilter + an altitude. AV altitudes are 320000–329999.
Pre-op vs post-op minifilter callbacks? ||| Pre-op can block/modify/pend; post-op observes the result. Ransomware protection scores entropy/header/rename behaviour across these.
Do "direct" NtCreateFile calls skip a minifilter? ||| No — the same IRP stack is built. Only a filter lower in the stack sees below it, so malware usually targets the filter's own files/keys.
What is ALPC and who uses it? ||| Fast local IPC over kernel port objects (sections for zero-copy). lsass, csrss, winlogon, SMSS, and RPC-over-ALPC.
Why is ALPC security-relevant? ||| It's the local transport to reach lsass/winlogon, and its telemetry is sparse vs named pipes — an attractive evasion path.
Which ALPC APIs / namespace to recognise? ||| `NtAlpcConnectPort`, `NtAlpcSendWaitReceivePort`; the `\RPC Control` namespace.
