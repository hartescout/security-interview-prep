# 08 — Windows Internals: the One-Pager

The 20 things from [01](01-windows-internals.md) you must be able to **say out loud**, each in under a minute. Use it the night before and the hour before. If you stall on one, reread the § it points to. Do not try to reread all of 01.

For every item, be ready for the two follow-ups they always ask: **"how would an attacker get around it?"** and **"what does it cost the sensor?"**

## Process lifecycle
1. **Double-click to entry point.** `CreateProcessW` → `CreateProcessInternalW` → `NtCreateUserProcess`. The kernel creates the SEC_IMAGE section and EPROCESS, maps the image and ntdll, builds the PEB, and creates the initial thread suspended. **Process-notify callback fires** → `LdrInitializeThunk` (imports, TLS callbacks, DllMain under the loader lock) → `BaseThreadInitThunk` → entry point. *(§1)*
2. **The callback timing gap.** The process callback fires when the initial thread is inserted, not when the file is opened. Doppelgänging, herpaderping and ghosting change or delete the file in that gap, so a scan of the file doesn't see what is actually mapped. *(§1, §9)*
3. **Trust the kernel's view, not the PEB.** Loader lists, command line and image path in the PEB are user-writable. VADs, EPROCESS and callback data are kernel-owned. *(§1, §3.5)*
4. **PPID spoofing.** `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` fakes the parent, but the process callback still reports the real *creating* process. *(§1, §12)*

## Memory
5. **Memory types and states.** `MEM_IMAGE` (PE section), `MEM_MAPPED` (data section), `MEM_PRIVATE` (VirtualAlloc, heaps, stacks). Reserve claims address space; commit charges storage; pages are 4 KB, allocation granularity 64 KB. **Executable private memory** is the first thing a scanner flags. *(§3.1–3.2)*
6. **`AllocationProtect` vs `Protect`.** Private memory allocated RW and now RX is the "write, then flip to executable" loader fingerprint. *(§3.2)*
7. **Copy-on-write exposes patching.** Image pages are shared. Writing to .text creates a private copy, so `QueryWorkingSetEx` shows `Shared=0`: hooks, unhooking, AMSI/ETW patches, module stomping. Caveats: relocations and debugger breakpoints also do it. *(§3.6)*
8. **Injected-code checklist.** Executable private memory; RW→RX; a PE header in private memory; modified image pages; an image whose file is deleted or differs from disk; a DLL in the VADs but not the PEB lists; threads or stack frames inside any of those. *(§16)*

## Sensor building blocks (Interviewer 1's area)
9. **Kernel callbacks and what each gives.** Process (can block; real creator), thread (remote thread creation), image load (fires at map time, before any DLL code runs), `ObRegisterCallbacks` (strip access, e.g. to lsass), `CmRegisterCallbackEx` (block registry writes), minifilter (file I/O), WFP (network per process). *(§12)*
10. **ETW-TI.** Emitted *inside the kernel* from the Nt* memory, mapping, APC and thread-context calls. Consumers must be PPL-Antimalware (an ELAM driver). It can't be patched from user mode; a kernel attacker has to disable the provider's enable info. *(§13)*
11. **Why user-mode visibility is weak.** `EtwEventWrite` can be patched to `ret` (blinds .NET), and ntdll inline hooks can be unhooked or skipped with syscalls. That's why sensors lean on kernel sources. *(§5, §13)*
12. **Call stacks.** ETW can attach a stack to an event. x64 unwinding needs `.pdata`; code in unbacked memory has none, which is how "unbacked" frames are flagged. CET shadow stacks break return-address spoofing. *(§3.7, §4, §14; 04 §3)*

## Syscalls
13. **Stub, direct and indirect syscalls.** `mov r10, rcx; mov eax, SSN; syscall`. SSNs follow the sorted Zw* export addresses, so Hell's/Halo's Gate recover them at runtime. Direct syscall: return address isn't in ntdll. Indirect: jumps to ntdll's `syscall`, but the caller frame is still unbacked. *(§5)*
14. **PreviousMode.** The kernel probes pointers only for UserMode callers; `Zw*` from a driver sets KernelMode. Flipping `PreviousMode` with a write primitive is a classic LPE. *(§5)*

## Loader and DLLs (Interviewer 3's DLL-hijacking post)
15. **Search order and KnownDLLs.** After redirection, API sets, SxS, already-loaded modules and **KnownDLLs**, the **application directory** comes first, which is why sideloading works. KnownDLLs are pre-mapped in `\KnownDlls` and can't be hijacked by name. Hardening: `SetDefaultDllDirectories` / `LOAD_LIBRARY_SEARCH_SYSTEM32`. DllMain runs under the loader lock, so malicious DLLs start a thread. *(§2)*

## Protection, kernel and drivers (Interviewer 2's area)
16. **PPL.** `PS_PROTECTION` = type + signer; the higher signer dominates. AV becomes PPL-Antimalware via ELAM; `RunAsPPL` makes lsass PPL-Lsa. Bypass: BYOVD flipping `EPROCESS.Protection`. *(§7)*
17. **VBS and HVCI.** VTL1 enforces kernel W^X, holds secrets (Credential Guard / LsaIso) and protects data (KDP). BYOVD can still do data-only attacks, like zeroing callback arrays, but can't run unsigned kernel code. *(§7)*
18. **Reversing a driver for BYOVD.** `DriverEntry` → `IRP_MJ_DEVICE_CONTROL` handler → switch on IOCTL codes. Look for physical-memory mapping, arbitrary read/write, MSR writes, `ZwTerminateProcess` on any PID. Check the device ACL (`FILE_DEVICE_SECURE_OPEN`) and `METHOD_NEITHER` buffers. *(§15)*
19. **EDR killers and callback arrays.** `PspCreateProcessNotifyRoutine` holds up to 64 `EX_FAST_REF` entries (mask the low 4 bits). Killers zero them; defenders integrity-check them or notice telemetry going silent. In WinDbg: `dps nt!PspCreateProcessNotifyRoutine L40`. *(§12, §17)*
20. **IRQL and APCs.** At DISPATCH_LEVEL there are no page faults and no waits, so touching paged memory bugchecks (0xA / 0xD1). User APCs need an alertable wait; the special user APC doesn't. *(§11)*

## Numbers to know cold
| What | Value |
|---|---|
| PEB / TEB (x64) | `gs:[0x60]` / `gs:[0x30]` |
| PEB fields | `+0x2` BeingDebugged, `+0x18` Ldr, `+0xBC` NtGlobalFlag |
| PE | `e_lfanew` at `0x3C`; data dirs: 0 export, 1 import, 3 .pdata, 9 TLS |
| `KUSER_SHARED_DATA` | `0x7FFE0000` |
| Process rights | VM_READ `0x10`, VM_WRITE `0x20`, VM_OPERATION `0x8`, CREATE_THREAD `0x2`, DUP_HANDLE `0x40` |
| ETW-TI events | `ALLOCVM_REMOTE`, `PROTECTVM_*`, `WRITEVM_REMOTE`, `MAPVIEW_*`, `QUEUEUSERAPC_REMOTE`, `SETTHREADCONTEXT_REMOTE` |

## Safe to skip the night before
Hive file format (§8.3), registry forensic artifacts (§8.8), NTFS details (§9), page-table bits and PFN lists (§3.3–3.4), the full persistence path list (§8.6). Know they exist; don't memorise them now.
