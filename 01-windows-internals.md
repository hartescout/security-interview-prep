# 01 — Windows Internals Cram Sheet

| § | Topic | § | Topic |
|---|---|---|---|
| 1 | Processes and threads | 10 | Services and the SCM |
| 2 | Image loader and DLLs | 11 | IRQL, DPCs, APCs |
| 3 | **Memory management (deep)** | 12 | Kernel callbacks |
| 4 | Exploit mitigations | 13 | ETW |
| 5 | System calls | 14 | PE format |
| 6 | Object manager and handles | 15 | Drivers and I/O |
| 7 | Security model | 16 | **Memory forensics (Volatility)** |
| 8 | **Registry (deep)** | 17 | WinDbg cheat sheet |
| 9 | NTFS and the file system | | |

---

## 1. Processes and threads

**Kernel structures**
- `EPROCESS`: the executive process object. It embeds `KPROCESS` (`Pcb`) as its first member. Fields worth knowing:
  - `UniqueProcessId`, `ActiveProcessLinks` (the list DKOM unlinks from)
  - `Token` (an `EX_FAST_REF`, so mask off the low 4 bits), `Peb`, `VadRoot`, `ObjectTable` (the handle table)
  - `Protection` (`PS_PROTECTION`), `SignatureLevel`/`SectionSignatureLevel`, `MitigationFlags`
  - `InheritedFromUniqueProcessId` (the parent PID; can be spoofed, see 03)
- `ETHREAD` embeds `KTHREAD` (`Tcb`). `KTHREAD` holds the kernel stack, `TrapFrame`, `ApcState`, `Teb` and `Win32StartAddress`. `StartAddress` is the "real" start, which is usually `ntdll!RtlUserThreadStart`.
  - The `Win32StartAddress` is what tools display, and it's the value to check for an **unbacked thread start**.
- A process is a container: address space, handle table, token. **Threads** are what get scheduled. Each thread can also carry an **impersonation token**, which overrides the process token for access checks.

**User-mode structures**
- `TEB`: on x64 it is at `gs:[0x30]` (self pointer), and the PEB pointer is at `gs:[0x60]`. On x86 these are `fs:[0x18]` and `fs:[0x30]`.
  - The TEB also holds `NtTib.StackBase`/`StackLimit` (stack bounds; a spoofed frame outside them is a tell), `LastErrorValue`, and the TLS slots.
- `PEB` fields:
  - `BeingDebugged` (+0x2)
  - `ImageBaseAddress` (+0x10)
  - `Ldr` (+0x18) → `PEB_LDR_DATA` with three lists: `InLoadOrderModuleList`, `InMemoryOrderModuleList`, `InInitializationOrderModuleList`
  - `ProcessParameters` (+0x20) → `RTL_USER_PROCESS_PARAMETERS`, which holds `ImagePathName`, `CommandLine`, `CurrentDirectory` and the environment
  - `ProcessHeap` (+0x30)
  - `ApiSetMap` (+0x68): the API-set schema, see §2
  - `NtGlobalFlag` (+0xBC on x64)
- `LDR_DATA_TABLE_ENTRY` holds `DllBase`, `EntryPoint`, `SizeOfImage`, `FullDllName` and `BaseDllName`. Shellcode walks this list to find kernel32/ntdll without calling any imports.
- **The PEB is user-writable**. Malware can unlink modules from the loader lists, rewrite its command line, or fake its image path. **Trust the kernel's view** (VADs, callbacks) over the PEB.

**Process creation flow**
1. `CreateProcessW` → `CreateProcessInternalW` (kernelbase) → `NtCreateUserProcess`. Old path: `NtCreateSection(SEC_IMAGE)` + `NtCreateProcessEx`.
2. The kernel opens the file, creates the image **section**, creates `EPROCESS`, maps the image and ntdll, creates the PEB, and creates the initial thread (suspended internally).
3. **Process-notify callbacks fire when the initial thread is inserted**, not when the file is opened. The gap between "section created" and "callback fires" is what doppelgänging, herpaderping and ghosting abuse.
4. The csrss / `CsrClientCallServer` notification runs, then the thread resumes.
5. The initial thread starts at `ntdll!RtlUserThreadStart`. Before that, the APC/`LdrInitializeThunk` path runs: loader init, static imports, TLS callbacks, `DllMain(DLL_PROCESS_ATTACH)`. Then `kernel32!BaseThreadInitThunk` calls the entry point.
6. Early-bird APC injection exploits this: an APC queued to a suspended new thread runs during `LdrInitializeThunk`, before the entry point (and before some EDR user-mode hooks are in place).

**Process attributes** (`STARTUPINFOEX` + `UpdateProcThreadAttribute`)
- `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`: PPID spoofing. The child also inherits the fake parent's token and handles.
- `..._MITIGATION_POLICY`: e.g. block non-Microsoft DLLs ("blockdlls"), ACG, CIG.
- `..._HANDLE_LIST`: restricts which handles are inherited.
- `..._PROTECTION_LEVEL`: create a child process as PPL (only from a PPL creator).
- **Handle inheritance**: with `bInheritHandles=TRUE`, every inheritable handle is copied into the child at the *same handle value*. That has been abused for token, process and LSASS handle leaks.

**Jobs, silos, sessions**
- Session 0 isolates services; interactive users are in session 1+.
- Jobs group processes with limits (CPU, memory, UI, child-process limits). Sandboxes such as Chrome and AppContainer use them, and so do containers.
- **Server silos** are job objects with their own object namespace and registry view. Windows containers are built on them.
- **AppContainer**: a lowbox token with capability SIDs and an isolated namespace. UWP apps and the browser sandboxes use it.

---

## 2. Image loader and DLLs

**`LoadLibrary` → `LdrLoadDll` → `LdrpLoadDll`:**
1. Resolve the name: API set? Already loaded? KnownDll? Otherwise search the path.
2. Map it: `NtOpenSection(\KnownDlls\x.dll)`, or `NtCreateSection(SEC_IMAGE)` on the file followed by `NtMapViewOfSection`.
   - **The image-load kernel callback fires here**, at map time, before any of the DLL's code runs.
3. Apply relocations if it isn't at its preferred base, and snap its imports (recursively loading dependencies).
4. Run TLS callbacks and `DllMain(DLL_PROCESS_ATTACH)` while holding the **loader lock** (`ntdll!LdrpLoaderLock`).

**DLL search order** (SafeDllSearchMode on, the default):
0. DLL redirection / `.local`, API sets, SxS manifests, already-loaded modules, **KnownDLLs**
1. **The application directory** ← this is why sideloading works
2. `System32`
3. `System` (16-bit)
4. `Windows`
5. The current directory
6. Directories in `PATH`

- **KnownDLLs**: listed in `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs` and pre-mapped as section objects in `\KnownDlls`. They're always loaded from System32, so they **can't be sideloaded** by name. Hijackers target non-KnownDLLs such as `version.dll`, `dbghelp.dll` and `winmm.dll`.
- **Hardening**: `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, `LoadLibraryEx(..., LOAD_LIBRARY_SEARCH_SYSTEM32 0x800)`, or fully qualified paths.
- **API sets**: `api-ms-win-core-*.dll` / `ext-ms-*` are virtual names, resolved through the schema in `PEB.ApiSetMap` (from `apisetschema.dll`) to the real host DLL (kernelbase, ucrtbase, ...).
- **Delay-load imports**: resolved on first call through `__delayLoadHelper2`, listed in data directory 13. A delay-loaded DLL can be sideloaded *later* in the process lifetime.
- **Loader lock rules**: don't wait on threads or load DLLs from `DllMain`. Malicious DLLs `CreateThread` from `DllMain` (the thread runs after the lock is released), or hijack the host's entry point or return address.
- **Image base randomisation**: system DLLs are relocated **once per boot**, so ntdll and kernel32 sit at the **same address in every process**. Injected code can use local addresses in the remote process, and `GetProcAddress` locally works for remote targets.

---

## 3. Memory management (deep)

### 3.1 Address space layout (x64)
- **User space**: `0x00000000'00000000` – `0x00007FFF'FFFFFFFF` (128 TB).
- **Kernel space**: `0xFFFF8000'00000000` and up.
  - It contains system PTEs, paged and non-paged pool, session space, the PFN database and the page-table self-map.
  - Region bases are **randomised per boot (KASLR)** since Windows 10 1607.
- Addresses between the two halves are **non-canonical** and fault.
- **Page size** is 4 KB; large pages are 2 MB, and 1 GB pages also exist.
- **Allocation granularity** is **64 KB** (`SYSTEM_INFO.dwAllocationGranularity`). `VirtualAlloc` bases are 64 KB aligned, which is why shellcode allocations are often `0x...0000`.
- Fixed user mappings: `KUSER_SHARED_DATA` at `0x7FFE0000`. The PEB, TEBs, stacks and heaps are randomised.

### 3.2 Page states and the commit model
| State | Meaning |
|---|---|
| **Free** | Unused address range |
| **Reserved** (`MEM_RESERVE 0x2000`) | Address range claimed, no storage charged |
| **Committed** (`MEM_COMMIT 0x1000`) | Charged against the **commit limit** (RAM + pagefiles). Physical pages are only assigned on **first touch** (demand-zero fault) |

- `VirtualFree(MEM_DECOMMIT)` / `MEM_RELEASE`. **Memory types** (`MEMORY_BASIC_INFORMATION.Type`):

| Type | Value | Backed by | Typical content |
|---|---|---|---|
| `MEM_IMAGE` | `0x1000000` | An image section (SEC_IMAGE) of a PE file | EXE/DLL code and data |
| `MEM_MAPPED` | `0x40000` | A data section (file or pagefile-backed) | Shared memory, mapped files, fonts |
| `MEM_PRIVATE` | `0x20000` | Nothing (process-private, pagefile) | `VirtualAlloc`, heaps, stacks |

- **`AllocationProtect` vs `Protect`**: `VirtualQuery` returns both the *initial* protection and the *current* one. **Private memory with `AllocationProtect=RW` and `Protect=RX`** is the fingerprint of a "write, then flip to executable" loader.

### 3.3 Page tables and PTEs
- The walk goes CR3 → **PML4 → PDPT → PD → PT** → 4 KB page (9+9+9+9+12 bits). With LA57 there's a 5th level. CR3 is per-process (`KPROCESS.DirectoryTableBase`).
- Hardware PTE bits:

  | Bit | Name |
  |---|---|
  | 0 | Valid/Present |
  | 1 | Write |
  | 2 | User/Supervisor |
  | 5 | Accessed |
  | 6 | Dirty |
  | 7 | Large page (in a PDE) |
  | 63 | **NX** |

- **Software PTEs** (when invalid) encode where the page lives: demand-zero, pagefile (offset), transition (still in RAM on a standby or modified list), or **prototype PTE** (shared section page).
- The **self-referencing PML4 entry** maps all page tables into kernel VA (`MiGetPteAddress`). Since Windows 10 1607 its index is randomised, so finding it was a classic exploit step.
- **KVA Shadow** (the Meltdown mitigation) gives user mode a separate CR3 that only maps a minimal kernel transition stub.
- **PFN database**: one entry per physical page, with state lists (active, standby, modified, free, zeroed). Most of what's called "cached" memory is the **standby list**, and soft faults reclaim from it.

### 3.4 Page faults
| Fault | Cause |
|---|---|
| Demand-zero | First touch of committed private memory |
| Soft (transition) | Page still in RAM on standby or modified; just relink it |
| Hard | Read from the pagefile or the mapped file (I/O) |
| **Copy-on-write** | Write to a `WRITECOPY` page; you get a private copy |
| Guard page | `PAGE_GUARD` (0x100) touched; raises `STATUS_GUARD_PAGE_VIOLATION` once. Used for stack growth, anti-debug, and memory-access tracing |
| Access violation | Bad protection, or a non-canonical/unmapped address |

### 3.5 VADs (Virtual Address Descriptors)
- A per-process **AVL tree** (`EPROCESS.VadRoot`) with one node per allocation or mapping.
  - `MMVAD_SHORT` is used for private memory.
  - `MMVAD` is used for mapped memory. It carries a **Subsection → ControlArea → FilePointer (FILE_OBJECT)**, which is how you get the backing file name.
- `VadFlags` hold `VadType`, `Protection` (the *initial* protection, as an index), and `PrivateMemory`.
- The **VAD is the kernel's truth about memory**. Forensics (`malfind`, `vadinfo`) and EDR memory scanners walk it. Unlike the PEB loader lists, it can't be faked from user mode.

### 3.6 Sections, mapping and copy-on-write
- **Section object** (`NtCreateSection`): **SEC_IMAGE** (parse a PE; each PE section is mapped with its own protection), **SEC_COMMIT** (pagefile-backed shared memory), or file-backed data.
- Internals: Section → **Segment** → **Control Area** (one per file and type) → **Prototype PTEs**, which are shared by all processes mapping the same page.
- **Views**: `NtMapViewOfSection` maps a section into any process you have a handle to, with any protection the section allows. That makes it a cross-process primitive without `WriteProcessMemory`.
- **Image page protection** is `PAGE_EXECUTE_READ` for .text and `PAGE_WRITECOPY` for .data. If you `VirtualProtect` .text to RW and write to it, the kernel **makes a private copy of that page** (CoW).
- **Detecting modified images**: `QueryWorkingSetEx` → `PSAPI_WORKING_SET_EX_BLOCK.Shared` / `ShareCount`.
  - An executable image page that is **not shared** means it was written to: hooks, unhooking, AMSI/ETW patches, or module stomping.
  - This is how Moneta, PE-sieve and EDR memory scanners spot "modified code".
  - Caveat: relocated pages and debugger breakpoints also cause private pages.
- **Image vs file mismatch**: compare the mapped .text with the on-disk file (after applying relocations). Herpaderping and doppelgänging leave the *file* differing from the *image*.

### 3.7 Heaps and stacks
- **Heaps**: `HeapAlloc` → `RtlAllocateHeap`.
  - The NT heap has LFH (the low-fragmentation front end). The **segment heap** is the default for UWP, some system processes, and apps that opt in.
  - `malloc` goes to the CRT heap (ucrtbase), which sits on the process heap.
  - Heaps are non-executable by default. `HeapCreate(HEAP_CREATE_ENABLE_EXECUTE)` changes that, and it's rare in legitimate software.
- **Stacks**:
  - **User stack**: reserved at 1 MB by default (from the PE header), with a guard page that grows it. Bounds are in the TEB.
  - **Kernel stack**: small (about 24 KB on x64), non-paged while the thread runs.
  - **Call-stack walking** uses `.pdata` unwind info (`RtlVirtualUnwind`). Frames in unbacked memory have no unwind info.

### 3.8 Kernel memory
- **Pools**:
  - `NonPagedPoolNx` (the default since Windows 8; non-executable), `PagedPool`.
  - `ExAllocatePool2` (Windows 10 2004+) zeroes allocations by default.
  - **Pool tags** (4 chars, e.g. `Proc`, `Thre`, `File`) enable pool-scanning forensics (`psscan` finds EPROCESS structures by tag even after DKOM unlinking).
- **Big pool** (allocations of 4 KB or more) is tracked separately in `PoolBigPageTable`, a classic KASLR-leak source.
- **SMEP**: the kernel can't execute user pages. **HVCI**: kernel W^X, enforced by the hypervisor. **kCFG / kCET** require HVCI.

---

## 4. Exploit mitigations

| Mitigation | What it does | Malware / exploit impact |
|---|---|---|
| **DEP / NX** | Data pages are non-executable | You need RX memory: VirtualProtect, ROP, or JIT abuse |
| **ASLR** (+ high-entropy, ForceRelocateImages) | Randomised bases | You need an info leak. System DLLs share a base across processes until reboot |
| **CFG** (Control Flow Guard) | Indirect calls checked against a **bitmap of valid targets** (`__guard_dispatch_icall_fptr` → `LdrpValidateUserCallTarget`) | Calling shellcode through an indirect call to an unregistered address fails. Attackers use `SetProcessValidCallTargets` or a valid target such as `NtContinue` |
| **CET shadow stack** (Hardware-enforced Stack Protection) | The CPU keeps a shadow copy of return addresses; `ret` must match | Breaks ROP and **return-address spoofing**. Opt-in per binary (`/CETCOMPAT`) |
| **ACG** (Arbitrary Code Guard, dynamic code policy) | No new executable memory and no turning W into X | Blocks shellcode loaders in-process (Edge content processes use it) |
| **CIG** (Code Integrity Guard, binary signature policy) | Only Microsoft- (or Store-) signed images load | Blocks DLL injection and sideloading; "blockdlls" is the same mechanism |
| **Child process policy** | No child processes | Common in sandboxed processes |
| **SEHOP, heap hardening, stack cookies (/GS)** | Classic memory-corruption mitigations | — |

Check them with `Get-ProcessMitigation`, `GetProcessMitigationPolicy`, or Process Explorer's "Mitigations" column.

---

## 5. System calls

The ntdll stub on x64 Windows 10/11:
```
mov  r10, rcx
mov  eax, <SSN>            ; system service number, changes between builds
test byte ptr [7FFE0308h], 1   ; KUSER_SHARED_DATA.SystemCall: legacy int 2Eh path?
jne  use_int2e
syscall
ret
```
- `syscall` → `KiSystemCall64` (or `KiSystemCall64Shadow` with KVAS) → dispatches through `KeServiceDescriptorTable` / `KiServiceTable`. Entries are 32-bit relative offsets with the arg count in the low 4 bits. win32k calls go through the shadow table (`W32pServiceTable`, stubs in `win32u.dll`).
- `KUSER_SHARED_DATA` lives at `0x7FFE0000` (user, read-only) and `0xFFFFF78000000000` (kernel). It holds time, the version and the syscall flag.
- **`PreviousMode`**: `KTHREAD.PreviousMode` records whether the call came from user mode, and the kernel probes pointers only when it's `UserMode`.
  - `Zw*` functions called from a driver set it to KernelMode.
  - `Nt*` functions called from a driver keep the caller's mode.
  - Flipping `PreviousMode` to 0 with a write primitive is a classic LPE technique: it makes `NtWriteVirtualMemory` write anywhere in the kernel.
- SSNs are sorted by Zw* export address. That's why **Hell's Gate / Halo's Gate / FreshyCalls / SysWhispers2** can recover them at runtime.
- **SSDT hooking is dead on x64** because of PatchGuard. EDRs moved to kernel callbacks, ETW and minifilters, plus user-mode inline hooks in ntdll (which are bypassable).
- **Direct syscalls** are detectable because the kernel trap frame's return address is not inside ntdll. **Indirect syscalls** jump to ntdll's `syscall` instruction, but the frame above it is still unbacked or odd.
- **Instrumentation callback** (`NtSetInformationProcess(ProcessInstrumentationCallback)`) runs a user-mode callback on *every* return from kernel to user. It catches direct syscalls, and it's also abused as a stealthy injection or hooking primitive.

---

## 6. Object manager and handles

- Everything is an object: Process, Thread, File, Section, Key, Event, Mutant, Token, and so on. Each object has an `OBJECT_HEADER` (type index, which is XOR-encoded with a cookie since Windows 10; security descriptor; ref counts) followed by the body.
- Object namespace (browse with WinObj):
  - `\Device`, `\Driver`, `\KnownDlls`, `\BaseNamedObjects`, `\Sessions\N\BaseNamedObjects`
  - `\GLOBAL??` (DOS devices: `C:` → `\Device\HarddiskVolume3`)
  - `\RPC Control`, `\REGISTRY`
- **Object symbolic links** (`\??\C:`), per-session DOS device maps, and creating symlinks in `\RPC Control` are the building blocks of the **file and object redirection LPEs** (James Forshaw's symboliclink-testing-tools).
- **Named objects as IOCs**: malware mutexes (`Global\...`), events and named pipes (`\\.\pipe\msagent_*`, Cobalt Strike's default pipe names). Sysmon events 17/18 cover pipe creation and connection.
- A handle is an index into the per-process **handle table**. Each entry holds the object pointer and the **granted access mask**. Access is checked at open time, not on every use. So a handle duplicated from another process (`DuplicateHandle`) inherits its access, which is an LSASS-dump trick.
- Access rights to know:
  - `PROCESS_VM_READ` (0x10), `PROCESS_VM_WRITE` (0x20), `PROCESS_VM_OPERATION` (0x8)
  - `PROCESS_CREATE_THREAD` (0x2), `PROCESS_DUP_HANDLE` (0x40)
  - `PROCESS_QUERY_LIMITED_INFORMATION` (0x1000), `PROCESS_ALL_ACCESS` (0x1FFFFF)
  - `THREAD_SET_CONTEXT` (0x10), `THREAD_SUSPEND_RESUME` (0x2)
- **`ObRegisterCallbacks`** gives pre/post operation callbacks on handle create/duplicate for Process, Thread and Desktop objects. AV/EDR uses it to **strip access rights**, e.g. removing `PROCESS_VM_READ` from handles to LSASS or to the EDR itself. The driver must be linked with `/INTEGRITYCHECK`.
- Enumerate every handle on the system with `NtQuerySystemInformation(SystemExtendedHandleInformation 0x40)`. This is used to find existing LSASS handles to duplicate.

---

## 7. Security model

- **Token**: user SID, group SIDs, privileges, integrity level, session ID, and type (primary or impersonation, with an impersonation level: Anonymous / Identification / **Impersonation** / **Delegation**).
- **Integrity levels**: Untrusted, Low (0x1000), Medium (0x2000), High (0x3000), System (0x4000), Protected. Mandatory label: by default NO_WRITE_UP.
- **Privileges** that matter:
  - `SeDebugPrivilege`: open any process (except PPL)
  - `SeImpersonatePrivilege`: the Potato family to SYSTEM (coerce SYSTEM to authenticate to you, then impersonate)
  - `SeLoadDriverPrivilege`, `SeBackupPrivilege`/`SeRestorePrivilege` (read or write any file or registry key, ignoring the DACL), `SeTakeOwnershipPrivilege`, `SeTcbPrivilege`, `SeAssignPrimaryTokenPrivilege`
- **Token theft**: `OpenProcessToken` → `DuplicateTokenEx` → `CreateProcessWithTokenW` / `ImpersonateLoggedOnUser`. In the kernel, an LPE copies SYSTEM's `EPROCESS.Token` into its own process.
- **Access check**: token + DACL (ACEs evaluated in order, explicit deny first by convention) + the desired mask gives the granted mask. The SACL carries auditing and the integrity label. **SDDL** strings (`D:(A;;GA;;;SY)`) appear in malware and in `sc sdset`.
- **UAC**: an admin gets a filtered (medium) token plus a linked elevated token. Auto-elevate binaries and COM elevation moniker bypasses exist (UACME). Many are **registry-based** (`ms-settings\shell\open\command` hijack for fodhelper), see §8.
- **PPL (Protected Process Light)**: `PS_PROTECTION { Type: 3 bits (None/ProtectedLight/Protected), Audit, Signer: 4 bits }`.
  - Signers, in increasing order: Authenticode, CodeGen, Antimalware, Lsa, Windows, WinTcb, WinSystem.
  - A process can open another protected process with full rights only if its level dominates. Non-protected callers get only limited rights, such as `PROCESS_QUERY_LIMITED_INFORMATION`.
  - **AV services run as PPL-Antimalware.** This requires an **ELAM** driver whose resource section declares the cert hashes allowed for the AV service.
  - **LSA protection** (`RunAsPPL`) makes lsass PPL-Lsa. Bypasses: BYOVD to flip `EPROCESS.Protection`; PPLdump/PPLFault-style exploits (mostly patched).
- **VBS**: Hyper-V splits the machine into VTL0 (the normal kernel) and VTL1 (the Secure Kernel and trustlets).
  - **Credential Guard**: secrets live in `LsaIso.exe`, so dumping lsass doesn't yield NTLM hashes or Kerberos keys.
  - **HVCI / Memory Integrity**: kernel W^X, enforced by the hypervisor.
  - **KDP** (Kernel Data Protection) makes chosen data read-only, enforced by VTL1.
- **PatchGuard (KPP)**: periodic integrity checks of the SSDT, IDT, GDT, MSRs, kernel code and critical structures. A mismatch bugchecks with 0x109.
- **DSE**: `ci.dll` and `g_CiOptions`. Classic bypass: BYOVD write to `g_CiOptions` (now KDP-protected). Microsoft maintains a **vulnerable driver blocklist** (on by default with HVCI and on Windows 11 22H2+).

---

## 8. Registry (deep)

### 8.1 Logical layout
| Root key | Really is |
|---|---|
| `HKLM` | `\REGISTRY\MACHINE` |
| `HKU` | `\REGISTRY\USER`: one subkey per loaded user SID, plus `.DEFAULT` (= LocalSystem) |
| `HKCU` | A link to `HKU\<current user SID>` |
| `HKCR` | A **merged view**: `HKCU\Software\Classes` *overrides* `HKLM\Software\Classes` → this is why **COM hijacking** works from HKCU with no admin rights |
| `HKCC` | A link to `HKLM\SYSTEM\CurrentControlSet\Hardware Profiles\Current` |

- **`CurrentControlSet`** is a symbolic link to `ControlSet00N`. In an **offline** SYSTEM hive it doesn't exist, so read `SYSTEM\Select\Current` to find which ControlSet is live.
- **Value types**:

  | Type | Value | Notes |
  |---|---|---|
  | `REG_SZ` | 1 | |
  | `REG_EXPAND_SZ` | 2 | `%SystemRoot%` expansion. Often used in persistence |
  | `REG_BINARY` | 3 | **Encrypted payloads** |
  | `REG_DWORD` | 4 | |
  | `REG_LINK` | 6 | Registry symlink |
  | `REG_MULTI_SZ` | 7 | |
  | `REG_QWORD` | 11 | |
  | `REG_NONE` | 0 | Also abused to hide data |

- **Only keys have timestamps** (`LastWriteTime`); values don't. Keys can be timestomped with `NtSetInformationKey(KeyWriteTimeInformation)`.

### 8.2 Hives on disk
| Hive file | Mounted at |
|---|---|
| `%SystemRoot%\System32\config\SYSTEM` | `HKLM\SYSTEM` |
| `...\config\SOFTWARE` | `HKLM\SOFTWARE` |
| `...\config\SAM` | `HKLM\SAM` (local account hashes; SYSTEM-only ACL) |
| `...\config\SECURITY` | `HKLM\SECURITY` (LSA secrets, cached domain creds; SYSTEM-only) |
| `...\config\DEFAULT` | `HKU\.DEFAULT` |
| `%UserProfile%\NTUSER.DAT` | `HKU\<SID>` |
| `%LocalAppData%\Microsoft\Windows\UsrClass.dat` | `HKU\<SID>_Classes` (per-user COM, **ShellBags**) |
| `C:\Windows\AppCompat\Programs\Amcache.hve` | Not mounted by default (execution artifacts) |
| `\EFI\Microsoft\Boot\BCD` | `HKLM\BCD00000000` |
| (none: built at boot) | `HKLM\HARDWARE` (volatile) |

- The list of loaded hives is at `HKLM\SYSTEM\CurrentControlSet\Control\hivelist`.
- Hive files are **locked while loaded**. To copy them, use `reg save` (`RegSaveKey`, which needs **SeBackupPrivilege**), Volume Shadow Copies, or raw NTFS reads.
- **Transaction logs**: `.LOG1`/`.LOG2` hold dirty data that hasn't been flushed to the primary file yet. **Forensic tools must replay them**, or recent changes go missing.

### 8.3 Hive file format (regf)
```
Base block (4 KB) "regf": sequence numbers (primary/secondary: mismatch = dirty hive), timestamp, root cell offset
hbin blocks ("hbin", multiples of 4 KB) containing cells:
  cell = int32 size (NEGATIVE = allocated, positive = free) + data
  nk  key node     : name, timestamps, parent, subkey-list, value-list, security (sk) offsets, class name
  vk  value        : name, type, data size (high bit set = data stored inline in the offset field, ≤4 bytes), data offset
  sk  security desc: shared, ref-counted
  lf / lh / li / ri: subkey index lists (lh = with name hashes)
  db  big data     : values > ~16 KB split into segments
Cell index = offset relative to the first hbin (0x1000 into the file)
```
- **Deleted keys and values persist** in free cells until they're overwritten. Tools like Registry Explorer and `yarp` recover them.
- **Stable vs volatile storage**: volatile keys (`REG_OPTION_VOLATILE`) live only in memory and are never written to the hive. That's useful for stealthy, non-persistent config, and invisible to offline forensics.
- **In memory**: the Configuration Manager (`Cm*`) maps hives into the **`Registry`** minimal process (Windows 10 1803+). It caches **Key Control Blocks** (KCBs), and the lazy writer flushes to disk.

### 8.4 Manipulation APIs
| Layer | Calls |
|---|---|
| Win32 | `RegOpenKeyEx`, `RegCreateKeyEx`, `RegSetValueEx`, `RegQueryValueEx`, `RegEnumKeyEx`/`RegEnumValue`, `RegDeleteKey(Ex)`, `RegDeleteTree`, `RegRenameKey` |
| Native | `NtOpenKey(Ex)`, `NtCreateKey`, `NtSetValueKey`, `NtQueryValueKey`, `NtEnumerateKey`, `NtDeleteKey`, `NtDeleteValueKey`, `NtRenameKey`, `NtSetInformationKey` |
| Bulk / hive | `NtSaveKey` (`reg save`; SeBackup), `NtLoadKey` (mount a hive file; SeRestore + SeBackup), `NtUnloadKey`, `NtRestoreKey` (overwrite a subtree from a file), `NtReplaceKey` (swap the hive file at next boot) |
| Remote | `RegConnectRegistry` (RemoteRegistry service), WMI `StdRegProv`, PowerShell remoting |
| Tools | `reg.exe`, `regedit /s file.reg`, PowerShell `HKLM:` provider, `regini`, `.inf` files |

- **WOW64 views**: 32-bit processes see `HKLM\SOFTWARE\WOW6432Node` in place of `HKLM\SOFTWARE`. `KEY_WOW64_64KEY` (0x100) and `KEY_WOW64_32KEY` (0x200) pick a view explicitly. **Detections and hunts must check both views.**
- **UAC registry virtualisation**: legacy non-elevated 32-bit apps writing to `HKLM\Software` get redirected to `HKCU\Software\Classes\VirtualStore\MACHINE\SOFTWARE`.
- **Access masks**: `KEY_QUERY_VALUE` 0x1, `KEY_SET_VALUE` 0x2, `KEY_CREATE_SUB_KEY` 0x4, `KEY_READ` 0x20019, `KEY_WRITE` 0x20006, `KEY_ALL_ACCESS` 0xF003F.

### 8.5 Offensive registry tricks
| Trick | How | Detection angle |
|---|---|---|
| **Hidden keys and values via embedded NULs** | Native APIs take a counted `UNICODE_STRING`, so a name like `"Run\0hidden"` is legal. Win32 / regedit treat it as a C string and **can't display or open it** (Poweliks, Kovter) | Native-API-aware tools; EDR callbacks see the full counted name |
| **Fileless payloads** | Store a script or encrypted PE in a `REG_BINARY`/`REG_SZ` value. A Run key launches `mshta`/`powershell` that reads and executes it | Large or high-entropy values; LOLBins reading the registry, then running code |
| **Registry symbolic links** | Create a key with `REG_OPTION_CREATE_LINK`, then set the `SymbolicLinkValue` (`REG_LINK`) value to a target path. Used for redirection LPEs; cross-hive links from untrusted hives have been restricted after several CVEs | Key creation with the link option |
| **Timestomping** | `NtSetInformationKey(KeyWriteTimeInformation)` | Hive transaction logs and USN on the hive file; EDR event times |
| **Offline edit + load** | Edit a hive file offline, then `NtLoadKey`/`NtRestoreKey`/`NtReplaceKey` it in | Some sensors watch only SetValue. Registry callbacks also have `RegNtPreLoadKey`/`RestoreKey`/`ReplaceKey` classes, which need coverage too |
| **Disable or neuter security** | See 8.7 | Tamper rules on these paths |
| **Hide scheduled tasks** (Tarrask) | Delete the `SD` value under `...\Schedule\TaskCache\Tree\<task>`; the task still runs but schtasks and the UI don't show it | Registry delete of `SD` under TaskCache by a non-svchost process |
| **Hide services** | `sc sdset` with deny ACEs, so the service disappears from `sc query`/`services.msc` | Service key DACL changes; enumerate `HKLM\SYSTEM\CCS\Services` directly |

### 8.6 Persistence locations (know the paths)
```
HKCU|HKLM\Software\Microsoft\Windows\CurrentVersion\Run / RunOnce / RunOnceEx
HKCU|HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon            Userinit, Shell, Notify
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<exe>   Debugger; GlobalFlag=0x200 + ...
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\<exe>              MonitorProcess (runs on exit)
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows             AppInit_DLLs + LoadAppInit_DLLs (blocked w/ Secure Boot)
HKLM\SYSTEM\CurrentControlSet\Control\Session Manager                 BootExecute, AppCertDlls\
HKLM\SYSTEM\CurrentControlSet\Services\<svc>                          ImagePath, Start, Type; Parameters\ServiceDll (svchost)
HKLM\SYSTEM\CurrentControlSet\Control\Lsa                             Authentication/Notification/Security Packages
HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\<name>           Driver (DLL loaded by spoolsv)
HKLM\SOFTWARE\Microsoft\Netsh                                         helper DLLs
HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\<GUID>      StubPath (runs per user at logon)
HKCU\Software\Classes\CLSID\{GUID}\InprocServer32 | LocalServer32     COM hijack (overrides HKLM)
HKCU\Software\Classes\<ProgID>\shell\open\command                     file-association hijack; UAC bypass (ms-settings)
HKCU\Environment                                                      UserInitMprLogonScript; COR_PROFILER / COR_ENABLE_PROFILING (.NET)
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache  Tree\ (names, SD) and Tasks\{GUID} (actions)
HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\...             RDP shadowing / utilman / sethc (with IFEO)
```
`...\Explorer\StartupApproved\Run` stores the enabled/disabled state of Run entries (Task Manager's Startup tab).

### 8.7 Defence and credential tampering through the registry
| Path / value | Effect |
|---|---|
| `HKLM\SYSTEM\CCS\Control\SecurityProviders\WDigest\UseLogonCredential = 1` | **Cleartext passwords** in lsass on the next logon |
| `HKLM\SYSTEM\CCS\Control\Lsa\RunAsPPL = 0` | Disables LSA protection (reboot needed; UEFI-locked if set that way) |
| `HKLM\SYSTEM\CCS\Control\Lsa\DisableRestrictedAdmin = 0` | Enables RDP pass-the-hash (Restricted Admin) |
| `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\...`, `...\Windows Defender\Exclusions\Paths` | Defender disable or exclusions (Tamper Protection blocks many of these) |
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA = 0` | Disables UAC |
| `HKLM\SYSTEM\CCS\Services\<EDR>\Start = 4` | Disable the EDR service (EDRs protect their own keys with registry callbacks) |
| `HKLM\SYSTEM\CCS\Control\WMI\Autologger\<session>\{provider}\Enabled = 0` | Silently disable ETW providers at boot |
| `LocalAccountTokenFilterPolicy = 1` (Policies\System) | Full admin token over the network for local admins (lateral movement) |

**Offline credential extraction**:
- `reg save HKLM\SAM` + `HKLM\SYSTEM` (+ `SECURITY`).
- The **boot key** is assembled from the *class names* of the `JD`, `Skew1`, `GBG` and `Data` keys under `SYSTEM\CCS\Control\Lsa`. It decrypts the SAM hashes.
- `SECURITY\Policy\Secrets` holds the LSA secrets (service passwords, machine account). `SECURITY\Cache` holds the DCC2 cached domain logons.
- Tools: secretsdump, mimikatz `lsadump::sam`.

### 8.8 Forensic artifacts in the registry
| Artifact | Location | Tells you |
|---|---|---|
| ShimCache / AppCompatCache | `SYSTEM\CCS\Control\Session Manager\AppCompatCache` | Executables *seen* (path and mtime); written at shutdown |
| Amcache | `Amcache.hve` | Executed or installed programs **with SHA-1** |
| BAM/DAM | `SYSTEM\CCS\Services\bam\State\UserSettings\<SID>` | Last execution time per user |
| UserAssist | `NTUSER\...\Explorer\UserAssist\{GUID}\Count` | GUI program launches (names are **ROT13**), run counts |
| ShellBags | `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` | Folders browsed, including deleted or removable ones |
| RecentDocs, RunMRU, TypedPaths, OpenSaveMRU | `NTUSER\...\Explorer\...` | User activity |
| USB | `SYSTEM\CCS\Enum\USBSTOR`, `SYSTEM\MountedDevices` | Device history |
| Services | `SYSTEM\CCS\Services` | Malicious services and drivers |

### 8.9 Registry telemetry (defender side)
- **Kernel**: `CmRegisterCallbackEx` (pre/post notification classes such as `RegNtPreSetValueKey`, `RegNtPreCreateKeyEx`, `RegNtPreDeleteKey`, `RegNtPreRenameKey`, `RegNtPreSaveKey`, `RegNtPreLoadKey`). A callback can **block** an operation (return an error status) or modify it. Registered with an **altitude**.
- **ETW**: Microsoft-Windows-Kernel-Registry.
- **Sysmon**: 12 (key create/delete), 13 (value set), 14 (rename).
- **Security**: 4657 (needs a SACL on the key), 4663.
- **the vendor**: `registry where` events with `registry.path`, `registry.key`, `registry.value`, `registry.data.strings`, `registry.data.type`.

```eql
registry where host.os.type == "windows" and event.type == "change" and
  registry.path : "HKEY_USERS\\*\\Software\\Classes\\CLSID\\*\\InprocServer32\\" and
  not registry.data.strings : ("?:\\Windows\\System32\\*", "?:\\Program Files*\\*") and
  not process.code_signature.trusted == true
```

---

## 9. NTFS and the file system

- **$MFT**: one record (1 KB) per file, holding attributes.
  - `$STANDARD_INFORMATION` (SI) has timestamps that **user mode can change** (`SetFileTime`, timestomping).
  - `$FILE_NAME` (FN) has timestamps that are **only updated by the kernel**.
  - **SI earlier than FN, or SI with zero sub-second precision, suggests timestomping.**
- **Alternate data streams**: `file.txt:hidden:$DATA`. They hide payloads and carry **Mark-of-the-Web** (`Zone.Identifier`, where `ZoneId=3` means Internet). MOTW drives SmartScreen and Office macro blocking, and **container formats (ISO/VHD/some archivers) that don't propagate it** are an initial-access bypass.
- **USN journal** (`$Extend\$UsnJrnl:$J`): a change log of creates, renames and deletes. Excellent for timelines, and attackers clear it with `fsutil usn deletejournal`.
- **Reparse points**: junctions, symlinks and mount points. **Redirect privileged file operations** (a SYSTEM service writing to a user-controllable path → arbitrary file write/delete LPEs).
- **Opportunistic locks (oplocks)**: pause a privileged process when it opens a file. Used to win TOCTOU races in those LPEs.
- **Hard links**: historically abused for the same thing (now restricted: they require write access to the target).
- **Delete-pending**: a file opened with `DELETE` + `FILE_DISPOSITION_INFORMATION`. It can still be written and mapped, but opening it fails. **Process ghosting** builds on this.
- **TxF** (transactional NTFS): deprecated, but still used by Process Doppelgänging.
- **Volume Shadow Copies**: snapshot backups. Ransomware deletes them (`vssadmin delete shadows`, `wmic shadowcopy delete`, `WMI Win32_ShadowCopy`). Attackers *read* them to copy locked hives and `NTDS.dit`.
- **Filter stack**: I/O manager → filter manager (**minifilters** at altitudes, e.g. AV at 320000–329999) → filesystem driver → volume → disk.

---

## 10. Services and the SCM

- **services.exe** (the SCM) reads `HKLM\SYSTEM\CurrentControlSet\Services\<name>`:

  | Value | Meanings |
  |---|---|
  | `ImagePath` | The service or driver binary |
  | `Type` | 0x1 kernel driver, 0x2 FS driver, 0x10 own process, 0x20 shared process (svchost) |
  | `Start` | 0 boot, 1 system, 2 auto, 3 demand, 4 disabled |
  | `ObjectName` | The account it runs as |

- **svchost services** load a DLL from `Parameters\ServiceDll`. Hijacking that value is stealthy persistence.
- Creation paths: `CreateService` / `sc create` / `New-Service`, or remotely through the SCM RPC interface (PsExec, `sc \\host`, Impacket `smbexec`/`psexec`). That generates **System event 7045** and **Security event 4697**.
- **Service SIDs** (`NT SERVICE\<name>`) give per-service ACLs. A service can restrict its token to its own service SID.
- **Kernel drivers** are also services (Type 1/2). BYOVD typically does `sc create x type= kernel binPath= ...` then `sc start`, or calls `NtLoadDriver` directly (needs SeLoadDriverPrivilege).

---

## 11. IRQL, DPCs, APCs

- IRQL levels: PASSIVE_LEVEL 0 (normal threads), APC_LEVEL 1, DISPATCH_LEVEL 2 (scheduler/DPCs; **no page faults, no waiting**), then DIRQL (device interrupts) and HIGH_LEVEL.
- Classic bugcheck: touching pageable memory at DISPATCH or above gives `IRQL_NOT_LESS_OR_EQUAL` (0xA) or `DRIVER_IRQL_NOT_LESS_OR_EQUAL` (0xD1).
- **DPC**: deferred procedure call, queued from an ISR and run at DISPATCH. Timers use DPCs too.
- **APC**: asynchronous procedure call, which runs in the context of a specific thread.
  - **Kernel APCs** (special and normal). Kernel APCs are also how the kernel delivers I/O completion into a thread's context.
  - **User APCs** run only when the thread is in an **alertable wait** (`SleepEx`, `WaitForSingleObjectEx` with bAlertable, `NtTestAlert`).
  - The **special user APC** (`NtQueueApcThreadEx2` with `QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC`, Windows 10 RS5+) runs without an alertable wait.
  - Injection: `QueueUserAPC` / `NtQueueApcThread` into a remote thread. ETW-TI logs `QUEUEUSERAPC_REMOTE`.
- **Work items and system threads**: `IoQueueWorkItem` / `PsCreateSystemThread` let drivers do PASSIVE-level work. Rootkits hide in system threads whose start address lies outside any loaded driver.

---

## 12. Kernel callbacks (EDR sensor building blocks)

| Callback | Gives you |
|---|---|
| `PsSetCreateProcessNotifyRoutineEx` / `Ex2` | Process create/exit. In the Ex version you can **block** creation by setting `CreateInfo->CreationStatus`. You get the parent, the *creating* thread/process (which differs from the parent under PPID spoofing), the image file object and the command line |
| `PsSetCreateThreadNotifyRoutine(Ex)` | Thread create/exit, including remote threads (creator PID ≠ owner PID) |
| `PsSetLoadImageNotifyRoutine(Ex)` | Image maps (EXE/DLL/driver): base, size, file name, and `ImageInfo->ImageSignatureLevel` etc. |
| `ObRegisterCallbacks` | Handle open/duplicate for process, thread and desktop objects. You can strip access |
| `CmRegisterCallbackEx` | Registry ops (pre/post). You can block or modify (see §8.9) |
| Filesystem minifilter (`FltRegisterFilter`) | IRP_MJ_CREATE/WRITE/SET_INFORMATION (rename/delete) etc. The basis of ransomware protection and file telemetry |
| WFP callouts / ALE layers | Network connect/accept attribution per process |
| `KeRegisterBugCheckCallback`, power callbacks, `IoRegisterShutdownNotification` | Misc |
| ETW (especially **Threat-Intelligence**) | Memory/thread/APC operations, see §13 |

Kernel callbacks are stored in arrays such as `PspCreateProcessNotifyRoutine` (up to 64 entries; each is an `EX_FAST_REF` to a callback block). EDR-killers that use BYOVD **zero these entries**. Defenders detect that by integrity-checking them, or by noticing that telemetry has gone silent.

---

## 13. ETW (Event Tracing for Windows)

- Roles:
  - **Providers** emit events. They come as manifest-based, TraceLogging, MOF (classic) or WPP.
  - **Controllers** start and stop **sessions** (`logman`, `xperf`, `StartTrace`/`EnableTraceEx2`).
  - **Consumers** read events in real time or from .etl files.
- Sessions have per-provider **keywords** (a bitmask) and a **level** for filtering. **Autologger** sessions start at boot (registry under `Control\WMI\Autologger`).
- **Microsoft-Windows-Threat-Intelligence (EtwTi)** is emitted from the *kernel* (e.g. inside `NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `NtMapViewOfSection`, `NtQueueApcThread`, `NtSetContextThread`, `NtReadVirtualMemory`, `NtWriteVirtualMemory`, `NtSuspendThread`, driver loads...).
  - Its consumers **must be PPL-Antimalware or higher**.
  - Event names: `ALLOCVM_REMOTE`/`LOCAL`, `PROTECTVM_*`, `MAPVIEW_*`, `QUEUEUSERAPC_REMOTE`, `SETTHREADCONTEXT_REMOTE`, `READVM_*`/`WRITEVM_*`, `SUSPEND/RESUME_THREAD/PROCESS`.
  - Not every "local" event is enabled by default, for volume reasons.
- **User-mode ETW is patchable**. `ntdll!EtwEventWrite` / `EtwEventWriteFull` can be patched to `ret`, which blinds .NET (Microsoft-Windows-DotNETRuntime) and other in-process providers. **Kernel ETW cannot be patched from user mode.** Kernel attackers instead disable the provider's enable info (`EtwThreatIntProvRegHandle` → `GuidEntry` → `ProviderEnableInfo`).
- Other useful providers:
  - Kernel-Process, Kernel-File, Kernel-Registry, Kernel-Network
  - DotNETRuntime (assembly loads), PowerShell (4104 script block logging)
  - Microsoft-Antimalware-Scan-Interface (AMSI), Security-Auditing (4688, 4624...), WMI-Activity, DNS-Client
- **Kernel call stacks**: ETW can capture a stack with an event (`EVENT_ENABLE_PROPERTY_STACK_TRACE`). the vendor uses this heavily (see 04).

---

## 14. PE format

```
DOS header ("MZ", e_lfanew @ 0x3C) → NT headers ("PE\0\0")
  FileHeader: Machine (0x8664 x64, 0x14c x86), NumberOfSections, TimeDateStamp, Characteristics (DLL 0x2000)
  OptionalHeader: Magic (0x20B PE32+), AddressOfEntryPoint (RVA), ImageBase, SectionAlignment(0x1000)/FileAlignment(0x200),
                  SizeOfImage, Subsystem, DllCharacteristics (DYNAMIC_BASE 0x40, NX_COMPAT 0x100, GUARD_CF 0x4000), DataDirectory[16]
Section table: Name, VirtualAddress, VirtualSize, PointerToRawData, SizeOfRawData, Characteristics (CODE/EXECUTE/READ/WRITE)
```
- Data directories:

  | Index | Directory |
  |---|---|
  | 0 | Export |
  | 1 | Import |
  | 2 | Resource |
  | 3 | Exception (.pdata) |
  | 4 | Security (Authenticode; a *file offset*, not an RVA) |
  | 5 | BaseReloc |
  | 6 | Debug (PDB path!) |
  | 9 | TLS |
  | 10 | Load Config (CFG, security cookie) |
  | 12 | IAT |
  | 13 | Delay Import |
  | 14 | CLR (.NET) |

- **RVA → file offset**: `off = rva - section.VirtualAddress + section.PointerToRawData`.
- **Imports**: an array of `IMAGE_IMPORT_DESCRIPTOR`, each with OriginalFirstThunk (INT/ILT: names or ordinals) and FirstThunk (IAT, which the loader overwrites with resolved addresses). **Imphash** is an MD5 of the normalised import list; it's used for clustering.
- **Exports**: `IMAGE_EXPORT_DIRECTORY` has three parallel arrays: AddressOfFunctions, AddressOfNames, AddressOfNameOrdinals. If the RVA falls *inside the export directory*, it's a **forwarder** string (e.g. `NTDLL.RtlAllocateHeap`).
- **TLS callbacks** run before the entry point. **.pdata** holds `RUNTIME_FUNCTION` + `UNWIND_INFO`, which x64 stack walks need.
- **Relocations** let the image load at a non-preferred base (ASLR). Reflective loaders apply them manually.
- **Rich header**: undocumented linker/compiler metadata between the DOS stub and the PE header. Useful for clustering and attribution.
- **Authenticode**: the signature covers the file *except* the checksum, the security directory entry, and the certificate table itself. Data appended inside the certificate table doesn't break the signature (MS13-098; now opt-in strict).
- Indicators of packing: high entropy (above 7), tiny import table, odd section names (`UPX0`), RawSize 0 with large VirtualSize, entry point in the last section.

---

## 15. Drivers and I/O

- `DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING RegistryPath)` sets up `DriverObject->MajorFunction[IRP_MJ_*]` and `DriverUnload`, then calls `IoCreateDevice` + `IoCreateSymbolicLink` (`\Device\Foo` → `\??\Foo`).
- **IRP**: the I/O request packet. It has a stack of `IO_STACK_LOCATION` entries, one per device in the stack (filter drivers). Drivers either complete it (`IoCompleteRequest`) or pass it down (`IoCallDriver`).
- **IOCTL** = `CTL_CODE(DeviceType, Function, Method, Access)`. Transfer methods:

  | Method | Behaviour |
  |---|---|
  | METHOD_BUFFERED | Kernel copies to/from `SystemBuffer` |
  | METHOD_IN/OUT_DIRECT | MDL |
  | **METHOD_NEITHER** | Raw user pointers. The classic bug source: missing `ProbeForRead` / try-except |

- **Device security**: `IoCreateDeviceSecure` with an SDDL. **Without `FILE_DEVICE_SECURE_OPEN`**, the ACL may not apply to `\Device\Foo\anything`, a classic bug.
- **BYOVD** reversing workflow:
  1. Find `DriverEntry`, then the IRP_MJ_DEVICE_CONTROL handler.
  2. Map out its switch on `IoControlCode`.
  3. Look for arbitrary read/write (`MmMapIoSpace`, `ZwMapViewOfSection` of `\Device\PhysicalMemory`, `memcpy` to a user-controlled address), arbitrary MSR writes (`__writemsr`), or `ZwTerminateProcess`/`ZwOpenProcess` on an arbitrary PID (EDR killers).
  4. Check the device ACL: can a non-admin open it?
- **Driver signing**: since Windows 10 1607, new kernel drivers need **Microsoft attestation signing** (through the Hardware Dev Center). Older cross-signed drivers still load, which is why old vulnerable drivers remain useful to attackers.

---

## 16. Memory forensics (Volatility 3; runs fine on macOS: `pip install volatility3`)

| Plugin | Finds |
|---|---|
| `windows.pslist` vs `windows.psscan` | List walk vs pool-tag scan. A process present in psscan but missing from pslist was **DKOM-unlinked** (or has exited) |
| `windows.pstree`, `windows.cmdline` | Lineage, command lines (from the PEB, so they can be spoofed) |
| `windows.malfind` | VADs that are **private + executable** (especially RWX) and start with an MZ header or code. The injected-code classic |
| `windows.ldrmodules` | Compares the VAD image mappings with the three PEB loader lists. A DLL mapped but **missing from the PEB lists = unlinked/hidden** |
| `windows.vadinfo`, `windows.vadyarascan` | VAD details; YARA over process memory |
| `windows.handles`, `windows.mutantscan` | Handles (e.g. to lsass), malware mutexes |
| `windows.netscan` | Sockets and connections with the owning PID |
| `windows.svcscan`, `windows.driverscan`, `windows.modules`/`modscan` | Services, drivers (unlinked drivers show up in the scan only) |
| `windows.callbacks`, `windows.ssdt` | Kernel callback arrays (rogue or missing entries), SSDT hooks |
| `windows.registry.hivelist`, `windows.registry.printkey`, `windows.registry.userassist` | Registry from memory, including **volatile keys** that never hit disk |
| `windows.hashdump`, `windows.lsadump` | Credentials from the in-memory SAM/SECURITY hives |

**Checklist for injected code** (what Moneta, PE-sieve, malfind and EDR scanners all look for):
1. Executable `MEM_PRIVATE`, or executable `MEM_MAPPED` that isn't an image.
2. `AllocationProtect` ≠ `Protect` (RW → RX), or RWX anywhere.
3. A PE header (`MZ`/`PE`) in private memory, or a wiped or stomped header.
4. `MEM_IMAGE` with **non-shared (modified) executable pages**.
5. Image mapped from a file that's deleted, transacted, or differs from disk.
6. A DLL in the VADs but not in the PEB loader lists, or the reverse.
7. Threads whose start address, or any stack frame, lies in regions 1–5.

---

## 17. WinDbg cheat sheet (to talk about, even without a Windows box)

```
.symfix; .reload              symbols
!process 0 0 lsass.exe        find EPROCESS
.process /i /p <eproc>; g     switch context (kernel dbg)
dt nt!_EPROCESS <addr> Protection Token
!peb  /  !teb                 PEB/TEB
!vad <addr> / !address        memory regions & protection
!pte <va>                     page table walk
!pfn <pfn>                    physical page state
lm / lmvm ntdll               modules
x ntdll!*Alloc*               symbol search
u / uf <addr>                 disassemble / whole function
bp / bu / ba r8 <addr>        breakpoints (unresolved / hardware)
k / kb / kv                   call stack
!object \Device / !handle / !token
!reg querykey \REGISTRY\MACHINE\SOFTWARE   registry from the debugger (also !reg hivelist, !reg kcb)
!drvobj <drv> 2 / !irp / !devstack
!poolused / !pool <addr>      pool tags / allocation owning an address
dx @$curprocess.Threads       data model queries
dps nt!PspCreateProcessNotifyRoutine L40 (callback array; mask EX_FAST_REF low 4 bits)
```

---

## 18. Debugger internals (Interviewer 2's area)

- **Attach = a DebugObject + DebugPort**. Attaching creates a **DebugObject** and stores it in `EPROCESS.DebugPort`. The debugger waits for events via `DbgUiWaitStateChange` → `NtWaitForDebugEvent`; the debuggee's exceptions are routed to the debugger before anything else.
- **The breakin thread**: attaching injects a remote thread that runs `DbgUiRemoteBreakin` → `DebugBreak`. It's the thread you see appear right after you attach.
- **Why the anti-debug flags light up**:
 - `PEB.BeingDebugged` is set because the DebugObject exists. `NtQueryInformationProcess` classes `ProcessDebugPort (7)`, `ProcessDebugObjectHandle (0x1E)` and `ProcessDebugFlags (0x1F)` read the same state.
 - The loader sets the `NtGlobalFlag` heap flags (`FLG_HEAP_ENABLE_TAIL_CHECK 0x10`, `FLG_HEAP_ENABLE_FREE_CHECK 0x20`, `FLG_HEAP_VALIDATE_PARAMETERS 0x40` → `& 0x70`) when it sees a debugger at process init, which changes CRT heap behaviour.
- **Breakpoint kinds**:
 - **Software**: `int 3` = `0xCC` overwrites the first opcode byte; the debugger saves the original and restores it to single-step over. Detect via unexpected `0xCC` or a `.text` checksum mismatch.
 - **Hardware**: `DR0–DR3` hold up to 4 addresses, `DR7` sets enables + conditions (execute/read/write, length), `DR6` reports which fired. Invisible to memory scanning — which is exactly why the patchless AMSI bypass uses one.
 - **Single-step**: `EFLAGS.TF` (bit 8) raises `STATUS_SINGLE_STEP` after one instruction.
- **Exception flow** (`KiDispatchException`): first-chance to the debugger → if unhandled, SEH/VEH → second-chance to the debugger → process termination. This is `sxe`/`sxd`/`gn` in WinDbg.
- **VEH vs SEH**: `AddVectoredExceptionHandler` is **process-global and runs before** frame-based SEH. A VEH + hardware breakpoint on `AmsiScanBuffer` lets the handler fake the result and skip the function (patchless AMSI bypass) — and the same VEH trick underpins several anti-debug schemes.
- **Kernel debugging**: WinDbg over **KDNET** (network) or **KDCOM** (serial). It sets the kernel debug port and can break into, single-step, and read physical memory; **PatchGuard is disabled while the kernel debugger is attached**.
- Have a tool story ready: GEF/GDB or a WinDbg script you wrote — Interviewer 2 wrote GEF, so expect this to be conversational territory.

---

## 19. WFP, minifilters and ALPC (sensor depth)

**WFP (Windows Filtering Platform)**
- A kernel **filter engine**; **callout drivers** register **callouts** + **filters**. A filter = a **layer** + a **condition** set + an **action** (permit/block/callout).
- The layers that carry **process/credential context** are the **ALE layers**: `FWPM_LAYER_ALE_AUTH_CONNECT` (outbound) and `..._ALE_AUTH_RECV_ACCEPT` (inbound), plus their `_V4`/`_V6` variants; stream layers carry data. Per-process attribution happens at the ALE layers via the process token / app ID.
- A callout's `classifyFn` runs at the layer and decides permit/block/inspect. This is how the sensor attributes a connection to a process — and how an EDRSilencer-style attack *adds* a filter (user-mode `FwpmEngineOpen` + `FwpmFilterAdd`) that blocks the EDR's outbound traffic.
- Detection: Security events 5157 (connection permitted/blocked) and 5440/5441 (WFP callout/filter changes).

**Minifilter / filter manager**
- The **filter manager (FltMgr)** sits between the I/O manager and the filesystem. A minifilter registers with `FltRegisterFilter` and an **altitude** (ordering number; AV = 320000–329999, top of the FS stack).
- Callbacks are **pre-op** (can block, modify, or pend the operation) and **post-op** on `IRP_MJ_CREATE`, `READ`, `WRITE`, `SET_INFORMATION` (rename/delete), `CLEANUP`.
- Ransomware protection lives here: the pre-op buffers/defers writes, the post-op scores entropy/header/rename behaviour and canary-file touches, and rollback restores from cache/VSS.
- "Direct" `NtCreateFile` does **not** skip a minifilter — the same IRP stack is built. Only a filter *lower* in the stack (volume/disk level) sees below it, so malware more often attacks the minifilter's own files/keys than bypasses its I/O view.

**ALPC (Advanced Local Procedure Call)**
- Fast **local** IPC: kernel **port objects**, client/server connections, and messages that can attach **sections** for zero-copy transfer.
- Users: **lsass**, **csrss**, **winlogon**, SMSS, and **RPC-over-ALPC**. So local attacks that reach lsass/winlogon run over ALPC.
- Why it matters to detection: it's a *local-only* transport whose telemetry is sparse compared to named pipes, so it's an attractive path for credential/token handoff and some injection. Recognise `NtAlpcConnectPort` / `NtAlpcSendWaitReceivePort` and the `\RPC Control` namespace.
