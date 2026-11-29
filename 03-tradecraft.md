# 03 — Tradecraft Cram Sheet (offence ↔ detection)

Answer every technique with the same five parts: **Mechanism → API chain → artifacts → detection → evasion → counter.**

## 1. Code injection and execution

| Technique | API chain | What catches it |
|---|---|---|
| **Classic remote thread** | `OpenProcess` → `VirtualAllocEx(RW/RWX)` → `WriteProcessMemory` → `CreateRemoteThread` / `NtCreateThreadEx` | ETW-TI ALLOCVM_REMOTE + WRITEVM_REMOTE; thread-create callback with creator ≠ owner; **thread start address in unbacked memory** |
| **APC injection / Early Bird** | `CreateProcess(SUSPENDED)` → alloc/write → `QueueUserAPC` on the primary thread → `ResumeThread` | ETW-TI QUEUEUSERAPC_REMOTE whose target is unbacked; process created suspended by an unusual parent |
| **Thread hijacking** | `SuspendThread` → `GetThreadContext` → set `Rip` → `SetThreadContext` → `ResumeThread` | ETW-TI SETTHREADCONTEXT_REMOTE; RIP pointing to unbacked memory |
| **Process hollowing (RunPE)** | Create suspended → `NtUnmapViewOfSection` of the image → alloc at ImageBase → write PE → fix `PEB.ImageBaseAddress` → set the entry (`Rcx` in the initial context) → resume | The main image is MEM_PRIVATE rather than MEM_IMAGE; PEB image base ≠ mapped image; on-disk path doesn't match memory |
| **Mapping injection** | `NtCreateSection` → `NtMapViewOfSection` locally (RW) and remotely (RX) → trigger | Avoids WriteProcessMemory. ETW-TI MAPVIEW_REMOTE; executable MEM_MAPPED that isn't an image |
| **Module stomping / DLL hollowing** | `LoadLibrary` a benign DLL (or map it) → overwrite its `.text` with the payload → execute | The code *looks* image-backed. Catch it with **modified image pages** (private CoW pages in an image), in-memory vs on-disk .text compare, or call stack frames inside a DLL that was never called legitimately |
| **Phantom DLL hollowing** | TxF-modified DLL mapped as an image | Image section from a transacted file |
| **Process Doppelgänging** | TxF: write the payload into a transacted file → `NtCreateSection(SEC_IMAGE)` → roll back → `NtCreateProcessEx` from the section | Image file object belongs to a transaction / no longer exists |
| **Herpaderping** | Write the payload → create the image section → **overwrite the file with benign content** → create the thread (callbacks fire now and see the benign file) | File modified after the section was created; hash of the file ≠ hash of the mapped image |
| **Ghosting** | Put the file in delete-pending state (`FILE_DISPOSITION`) → write → create section → close (file vanishes) → create process | Process image file deleted or delete-pending at creation time |
| **Reflective DLL / sRDI** | The loader stub maps the PE manually: resolve imports via PEB walk, apply relocs, call DllMain | Unbacked RX holding an MZ/PE header (or stomped header); no image-load event; LoadLibrary-less module |
| **Callback execution** | Run shellcode through `EnumWindows`, `CreateTimerQueueTimer`, `EnumSystemLocalesA` etc. | Call stack: a legitimate API calling back into unbacked memory |
| **Threadless injection** | Hook an exported function in the remote process (patch a few bytes) so that a normal call triggers the payload | No thread creation or APC; detect the remote write to an image (WRITEVM_REMOTE into a MEM_IMAGE page) |
| **PoolParty** (SafeBreach, 2023) | Abuse the target's **thread pool** objects (work items, timers, I/O completion) to run code | No CreateRemoteThread. Detect the remote handle duplication of a worker factory / IoCompletion plus remote writes |
| **DLL side-loading / search-order hijack** | Drop a malicious DLL next to a signed EXE that loads it by name | Signed binary loading an unsigned DLL from a user-writable path; unusual paths for well-known EXEs |

## 2. EDR and telemetry evasion

**User-mode hooks and syscalls**
- EDR **inline hooks** sit in ntdll / kernel32 as a `jmp` at the start of an Nt* stub.
- **Unhooking**: map a fresh ntdll from disk, `\KnownDlls\ntdll.dll`, or a suspended process, then copy `.text` over.
  - Detect: ntdll read or mapped from disk by a non-loader, `VirtualProtect` on ntdll `.text`, or modified image pages vanishing or appearing.
- **Direct syscalls** (SysWhispers): the `syscall` instruction lives in the malware.
  - Detect: the kernel sees a syscall whose return address isn't in ntdll/win32u. ETW call stacks show the final user frame in unbacked or non-ntdll memory. Instrumentation callbacks (`ProcessInstrumentationCallback`) also catch it.
- **Indirect syscalls**: set up `eax`/`r10` yourself, then `jmp` to the `syscall; ret` inside ntdll.
  - Detect: the stack frame *above* ntdll is unbacked, or the ntdll function on the stack doesn't match the SSN (e.g. frame says NtClose, eax says NtAllocateVirtualMemory).
- **Hell's / Halo's / Tartarus' Gate**: resolve SSNs at runtime from the stub bytes or from neighbouring stubs when hooked.

**Call stacks and sleep**
- **Call stack spoofing**:
  - Return-address spoofing: a `jmp [rbx]` gadget in a legitimate module.
  - Synthetic frames (SilentMoonwalk, ThreadStackSpoofer), forged to pass unwinding.
  - Detect: frames whose return address isn't preceded by a `call` instruction, unwind inconsistencies, gadget-only modules.
- **Sleep obfuscation** (Ekko, Foliage, Zilean, Cronos): while beaconing is asleep, use timers/APCs plus a ROP chain to make the image RW and encrypt it (often `SystemFunction032` = RC4), then decrypt and restore RX on wake.
  - Detect: memory-scanning timing becomes useless, so look for the **behaviour**:
    - `NtContinue`/`NtSetContextThread` chains from the thread pool
    - Timer callbacks pointing to `NtContinue`
    - VirtualProtect cycles on the same region
    - Thread stacks waiting with unbacked return addresses (Hunt-Sleeping-Beacons, Patriot)

**AMSI and ETW**
- **AMSI bypass**:
  - Patch `amsi!AmsiScanBuffer` to return `E_INVALIDARG` / `AMSI_RESULT_CLEAN`.
  - Set `amsiInitFailed` via reflection in PowerShell.
  - Do it **patchless with hardware breakpoints + a VEH** (DR0 on AmsiScanBuffer; the handler fakes the result and skips the function).
  - Detect: memory-integrity checks on amsi.dll, `VirtualProtect` on amsi.dll, VEH registration plus `SetThreadContext` with debug registers, AMSI provider tamper events.
- **ETW patching**: `ntdll!EtwEventWrite` → `ret 0` (`xor eax,eax; ret`). This blinds in-process user-mode providers (.NET assembly loads).
  - Detect: kernel-side telemetry still works; modified ntdll page; ETW-TI PROTECTVM on ntdll.

**Process attributes**
- **PPID spoofing**: `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`. Detect: the creator PID in the kernel callback ≠ the reported parent. the vendor exposes `process.Ext.real_parent` / effective parent fields.
- **Command-line spoofing**: start suspended, then rewrite `PEB.ProcessParameters.CommandLine`. The kernel callback captured the original.
- **BlockDLLs**: `PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON` stops non-MS-signed EDR DLLs being injected. EDRs counter by getting their DLL Microsoft-signed, or by not relying on injected DLLs.

**Killing or blinding the EDR**
- **BYOVD EDR killers** (e.g. vulnerable drivers abused by "AuKill", "Terminator"-style tools): kill the protected processes from the kernel, or zero the callback arrays / ETW-TI provider enable flag.
  - Detect: driver load events checked against the LOLDrivers list or hashes, and the blocklist; service creation of kernel drivers; telemetry going silent (heartbeat gaps).
- **EDRSilencer-style**: add **WFP filters** to block the EDR process's outbound traffic.
  - Detect: WFP filter-add events (Security 5441/5157 etc.) naming the EDR binaries.
- **PPL killing / PPL tampering**, and setting the EDR's token to Untrusted (token "sandboxing", e.g. a `SetTokenInformation` integrity downgrade).

## 3. Credential access

| Technique | Detect |
|---|---|
| `MiniDumpWriteDump` on lsass (procdump, Task Manager, `comsvcs.dll,MiniDump` via rundll32) | `ObRegisterCallbacks`: handle to lsass with VM_READ from an unusual process; call stack containing `dbghelp`/`dbgcore`; dump file creation |
| Handle duplication (find an existing lsass handle in another process and duplicate it) | Handle dup events targeting lsass |
| `PssCaptureSnapshot` / silent process exit (WerFault dumps lsass via IFEO GlobalFlag 0x200 + SilentProcessExit) | Registry IFEO/SilentProcessExit keys; WerFault reading lsass |
| Direct read of lsass with custom parsing (nanodump, etc.) | ETW-TI READVM_REMOTE against lsass |
| Mitigations | RunAsPPL, Credential Guard, ASR rule "Block credential stealing from lsass" |
| SAM/SYSTEM/SECURITY hive copies (`reg save`, shadow copies) | reg.exe save of SAM; VSS creation |
| DCSync (replication rights; `DRSGetNCChanges`) | 4662 with replication GUIDs from a non-DC |
| Kerberoasting / AS-REP roasting | 4769 with RC4 encryption types; unusual SPN request volume |

## 4. Persistence (fast list)

- Run/RunOnce keys
- Services (`sc create`, 7045)
- Scheduled tasks (4698, and the `TaskCache` registry)
- WMI event subscriptions (`__EventFilter`/`CommandLineEventConsumer`)
- COM hijacking (HKCU `CLSID\...\InprocServer32`)
- IFEO `Debugger`
- AppInit_DLLs, AppCertDlls
- LSA auth/notification packages, Netsh helper DLLs
- Print monitors / port monitors
- Startup folder, BITS jobs, Office add-ins

Detect: registry/file monitoring on these locations, plus *who* wrote them (process lineage and signature).

## 5. Initial access and LOLBins

- Container files (ISO/IMG/VHD, which historically bypassed MOTW), LNK files with long arguments, HTML smuggling, OneNote, MSI, ClickOnce, malicious installers, SEO poisoning.
- LOLBins: `rundll32`, `regsvr32 /i:url scrobj.dll` (Squiblydoo), `mshta`, `certutil -urlcache`, `msbuild` inline tasks, `installutil`, `wmic`, `cmstp`, `odbcconf`, `forfiles`, and `curl` (now built in).
- **Detection framing**: parent→child relationships (e.g. Office → script host), unusual network connections from LOLBins, rarely seen command-line patterns, MOTW (`Zone.Identifier`) propagation.

## 6. Interview "build your loader / break their detection" prompts

Expect: *"You have a shellcode payload and our EDR on the box. Walk me through getting it to run, then tell me how we catch you."*

Model answer skeleton:
1. **Delivery**: a signed-binary sideload rather than a raw EXE, so the process tree looks legitimate.
2. **Staging**: decrypt in memory and avoid RWX (RW → RX). Prefer image-backed memory (module stomping) so the code isn't sitting in unbacked memory.
3. **Execution**: avoid remote injection where you can (self-injection in the sideloaded process). If it has to be remote, use thread-pool or callback execution instead of CreateRemoteThread.
4. **Syscalls**: indirect syscalls plus call stack spoofing to keep the kernel stacks plausible.
5. **Runtime**: sleep obfuscation; no ETW/AMSI patching (patching itself is a signal).
6. **How you catch it**:
   - Module stomping → modified image pages / code-integrity mismatch.
   - Spoofed stacks → unwinding anomalies and gadget frames.
   - Sleep obfuscation → `NtContinue` timer chains.
   - Sideloading → rare unsigned DLL beside a signed EXE.
   - Network beaconing → periodicity analysis.

   **Layer the weak signals** into one higher-confidence behaviour rule. This is exactly how the vendor thinks about it (see 04).

---

## 7. Authentication, Kerberos and DPAPI

**NTLM**
- Hashes: **NT** = MD4 of the UTF-16LE password; **LM** = DES-based, disabled by default since Vista but sometimes still present.
- Auth is **challenge-response**: server sends an 8-byte challenge. **NTLMv1** DES-encrypts the challenge with the hash (crackable). **NTLMv2** adds a client nonce + timestamp with an HMAC-MD5 response (no replay, but still crackable offline).
- **Pass-the-hash**: supply the NT hash directly in the response — no password needed. **Overpass-the-hash**: exchange the hash for a Kerberos TGT (Rubeus `asktgt`, `sekurlsa::pth`).
- **NTLM relay**: forward the victim's challenge-response to another target (SMB/LDAP/HTTP/AD CS). Requires SMB signing off / LDAP without signing + channel binding (EPA) off. Classic chain: coerce auth (**PetitPotam** = MS-EFSRPC `EfsRpcOpenFileRaw`, **PrinterBug** = MS-RPRN, **DFSCoerce** = MS-DFSNM) → relay to LDAP/AD CS → DCSync rights or a DC machine certificate.
- Detection: **4624** logon type 3 with NTLM where `WorkstationName` ≠ source IP (the cleanest relay tell); **4776** (DC credential validation); **8004** (NTLM operational log); **4648** (explicit credential use). Mitigations: enforce SMB signing, LDAP signing + channel binding, `Restrict NTLM`.

**Kerberos**
- Flow: **AS-REQ** (encrypted with the user's key) → **AS-REP** carrying a **TGT** encrypted with `krbtgt`'s key → **TGS-REQ** (TGT + target SPN) → **TGS-REP** with the **service ticket** → present it. The **PAC** carries group SIDs and is validated by the target.
- **Kerberoasting**: request a service ticket for an SPN whose account has a weak password; the ticket is encrypted with the *service account's* key, so crack it offline. Detect **4769** with RC4 (0x17) and unusual SPN volume.
- **AS-REP roasting**: an account with "Do not require pre-authentication" returns a crackable AS-REP. Detect **4768** with pre-auth type 0.
- **Golden ticket** = forge a TGT with the `krbtgt` hash (needs domain admin). **Silver ticket** = forge a *service* ticket with a service-account hash — no DC contact, so it evades 4769.
- **Delegation**: **unconstrained** (the service holds TGTs; a compromised host leaks them from LSASS); **constrained** via **S4U2Self/S4U2Proxy**; **resource-based constrained (RBCD)** — write `msDS-AllowedToActOnBehalfOfOtherIdentity` on a computer object and use a machine account for S4U2Self.
- Detect: 4769/4768 with anomalous ticket lifetimes (golden often 10 years) or PAC anomalies; 5136/4741/4742 on `msDS-AllowedToActOnBehalfOfOtherIdentity` for RBCD. **Pass-the-ticket/pass-the-key** inject a stolen ticket or hash-derived key (Rubeus `ptt`).

**DPAPI**
- `CryptProtectData`/`CryptUnprotectData` protect blobs under a **master key** (512-bit, renewed ~every 3 months, kept forever under `%APPDATA%\Microsoft\Protect\<SID>\`).
- The master key is encrypted with a key derived from the **user password (SHA1 or NT/MD4 hash) + SID + a 16-byte salt via PBKDF2**. So offline decryption needs the master key file + the user's password or NT hash. Machine-scope blobs use the **DPAPI_SYSTEM** LSA secret instead.
- **Domain users** also have a **domain backup key** (recoverable via RPC), so a domain admin can decrypt user master keys without the user's password.
- **CREDHIST** (in the profile) holds previous password hashes (SHA1 + NT) — used to decrypt master keys after a password change.
- Browser theft: Chrome/Edge store an `os_crypt` key in `Local State`; older "v10" = DPAPI, newer "v11" = **App-Bound Encryption** (a SYSTEM service verifies the calling app, so stealers must inject into the browser or elevate via COM).

---

## 8. Privilege escalation (fast list)

- **Token impersonation**: an account with `SeImpersonatePrivilege` (services, IIS, SQL) + a named pipe → `ImpersonateNamedPipeClient` → impersonate the connecting SYSTEM client. The **Potato family** coerces SYSTEM to connect to your pipe (RPC/PrinterBug), then impersonates. Variants: **RottenPotato** (coerce + relay), **JuicyPotato** (CLSID abuse on newer Windows), **PrintSpoofer** (PrinterBug).
- **Service misconfiguration**: unquoted service path, weak service DACL (`sc sdshow`), or a writable `ImagePath`/`ServiceDll` → replace the binary/DLL and restart.
- **DLL hijacking LPE**: a high-integrity process loads a DLL from a user-writable path — drop yours there.
- **Registry auto-elevation / UAC**: `ms-settings`/fodhelper `shell\open\command` hijacks, `COR_PROFILER`, auto-elevating COM monikers (UACME).
- **Kernel BYOVD**: arbitrary read/write → token swap, `PreviousMode` flip, or zeroing the callback arrays.
- Detection: 4672 (special privileges) and 4624 with impersonation levels, 7045/4697 service creation, high-integrity children of unusual parents, `SeImpersonatePrivilege` on unexpected accounts.
