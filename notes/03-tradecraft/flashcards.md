# Flashcards: 03 Tradecraft (offence ↔ detection)
# Format: Question ||| Answer

## Injection and execution
Classic remote thread injection API chain and detection? ||| `OpenProcess` → `VirtualAllocEx` → `WriteProcessMemory` → `CreateRemoteThread`/`NtCreateThreadEx`. ETW-TI ALLOCVM_REMOTE + WRITEVM_REMOTE; thread creator ≠ owner; thread start in unbacked memory.
APC injection / Early Bird detection? ||| ETW-TI `QUEUEUSERAPC_REMOTE` with an unbacked target; process created suspended by an unusual parent.
Thread hijacking? ||| Suspend → GetThreadContext → set Rip → SetThreadContext → Resume. ETW-TI `SETTHREADCONTEXT_REMOTE`; RIP in unbacked memory.
Process hollowing steps and tells? ||| Create suspended → NtUnmapViewOfSection → alloc at ImageBase → write PE → fix PEB ImageBase → set entry → resume. Tells: main image is `MEM_PRIVATE`, PEB base ≠ mapped image, disk path ≠ memory.
Mapping injection? ||| `NtCreateSection` + `NtMapViewOfSection` local (RW) and remote (RX). Avoids WriteProcessMemory. ETW-TI MAPVIEW_REMOTE; executable MEM_MAPPED non-image.
Module stomping / DLL hollowing and its detection? ||| Overwrite a benign DLL's `.text` with the payload. Looks image-backed; catch via modified image pages, disk-vs-memory .text compare, or stack frames in a DLL that never legitimately ran.
Process Doppelgänging? ||| Payload in a TxF transacted file → `NtCreateSection(SEC_IMAGE)` → roll back → `NtCreateProcessEx`. Image file belongs to a transaction or is gone.
Herpaderping? ||| Write payload → create section → overwrite file with benign content → create thread (callbacks see the benign file). File modified after section creation.
Process Ghosting? ||| Delete-pending file → write → create section → close (file vanishes) → create process. Image file deleted at creation time.
What does each file-based technique fool? ||| Hollowing: image path. Stomping: unbacked-memory checks. Doppelgänging/herpaderping/ghosting: the file scan at process-callback time.
Reflective DLL / sRDI tells? ||| Unbacked RX with MZ/PE header (or stomped), PEB walk, manual relocs/imports, no image-load event.
Callback execution examples? ||| `EnumWindows`, `CreateTimerQueueTimer`, `EnumSystemLocalesA`. Stack shows a legitimate API calling into unbacked memory.
Threadless injection? ||| Hook an exported function in the remote process so a normal call triggers the payload. Detect remote write into a MEM_IMAGE page.
PoolParty (SafeBreach, 2023)? ||| Abuse target thread-pool objects (work items, timers, IO completion) to run code. Detect remote handle duplication of worker factory/IoCompletion plus remote writes.
DLL side-loading detection? ||| Signed binary loading an unsigned DLL from a user-writable path; unusual paths for well-known EXEs.

## EDR and telemetry evasion
How are ntdll hooks removed (unhooking)? ||| Map a fresh ntdll from disk, `\KnownDlls\ntdll.dll`, or a suspended process; copy `.text` over. Detect via VirtualProtect on ntdll .text, ntdll read by a non-loader, modified pages.
Direct syscalls detection? ||| Return address not in ntdll/win32u; ETW call stacks end in unbacked/non-ntdll memory; instrumentation callbacks.
Indirect syscalls detection? ||| Frame above ntdll is unbacked, or the ntdll function on the stack doesn't match the SSN.
Hell's / Halo's / Tartarus' Gate? ||| Runtime SSN resolution from the stub bytes, or neighbouring stubs when hooked.
Call stack spoofing types and detection? ||| Return-address spoofing (`jmp [rbx]` gadget) and synthetic frames (SilentMoonwalk, ThreadStackSpoofer). Detect: return address not preceded by `call`, unwind inconsistencies, gadget-only modules.
How does sleep obfuscation work? ||| Timers/APCs + ROP chain make the image RW, encrypt it (often `SystemFunction032`), then decrypt and restore RX on wake (Ekko, Foliage, Zilean, Cronos).
Sleep obfuscation detection? ||| `NtContinue`/`NtSetContextThread` chains from the thread pool, timer callbacks pointing to NtContinue, VirtualProtect cycles on one region, sleeping stacks with unbacked return addresses.
AMSI bypass types? ||| Patch `AmsiScanBuffer` (return E_INVALIDARG/clean), `amsiInitFailed` via reflection, or patchless with hardware breakpoint + VEH. Detect memory integrity of amsi.dll, VirtualProtect on it, VEH + SetThreadContext with debug registers.
ETW patching and detection? ||| `EtwEventWrite` → `xor eax,eax; ret` blinds in-process providers (.NET). Kernel telemetry survives; detect modified ntdll page and ETW-TI PROTECTVM.
PPID spoofing detection? ||| Kernel callback creator PID differs from reported parent; the vendor exposes effective/real parent fields.
Command-line spoofing? ||| Start suspended, rewrite `PEB.ProcessParameters.CommandLine`. The kernel callback captured the original.
BlockDLLs and the EDR counter? ||| `BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON` stops non-MS-signed DLL injection. EDRs counter with MS-signed DLLs or by not relying on injected DLLs.
BYOVD EDR killer detection? ||| Driver-load events against LOLDrivers/blocklist hashes, kernel service creation, heartbeat gaps.
EDRSilencer-style attack? ||| WFP filters blocking the EDR's outbound traffic. Detect via WFP filter-add events naming EDR binaries.

## Credential access
Ways to dump lsass and their detection? ||| MiniDumpWriteDump (procdump, `comsvcs.dll,MiniDump`): ObRegisterCallbacks VM_READ handle, dbghelp/dbgcore in the stack, dump file creation.
Handle-duplication LSASS dump? ||| Find an existing lsass handle in another process and `DuplicateHandle` it. Detect handle-dup events targeting lsass.
Silent process exit dump? ||| IFEO `GlobalFlag 0x200` + SilentProcessExit makes WerFault dump lsass. Detect the registry keys and WerFault reading lsass.
Mitigations against lsass dumping? ||| RunAsPPL, Credential Guard, ASR rule "Block credential stealing from lsass".
DCSync and Kerberoasting detection? ||| DCSync: 4662 with replication GUIDs from a non-DC. Kerberoasting: 4769 with RC4 types, unusual SPN request volume.

## Persistence and initial access
Fast persistence list? ||| Run keys, services (7045), scheduled tasks (4698), WMI subscriptions, COM hijack, IFEO, AppInit_DLLs/AppCertDlls, LSA packages, netsh helpers, print monitors, startup folder, BITS, Office add-ins.
How do you detect persistence? ||| Monitor those locations and who wrote them (process lineage, signature).
LOLBins and detection framing? ||| rundll32, regsvr32 (Squiblydoo), mshta, certutil, msbuild, installutil, wmic, cmstp. Detect parent→child relationships, network from LOLBins, rare command lines, MOTW propagation.
Container-based initial access? ||| ISO/IMG/VHD (historical MOTW bypass), LNK, HTML smuggling, OneNote, MSI, ClickOnce.

## Loader-and-detection prompt
Model answer skeleton for "get shellcode past our EDR"? ||| Sideload via signed binary; decrypt in memory with RW→RX; prefer image-backed memory; avoid remote injection; indirect syscalls + stack spoofing; sleep obfuscation; no patching.
How do you catch that loader? ||| Module stomping → modified image pages; spoofed stacks → unwind anomalies; sleep mask → NtContinue chains; sideload → rare unsigned DLL; beaconing → periodicity. Layer weak signals into one rule.

## Authentication and DPAPI
LM vs NT hash? ||| NT = MD4 of the UTF-16LE password. LM = DES-based, disabled by default since Vista, sometimes still present.
NTLMv1 vs NTLMv2 challenge-response? ||| Server sends an 8-byte challenge. v1: DES over the hash (crackable). v2: client nonce + timestamp + HMAC-MD5 (no replay, still crackable).
Pass-the-hash vs overpass-the-hash? ||| PtH: present the NT hash in the NTLM response. OPtH: exchange the hash for a Kerberos TGT (Rubeus asktgt / sekurlsa::pth).
NTLM relay chain and mitigations? ||| Coerce auth (PetitPotam MS-EFSRPC, PrinterBug MS-RPRN, DFSCoerce) → relay to LDAP/SMB/AD CS. Mitigate: SMB signing, LDAP signing + channel binding, Restrict NTLM.
Cleanest NTLM-relay detection signal? ||| 4624 logon type 3 with NTLM where WorkstationName ≠ source IP. Also 4776, 8004, 4648.
Kerberos ticket flow? ||| AS-REQ → AS-REP (TGT, encrypted with krbtgt's key) → TGS-REQ (TGT + SPN) → TGS-REP (service ticket) → present. PAC carries group SIDs.
Kerberoasting vs AS-REP roasting? ||| Kerberoast: TGS-REP for a weak-password SPN, encrypted with the service hash (4769, RC4 0x17). AS-REP: no pre-auth account → crackable AS-REP (4768, pre-auth type 0).
Golden vs silver ticket? ||| Golden: forge a TGT with the krbtgt hash (needs domain admin). Silver: forge a service ticket with a service hash — no DC contact, evades 4769.
Three delegation types? ||| Unconstrained (host holds TGTs); constrained via S4U2Self/S4U2Proxy; resource-based (RBCD): write msDS-AllowedToActOnBehalfOfOtherIdentity and use a machine account.
How do you detect golden/silver tickets and RBCD? ||| 4768/4769 with anomalous ticket lifetimes (golden ~10 yr) or PAC anomalies; 5136/4741/4742 on msDS-AllowedToActOnBehalfOfOtherIdentity.
What wraps a DPAPI master key, and what do you need offline? ||| Master key encrypted with a key derived from the password (SHA1 or NT/MD4 hash) + SID + salt via PBKDF2. Need the master key file + password or NT hash.
How does DPAPI machine scope differ from user scope? ||| Machine scope uses the DPAPI_SYSTEM LSA secret; user scope uses the password-derived key. Domain users also get a domain backup key (recoverable via RPC).
What does CREDHIST hold, and why does it matter? ||| Previous password hashes (SHA1 + NT) in the profile — decrypts master keys after a password change.
How does Chrome "v10" vs "v11" key protection differ? ||| v10 = DPAPI in Local State. v11 = App-Bound Encryption: a SYSTEM service verifies the caller, so stealers inject into the browser or elevate via COM.

## Privilege escalation
How does the Potato family get SYSTEM? ||| SeImpersonatePrivilege + a named pipe: coerce SYSTEM to connect (RPC/PrinterBug), then ImpersonateNamedPipeClient.
Potato variants and their distinction? ||| RottenPotato (coerce + relay), JuicyPotato (CLSID abuse on newer Windows), PrintSpoofer (PrinterBug named pipe).
Three service misconfiguration paths? ||| Unquoted service path, weak service DACL (sc sdshow), writable ImagePath/ServiceDll.
How does DLL hijacking become an LPE? ||| A high-integrity process loads a DLL from a user-writable path — drop yours there.
Three registry/UAC auto-elevation tricks? ||| ms-settings/fodhelper shell\open\command hijack, COR_PROFILER, auto-elevating COM monikers (UACME).
What does a kernel BYOVD LPE do? ||| Arbitrary read/write → token swap, PreviousMode flip, or zeroing the callback arrays.
