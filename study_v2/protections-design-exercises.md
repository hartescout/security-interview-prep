# Protections Design Exercises

Three filled-out "design a protection" answers using the 9-step template from 04 §9. Practise saying each one out loud — about 3–4 minutes per answer.

---

## Exercise 1: Shellcode loaders

### 1. Threat model
The attacker gets arbitrary code onto a box without dropping an executable — a malicious document macro, a JS payload, a phishing link. They need to **stage and execute shellcode**. Variants: RW → RX in self, RWX allocation, reflective DLL loading, module stomping, callback execution, mapping injection.

### 2. Primitive
**Code runs from memory that the OS loader didn't map.** Every variant must allocate or repurpose executable memory that isn't a normal image load.

### 3. Telemetry
- **ETW-TI**: `ALLOCVM_LOCAL` → `PROTECTVM_LOCAL` (RW → RX cycle), or `ALLOCVM_LOCAL` with RX/RWX directly. `MAPVIEW_LOCAL` with execute for section-based staging.
- **Call stacks**: the `VirtualProtect` or execution point has an **unbacked frame** — the shellcode itself.
- **Thread-start callback**: a thread whose start address is in private/mapped-but-not-image executable memory.
- **Memory YARA**: scan unbacked executable regions for shellcode prologues (Metasploit `FC 48 83 E4 F0`, reflective loader PEB walks).

### 4. Logic

```eql
// Self-injection: RW -> RX in the same process
sequence by process.entity_id with maxspan=10s
 [api where process.Ext.api.name == "VirtualAlloc" and
  process.Ext.api.parameters.protection : ("*READWRITE*", "*RW*")]
 [api where process.Ext.api.name == "VirtualProtect" and
  process.Ext.api.parameters.protection : "*EXECUTE*" and
  process.thread.Ext.call_stack_contains_unbacked == true]
```

Single-event variant for RWX directly:

```eql
api where process.Ext.api.name == "VirtualAlloc" and
 process.Ext.api.parameters.protection == "*RWX*" and
 not process.code_signature.trusted == true
```

Thread-start variant:

```eql
api where process.Ext.api.behaviors == "shellcode" and
 process.thread.Ext.call_stack_contains_unbacked == true
```

### 5. False positives
- **JIT compilers**: .NET, browsers, Java, Node.js. Exclude by process path (known browser and runtime directories) and signed publisher.
- **Packers and installers**: self-extracting archives (7-Zip SFX, Inno Setup). Exclude by signed publisher + known parent (the installer stub).
- **Anti-cheat and DRM**: RWX is common; exclude by signed publisher + installed path.
- **Development tools**: debuggers, profilers. Exclude by path.

Exclusion pattern: signed + known path + known process lineage, not process name.

### 6. Evasion
- **Module stomping** avoids the "unbacked" check: overwrite a loaded DLL. Counter: modified image pages, disk-vs-memory `.text` comparison, call-stack frames in a DLL that was never legitimately called.
- **Callback execution** avoids thread creation: `EnumWindows(payload)`. Counter: call-stack rule — legitimate API calling back into unbacked memory.
- **Sleep obfuscation** avoids the periodic scan: encrypt the image while sleeping. Counter: the behaviour rule on `NtContinue` timer chains and VirtualProtect cycles.

### 7. Action
Prevention: block the process when the RW→RX sequence with unbacked frames fires. Diagnostic: thread-start events with unbacked start addresses (higher FP rate, so detect-first). Memory YARA runs as a periodic scan, not inline.

### 8. Validation and rollout
- Test with Atomic Red Team T1055 (process injection) and custom shellcode loaders.
- FP test: run against a week of endpoint telemetry from diverse fleets (dev, office, server).
- Deploy in diagnostic mode for 1–2 weeks, review every match, tune exclusions.
- Promote to prevention once FPs are below threshold.

### 9. Performance
- ETW-TI events are high volume, so match the high-signal patterns (protection changes, not every alloc).
- Sequence state per process, max 10-second window, bounded.
- Memory scan is offline/periodic, not per-event.

---

## Exercise 2: LSASS dumping

### 1. Threat model
Attacker needs domain credentials. On a modern Windows 11 box, LSASS runs as PPL and Credential Guard isolates secrets in LsaIso — so often there's **nothing to dump**. But on older configs or when PPL is off, variants: MiniDumpWriteDump (procdump, Task Manager, comsvcs rundll32), handle duplication, direct memory read (nanodump), PssCaptureSnapshot, WerFault via SilentProcessExit.

### 2. Primitive
**Reading lsass's memory from another process.** Every variant reduces to this.

### 3. Telemetry
- **ObRegisterCallbacks**: handle open on lsass with VM_READ (`0x10`), VM_WRITE (`0x20`), DUP_HANDLE (`0x40`). Can strip access pre-emptively.
- **ETW-TI**: `READVM_REMOTE` where target PID is lsass.
- **Call stack**: frames through `dbghelp`/`dbgcore` = MiniDumpWriteDump; `comsvcs.dll` = rundll32 dump; unbacked frames = custom reader.
- **File events**: creation of a `.dmp` file, especially in temp, by a process that recently opened lsass.

### 4. Logic

```eql
// Handle-based: open with dangerous rights to lsass
api where process.Ext.api.name == "OpenProcess" and
 process.Ext.api.parameters.target_process_name == "lsass.exe" and
 process.Ext.api.parameters.desired_access : ("*VM_READ*", "*VM_WRITE*", "*DUP_HANDLE*") and
 not process.code_signature.trusted == true
```

```eql
// ETW-TI direct read
api where process.Ext.api.name == "ReadProcessMemory" and
 process.Ext.api.parameters.target_process_name == "lsass.exe" and
 not process.code_signature.subject_name : ("Microsoft Corporation", "the search backend, Inc.")
```

```eql
// Call-stack: comsvcs MiniDump trick
api where process.Ext.api.name == "ReadProcessMemory" and
 process.Ext.api.parameters.target_process_name == "lsass.exe" and
 process.thread.Ext.call_stack_summary : "*comsvcs.dll*"
```

### 5. False positives
- Security products doing their own lsass protection checks or legitimate credential providers.
- Task Manager "Create dump file" (legitimate debugging).
- System processes during normal operation (WMI queries, performance counters).
- Exclude: signed security products by publisher, Task Manager by path, SYSTEM and privileged service accounts.

### 6. Evasion
- Handle duplication from an already-allowed process. Counter: ObCallbacks fires on dup too; flag unusual dup sources.
- Kernel driver bypasses handle checks entirely. Counter: driver-load rules, HVCI.
- Fork-and-dump: create a suspended process that inherits a handle, dump from there. Counter: process lineage, unusual parent-child.

### 7. Action
- **Prevention**: ObRegisterCallbacks strips VM_READ from non-allowlisted opens on lsass. Blocks procdump, Task Manager dumps, and most tools.
- **Detection**: ETW-TI and call-stack rules alert on reads that slip through.
- **Hardening**: encourage RunAsPPL + Credential Guard — mention the OS defaults.

### 8. Validation and rollout
- Test with procdump, comsvcs rundll32, nanodump, handle-duplication tools.
- FP test: run on production fleet, watch for security products.
- The handle-callback stripping is always-on prevention (no FP concern — it just strips rights).
- ETW-TI detection rule in diagnostic first, then alert.

### 9. Performance
- Handle callback is inline but tiny: check target PID, strip bits. Microseconds.
- ETW-TI events are already being collected; the rule adds a field comparison. Cheap.

---

## Exercise 3: BYOVD EDR killer

### 1. Threat model
Attacker wants to disable the EDR to operate freely. They bring a **legitimately signed but vulnerable kernel driver** (BYOVD), load it, and use its IOCTLs to kill EDR processes, zero callback arrays, or disable ETW-TI. Variants: AuKill-style tools, Terminator, custom loaders.

### 2. Primitive
**A kernel driver is loaded that the attacker then uses to tamper with kernel structures or kill protected processes.** The invariant: a new kernel driver service appears, a driver file is written and loaded, and then telemetry goes silent or the EDR process dies.

### 3. Telemetry
- **Driver-load events**: the driver's hash, signature, and metadata. Compare against the LOLDrivers / vulnerable-driver database.
- **Service creation**: System event 7045, new kernel-driver service. `NtLoadDriver` calls.
- **File events**: a `.sys` file written to disk shortly before the driver-load event.
- **Process termination**: the EDR process dying abnormally.
- **Telemetry gap**: host goes quiet while still online (heartbeat gap).
- **Callback integrity**: self-check the callback arrays from the driver side.

### 4. Logic

```eql
// Known vulnerable driver load
library where event.action == "load" and
 library.path : "*.sys" and
 library.code_signature.status == "Valid" and
 library.hash.sha256 : ("known_bad_hash_1", "known_bad_hash_2", ...)
```

```eql
// New driver from an unusual path, recently created
sequence by process.entity_id with maxspan=60s
 [file where event.action == "creation" and file.path : "*.sys" and
  not file.path : ("C:\\Windows\\System32\\*", "C:\\Windows\\SysWOW64\\*")]
 [library where event.action == "load" and library.path : "*.sys" and
  library.code_signature.status != "Microsoft"]
```

```eql
// Driver creation then load by a non-installer process
sequence by process.entity_id with maxspan=2m
 [file where event.action == "creation" and file.extension == "sys"]
 [library where event.action == "load" and library.name : "*.sys"]
```

### 5. False positives
- Legitimate driver installs (hardware, VPNs, development tools). Exclude: MS-signed drivers, known installers (msiexec, trusted updaters), drivers in System32/drivers.
- PnP driver installs during device enumeration. Exclude by parent process (services.exe, svchost.exe).

### 6. Evasion
- Use a driver not in the LOLDrivers list. Counter: behaviour rule (unusual path + recently written + non-installer lineage), not just hash matching.
- Load before the EDR starts, during early boot. Counter: Secure Boot + HVCI + the blocklist loads early too.
- Data-only attacks that don't crash the EDR (quietly zero callback arrays). Counter: self-integrity checks; telemetry heartbeat gaps.

### 7. Action
- **Prevention**: block the driver load if it matches the vulnerable-driver blocklist, or if it comes from an unusual path and isn't MS-signed.
- **Detection**: alert on suspicious driver loads; trigger investigation on telemetry gaps.
- **Hardening**: HVCI (kernel W^X), the blocklist on by default in Windows 11, attestation signing.

### 8. Validation and rollout
- Test with known vulnerable drivers (RTCore64.sys, gdrv.sys, kprocesshacker.sys) and BYOVD loaders.
- FP test: run against fleet telemetry, exclude known-good driver installs.
- Blocklist rule is always-on prevention; behavioural rules in diagnostic first.

### 9. Performance
- Driver-load events are low volume (dozens per host per day at most).
- Hash comparison against a blocklist: O(log n) with a tree, cheap.
- File-creation + load sequence: two events, 2-minute maxspan, low state cost.
