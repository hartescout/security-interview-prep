# Wednesday Cheat Sheet: Building Protections

Quick reference for interview 2. The talking points and plan are in [wednesday-must-know.md](wednesday-must-know.md).
Field names are from memory of the vendor's docs and `the vendor's protections-artifacts repo`, so **verify them in that repo**. If one comes out slightly wrong in the room, the concept still counts.

---

## 1. the EDR sensor at a glance

```
Kernel driver
  callbacks: process, thread, image load, registry, handle (ObRegisterCallbacks)
  minifilter (files) · WFP (network) · ETW-TI (memory / injection)
        │
endpoint-service service (PPL-Antimalware via ELAM)
  ├─ Malware        : ML model + signatures on files (on write / on execute)
  ├─ Ransomware     : canary files, entropy jumps, header changes, mass renames
  ├─ Memory         : shellcode detection + YARA on unbacked / modified memory
  ├─ Behaviour      : on-endpoint EQL engine over the live event stream
  └─ Credential     : strips handle rights to lsass
        │
the search backend / the SIEM console: SIEM detection rules (alert only), hunting
```

| | Endpoint behaviour rule | SIEM detection rule |
|---|---|---|
| Runs | On the host, live, offline-capable | In the cluster, after ingest |
| Action | Kill process or tree, quarantine, rollback | Alert → analyst |
| False-positive bar | Near zero | Moderate |
| Repo | `the vendor's protections-artifacts repo` | `vendor/detection-rules` |

---

## 2. Fields to know

| Area | Fields |
|---|---|
| Event categories | `process`, `file`, `registry`, `network`, `library` (image loads), `api` (ETW-TI), `intrusion_detection` |
| Process identity | `process.entity_id` (**unique, unlike a reused PID**), `process.parent.*`, `process.executable`, `process.command_line`, `process.pe.original_file_name` |
| Signature | `process.code_signature.{trusted,subject_name,status}`, `dll.code_signature.*` |
| the vendor extensions | `process.Ext.relative_file_creation_time`, `process.Ext.effective_parent.*`, `process.Ext.token.integrity_level_name` |
| DLL loads | `dll.name`, `dll.path`, `dll.Ext.relative_file_creation_time`, **`dll.Ext.defense_evasions`** |
| API events | `process.Ext.api.name`, `process.Ext.api.parameters.*`, `process.Ext.api.behaviors` (for example `cross-process`, `shellcode`, `direct_syscall`) |
| Call stacks | `process.thread.Ext.call_stack_summary` (for example `ntdll.dll\|kernelbase.dll\|Unbacked`), `..._contains_unbacked`, `..._final_user_module.{name,path,code_signature}` |

---

## 3. EQL syntax

| Syntax | Meaning |
|---|---|
| `field : "val*"` | Case-insensitive match, wildcards allowed |
| `field : ("a", "b")` | Matches any value in the list |
| `==`, `!=`, `in`, `in~` | Exact match; list membership (`~` makes it case-insensitive) |
| `like~`, `regex~` | Wildcard and regex matching, case-insensitive |
| `cidrmatch(ip, "10.0.0.0/8")` | IP range check |
| `startsWith~`, `endsWith~`, `stringContains`, `length` | String helpers |
| `field == null` | The field is missing |
| `sequence by K with maxspan=1m [A] [B]` | A then B, same key K, within 1 minute |
| `... until [C]` | Cancel the open sequence when C happens |
| `sample by K [A] [B]` | A and B in either order (SIEM side) |

**Whiteboard rules:**

```eql
// Office spawning a script host
process where event.type == "start" and
  process.parent.name : ("winword.exe", "excel.exe", "powerpnt.exe") and
  process.name : ("powershell.exe", "cmd.exe", "wscript.exe", "mshta.exe", "rundll32.exe")

// Interviewer 3's one-liner (the sensor v9.5+)
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"

// Unsigned DLL from a user folder, then network, in the same process
sequence by process.entity_id with maxspan=1m
  [library where dll.code_signature.trusted == false and
     dll.path : ("?:\\Users\\*", "?:\\ProgramData\\*")]
  [network where event.type == "start" and
     not cidrmatch(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]

// Shellcode making memory executable from unbacked code
api where process.Ext.api.name == "VirtualProtect" and
  process.Ext.api.parameters.protection : "*EXECUTE*" and
  process.thread.Ext.call_stack_summary : "*Unbacked*"
```

---

## 4. SIEM rule types

| Type | Use when |
|---|---|
| KQL query | One event is enough (a known-bad command line) |
| EQL | Order or correlation matters (`sequence`, `until`) |
| Threshold | N events of the same kind in a window (10 failed logons) |
| New terms | A value never seen before (new persistence path) |
| Indicator match | Known IOCs from a threat-intel feed |
| ML job | Anomaly against a baseline |
| ES\|QL | Aggregation or joins across datasets |

ES|QL shape: `from logs-endpoint.events.* | where ... | stats count() by host.name | sort ... | limit 20`

---

## 5. What makes a good rule

1. **Behaviour, not tooling** (Pyramid of Pain): hash < IP < domain < artifacts < tools < **TTPs**.
2. **Find the invariant** that every variant must perform.
3. **Stack weak signals** into one precise condition: unsigned + new file + user folder + odd parent.
4. **Robust exclusions:** signer + path + loading process. Never the name alone.
5. **Plan the bypass,** and a second rule that catches it.
6. **Order checks by cost:** selective and cheap first, expensive and cached last; always bound sequences.
7. **Choose the action:** kill process < kill tree < quarantine < isolate host; roll back for ransomware.

---

## 6. Rollout and measurement

```
emulate variants → run over benign telemetry → diagnostic mode → review hits → tune → prevention → monitor
```

| Measure | How |
|---|---|
| Coverage | Atomic Red Team, Caldera, real samples, internal red team |
| False positives | Hits per host per day over weeks of benign telemetry |
| Evasion resistance | A red-teamer tries to beat it; does a second rule catch them? |
| Cost | Evaluation time per event, state and memory per host |

**Common false-positive sources:** JIT engines (browsers, .NET, Java), anti-cheat, other security products, installers and updaters, developer tools and debuggers.

---

## 7. Interviewer 3's post: "From 88 lines to 1"

| | |
|---|---|
| Campaign | ClickFix → PowerShell drops `vb7to8.exe` (MS-signed) + fake `mscoree.dll` (NativeAOT, mirrors about 231 exports) → sideload → hollows `ServiceModelReg.exe` → Remus stealer; also a BYOVD driver to kill EDRs |
| Old rule | About 88 lines: about 2,600 DLL names, 10 excluded paths, a 6-branch signature check, `dll.Ext.relative_file_creation_time <= 900` |
| New (9.5+) | Sensor sets `dll.Ext.defense_evasions : "DLL Hijack: Masquerading"` when the DLL is **not MS-signed** and its **name is in the cached system DLL inventory** |
| The lesson | Move complexity into sensor enrichment: cheaper to evaluate, no list to maintain, new DLLs covered automatically |
| FP guidance | Unsigned isn't proof; installers use AppData/ProgramData; file age is supporting evidence only; scope exclusions narrowly; check local prevalence |
| ATT&CK | T1574.001 (DLL hijacking), T1036 (Masquerading) |

| Bypass | Counter |
|---|---|
| DLL name not in the system inventory (app-specific) | Rarity of the (program, DLL, path) combination |
| Signed but vulnerable third-party DLL | Signed program running from a user-writable folder |
| Proxy load through a signed DLL | Load chain and call-stack context |
| Reflective loading or module stomping (no load event) | Memory protection: unbacked or modified image pages |

**New enrichment ideas:** image modified after section creation (herpaderping) · image deleted at process creation (ghosting) · signed binary outside its normal install path · unbacked call-stack origin (already exists as call-stack fields).

---

## 8. Design notes by technique

| Technique | Invariant | Key telemetry | Watch out for |
|---|---|---|---|
| **LSASS dumping** | Read lsass memory | Handle callback strips `PROCESS_VM_READ`; ETW-TI `READVM_REMOTE`; `dbghelp`/`dbgcore` in the stack | Handle duplication, drivers; harden with RunAsPPL and Credential Guard |
| **Shellcode loader** | Make private memory executable, then run it | ETW-TI `PROTECTVM`/`ALLOCVM`; unbacked thread start; unbacked frames calling `LoadLibrary` (`wininet`/`winhttp`) | JIT false positives; module stomping hides in image memory |
| **Remote injection** | Write into another process, then run it | `ALLOCVM_REMOTE`, `WRITEVM_REMOTE`, then the thread / `QUEUEUSERAPC_REMOTE` / `SETTHREADCONTEXT_REMOTE` | Mapped sections (`MAPVIEW_*`) instead of writes |
| **Process hollowing** | Change a suspended child's code before it runs | Created suspended; remote writes; `SETTHREADCONTEXT_REMOTE`; image pages no longer shared | Stomping and ghosting variants |
| **Indirect syscalls** | The syscall comes from inside ntdll, but the caller is shellcode | Call stack: `ntdll` directly above `Unbacked`, no `kernelbase` layer | Stack spoofing; CET shadow stacks help |
| **BYOVD EDR killer** | Load a signed, vulnerable driver | Driver load against the blocklist and hashes; service creation (7045); `NtLoadDriver` | Drivers not on the list yet; self-checks; **telemetry going quiet** |
| **Ransomware** | Overwrite many files fast | Minifilter: entropy jump, header change, renames, canary files touched, rate per process | Backup and compression tools; delete VSS first, then roll back |
| **Browser credential theft** | A non-browser reads `Login Data` / `Cookies` / `Local State` | File-open events; DPAPI calls; injection into the browser | App-Bound Encryption bypasses |

---

## 9. Trade-offs, with your position

| Tension | Say |
|---|---|
| User hooks vs kernel telemetry | Kernel as the backbone (tamper-resistant), hooks for detail; correlate the two, and treat disagreement as a signal |
| Prevent vs detect | Prevent only at very high precision; diagnostic mode is the promotion path |
| Endpoint vs backend | Prevention decisions happen locally (fast, offline); the backend brings global context |
| Volume vs visibility | Filter, deduplicate and summarise on the endpoint; ship events enriched, not raw |
| Signatures vs ML vs behaviour | Layer all three: ML for unknown files, YARA for known families in memory, behaviour rules for techniques |
| Open rules | Transparency and community review, at the cost of attackers reading them; behaviour rules still hold up |

---

## 10. Sensor anti-tamper (if asked "what protects the sensor?")

- The service runs as **PPL**, via an ELAM driver.
- **Handle callbacks** protect the agent's processes; the **minifilter** protects its files; **registry callbacks** protect its config.
- Uninstall requires a **token**.
- Watchdogs and heartbeats: **a silent agent is itself an alert.**
- Against BYOVD: the driver blocklist, HVCI, alerts on kernel services created by non-installers, and the agent checking that its own callbacks are still registered.
