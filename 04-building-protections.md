# 04 — Building Protections Cram Sheet

> Field names and product details below come from the vendor's public docs, blogs and the
> `the vendor's protections-artifacts repo`, as I remember them. **Verify the exact field names in that
> repo before the interview.** Getting the field name precisely right matters less than getting the
> concept right.

## 1. The EDR sensor architecture (what to be able to sketch)

- **the agent** (managed by the management plane) runs the **EDR sensor** integration, which is the `endpoint-service` service. The EDR sensor descends from the **prior product** acquisition.
- **Kernel driver**: process, thread, image-load, registry, object (handle) callbacks; a filesystem minifilter; WFP network; consumption of kernel ETW, including **Threat-Intelligence**.
- **User-mode service** runs as **PPL-Antimalware**, which requires an **ELAM** driver. That gives it tamper resistance and access to ETW-TI.
- **On-host engines** (prevention happens locally, without waiting on the cloud or the SIEM):
  - **Malware protection**: a static ML model on PE features, plus signatures/YARA. Blocks on execution or file write.
  - **Ransomware protection**: canary files and behavioural analysis of file writes (entropy, header changes, mass renames) in the minifilter.
  - **Memory threat protection**: shellcode detection on thread start or suspicious API calls, plus YARA memory signatures on unbacked or otherwise suspicious regions.
  - **Malicious behaviour protection**: an **on-endpoint EQL engine** evaluating behaviour rules (`vendor-behavior-rules/*.toml`) against the live event stream. Actions include kill process and, in some configurations, rollback/remediation.
  - **Credential hardening / LSASS protection**: stripping handle access via `ObRegisterCallbacks`.
- **SIEM side** (the SIEM console): detection rules in `vendor/detection-rules` (EQL, KQL, ES|QL, ML, threshold, new terms). These rules *alert*; endpoint behaviour rules *prevent*.

## 2. Telemetry → data model (the data model + the endpoint sensor extensions)

- Events are the data model documents. Event categories: `process`, `file`, `registry`, `network`, `library` (image loads), `api` (ETW-TI / API events), `intrusion_detection`, and so on.
- Fields you'll see in rules (from memory; verify):
  - Process identity: `process.entity_id` (a stable unique ID, unlike a reused PID), `process.parent.*`, `process.executable`, `process.command_line`, `process.code_signature.{trusted,subject_name,status}`, `process.pe.original_file_name`.
  - Ext fields: `process.Ext.token.integrity_level_name`, `process.Ext.relative_file_creation_time`, `process.Ext.effective_parent.*`.
  - **API events**: `process.Ext.api.name` (e.g. `VirtualProtect`, `WriteProcessMemory`, `SetThreadContext`, `QueueUserAPC`), `process.Ext.api.parameters.*` (protection, size), `process.Ext.api.behaviors` (tags like `cross-process`, `shellcode`, `unbacked_rwx`, `image_rop`, `direct_syscall`...).
  - **Call stacks**: `process.thread.Ext.call_stack_summary` (e.g. `ntdll.dll|kernelbase.dll|Unbacked`), `process.thread.Ext.call_stack_contains_unbacked`, `process.thread.Ext.call_stack_final_user_module.{name,path,code_signature,hash}`, and `process.thread.Ext.call_stack` (frames with `symbol_info`, `protection`, `allocation_private_bytes`).

## 3. Call-stack based detection (the vendor's signature research theme)

the vendor's research team has published a lot on this ("Upping the Ante: Detecting In-Memory Threats with Kernel Call Stacks", "Doubling Down: Detecting In-Memory Threats with Kernel ETW Call Stacks", plus posts on call stacks for image loads and file/registry events). Main ideas:

- Collect the **kernel-captured call stack** with events: process create, image load, file and registry ops, and especially ETW-TI API events.
- Classify every frame as image-backed (signed? modified?) or **unbacked**.
- Stack shapes and what they mean:

| Stack shape | Interpretation |
|---|---|
| Final user module is not `ntdll`/`win32u` for an Nt* API | **Direct syscall** |
| `ntdll|Unbacked` with no kernelbase layer, for an API that normally goes through kernelbase | Hand-rolled or indirect syscall stub |
| Any `Unbacked` frame on a `VirtualProtect`/`LoadLibrary`/network/file event | Shellcode doing the work |
| Frame in a DLL whose page is **modified** (private bytes inside an image) | **Module stomping** |
| Return address not preceded by a `call` | ROP / spoofed stack |
| `kernelbase!LoadLibraryW` from unbacked memory, loading `wininet`/`winhttp` | Classic shellcode stager |

- Why it matters: hooks in user mode can be removed, but **a kernel-captured stack can't be erased from user mode, only spoofed**, and spoofing leaves its own artifacts. That moves the arms race in the defender's favour.

## 4. EQL (you should be able to write it on a whiteboard)

```eql
// Single event
process where event.type == "start" and
  process.parent.name : ("winword.exe", "excel.exe", "powerpnt.exe") and
  process.name : ("cmd.exe", "powershell.exe", "wscript.exe", "mshta.exe", "rundll32.exe")

// Sequence: unsigned DLL loaded by a signed binary from a user-writable dir, then network
sequence by process.entity_id with maxspan=1m
  [library where dll.code_signature.trusted == false and
     dll.path : ("?:\\Users\\*", "?:\\ProgramData\\*") and process.code_signature.trusted == true]
  [network where event.type == "start" and not cidrmatch(destination.ip, "10.0.0.0/8", "192.168.0.0/16")]

// API-based: shellcode flipping memory to executable from an unbacked caller
api where process.Ext.api.name == "VirtualProtect" and
  process.Ext.api.parameters.protection : "*EXECUTE*" and
  process.thread.Ext.call_stack_summary : "*Unbacked*" and
  not process.thread.Ext.call_stack_final_user_module.code_signature.trusted == true

// Direct syscall flavour
api where process.Ext.api.behaviors == "direct_syscall" and process.Ext.api.name : ("VirtualAlloc*", "WriteProcessMemory", "MapViewOfFile*")

// LSASS access
api where process.Ext.api.name == "ReadProcessMemory" and process.Ext.api.parameters.target_process_name ... // or
process where event.action == "open" /* handle event */ and Target.process.name : "lsass.exe" ...
```

EQL features to know:
- `:` is a case-insensitive comparison with wildcards; `in` / `in~`; `like~`; `regex~`.
- `sequence by <key> with maxspan=` and `until`; `[ ... ] by field` on each step.
- Samples (`sample by`, unordered).
- Pipes: `| head`, `| tail`, `| filter` (SIEM side).
- `cidrmatch`, `startsWith~`, `endsWith~`, `length`, `stringContains`.
- Missing values (`== null`).

## 5. What makes a good protection rule

1. **Target behaviour, not tooling**: a technique primitive (e.g. "unbacked memory calls LoadLibrary of a network DLL"), not a file hash or tool string. Think of the Pyramid of Pain.
2. **Layer the weak signals** into one high-confidence condition, e.g. "unsigned + recently created + from Downloads + spawned by Office + network to rare domain".
3. **Precision first for prevention**. Killing a legitimate process is expensive, so endpoint behaviour rules need near-zero false positives. SIEM detection rules can be noisier (alert → triage).
4. **Exclusion engineering**: carve out FPs using the *same* robust attributes (code signature subject plus path), not something attackers control (process name alone).
5. **Evasion analysis**: for every rule, ask how you'd bypass it and whether a second rule catches that bypass. Know your blind spots.
6. **Measure**:
   - Test with emulation (Atomic Red Team, Caldera, the vendor's own malware detonations, internal red team).
   - Check FP rates against large telemetry corpora.
   - Release in **diagnostic/alert-only mode** first, then promote to prevention once FPs are understood. The protections-artifacts repo has diagnostic rules alongside production ones (verify).
7. **Performance**: EQL on the endpoint has to evaluate every event cheaply. Put the selective conditions first, avoid unbounded sequences (use maxspan, then until), and limit state.
8. **Response action**: kill process vs kill tree vs quarantine file vs isolate host, and rollback.

## 6. Memory protection and YARA

- Scan triggers: thread start with an unbacked start address, suspicious API events, a periodic scan, or a process with injected regions.
- Scan only the candidate regions (private/mapped executable, modified image pages), not the whole address space.
- **YARA rules for memory**: anchor on code that survives rebuilds (instruction sequences in decryption loops, hashing routines, sleep-mask stubs, config parsers), not on strings that operators change.

```yara
rule Lab_ROR13_API_Resolver {
  meta:
    description = "ROR13 export-name hashing loop (Metasploit/CS lineage)"
  strings:
    // ror r?d, 0xD ; add r?d, eax  — allow register variation with wildcards
    // ror r32,13 == rol r32,19. Compilers pick either! (clang -O2 on lab 1 emits `41 C1 C4 13` = rol r12d,0x13)
    $ror13   = { C1 C? ( 0D | 13 ) }               // C1 /1 modrm C8-CF = ror, C1 /0 modrm C0-C7 = rol
    $peb     = { 65 4? 8B ?? 25 60 00 00 00 }      // mov reg, gs:[0x60]
    $h_valloc = { 54 CA AF 91 }                    // ROR13("VirtualAlloc") = 0x91AFCA54, little-endian
  condition:
    uint16(0) == 0x5A4D and $peb and $ror13 and $h_valloc
}
```

(Drop the `uint16(0)` check for memory scans, because injected code may have no MZ header. Lab 3 has you verify the hash and tighten the `$ror13` pattern against your build.)

## 7. Protection-specific design notes

**LSASS protection**
- `ObRegisterCallbacks` strips `PROCESS_VM_READ`/`VM_WRITE`/`DUP_HANDLE` for handles to lsass, except for an allowlist.
- Back it with ETW-TI READVM_REMOTE on lsass and call-stack checks (dbghelp/dbgcore from rundll32 = comsvcs MiniDump).
- Enable RunAsPPL and Credential Guard where you can.

**Ransomware**
- The minifilter watches pre-write and post-write: entropy jumps, file-header (magic) changes, extension renames, canary files touched, and the rate of all of these per process.
- Block the process, then **roll back** from VSS or a cache. Check vssadmin/wmic shadow deletion separately as a pre-cursor.

**Credential theft from browsers**: a non-browser process opening `Login Data` / `Cookies` / `Local State`, plus DPAPI calls. Also App-Bound Encryption bypasses: COM elevation or injecting into the browser.

**Anti-tamper (self-protection)**
- PPL service; ObCallbacks protecting the agent processes; minifilter protecting the agent files; registry callbacks protecting the agent's config; uninstall tokens.
- Watchdogs and heartbeats so that a silent agent is itself an alert.

**Kernel / BYOVD**: driver-load events checked against vulnerable-driver hashes and imphash, the Microsoft blocklist and HVCI; alert on new kernel service creation by non-installers.

## 8. Trade-offs they may probe

| Tension | Your position |
|---|---|
| User-mode hooks vs kernel telemetry | Hooks are rich but tamperable and add per-call overhead. Kernel callbacks and ETW-TI are tamper-resistant (short of BYOVD), so prefer them and correlate the two |
| Prevention vs detection | Prevent when precision is extremely high; otherwise alert. Use diagnostic mode as the promotion path |
| Local vs cloud decisions | Local works offline with low latency; the cloud brings global context. The sensor decides prevention locally |
| Telemetry volume vs visibility | Filter and aggregate on the endpoint (e.g. dedup API events, summarise call stacks), and ship enriched, not raw |
| Signatures vs ML vs behaviour | Layer them. ML for unknown PEs, YARA for known families in memory, behaviour rules for techniques |
| Open rules (the vendor publishes protections-artifacts) | Transparency and community review vs adversaries reading them. the vendor's bet: robust behaviour rules hold up even when public |

## 9. Template: "Design a protection for technique X"

1. **Threat model**: what the attacker achieves, and their variants. List 3–5 implementations.
2. **Primitive**: the invariant every variant must perform (e.g. "execute code from memory the loader didn't map").
3. **Telemetry**: which sensor sees that primitive (callback, ETW-TI, minifilter, call stack), and where the gaps are.
4. **Logic**: a draft EQL rule, single-event or sequence, plus enrichments needed (signature, file age, prevalence).
5. **False positives**: who does this legitimately (JITs, games with anti-cheat, security products, installers, dev tools), and how you exclude them robustly.
6. **Evasion**: how an attacker avoids it, and the second rule or signal that covers that.
7. **Action**: prevent, detect, or diagnostic. Kill vs suspend.
8. **Validation and rollout**: emulation, corpus FP testing, diagnostic → production, metrics.
9. **Performance**: event rate, state size, worst-case process count.

Practise this out loud for:
- LSASS dumping
- Process hollowing
- Indirect syscalls
- A BYOVD EDR killer
- Malicious MSI / ClickOnce delivery
- DLL side-loading
- Sleep obfuscation

---

## 10. ES|QL and KQL (SIEM-side)

**KQL** — fielded search for hunting and `query` detection rules:
`process.name : "powershell.exe"`, `process.command_line : "*enc*"`, `process.args_count > 10`, `and/or/not`, wildcards `*`/`?`, existence `field : *`.

**ES|QL** — the newer piped language (GA in 8.11):
```esql
from logs-endpoint.events.*
| where process.name == "powershell.exe" and process.command_line like "*Mimikatz*"
| keep @timestamp, host.name, user.name, process.command_line
| stats count() by process.name
```
- Commands: `| where`, `| keep/drop`, `| eval`, `| stats ... by`, `| sort`, `| limit`, `| dissect`, `| grok`, `| mv_expand`, `| enrich ... with lookup`.
- Operators: `==` exact, `like` (wildcards), `rlike` (regex), `in`, `cidr_match`. ES|QL can aggregate and join across datasets (`lookup`), which KQL cannot.

**Choosing a rule type**

| Type | Use when |
|---|---|
| KQL query | A single-event signal (a known-bad command line) |
| EQL | Ordered sequence / correlation (`sequence`, `until`) |
| Threshold | N same-type events in a window (10 failed logons) |
| New terms | A field value never seen in the index's history (new persistence path) |
| Indicator match | Known IOCs from a threat-intel feed |
| ML job | Anomaly over a baseline (rare process, volume spike) |
| Correlation (ES|QL) | Multi-source join/aggregation (process + network + registry) |
