# Flashcards: 04 Building protections
# Format: Question ||| Answer   (verify the vendor field names against the vendor's protections-artifacts repo)

## Architecture
the EDR sensor components? ||| the agent (the management plane) running the `endpoint-service` service; kernel driver (callbacks, minifilter, WFP, ETW incl. Threat-Intelligence); user service as PPL-Antimalware via ELAM; on-host engines.
Which on-host engines does the sensor have? ||| Malware (ML + signatures), ransomware (canaries/behaviour), memory threat (shellcode + YARA), malicious behaviour (on-endpoint EQL), credential hardening.
Behaviour rules vs SIEM detection rules? ||| Endpoint behaviour rules (`vendor-behavior-rules/*.toml`) prevent on the host. SIEM rules (`vendor/detection-rules`) alert.
Where do prevention decisions happen? ||| On the host, locally, without waiting for cloud or SIEM.
Why is the sensor service PPL-Antimalware? ||| Tamper resistance and access to ETW-TI.

## Data model
Stable process ID field? ||| `process.entity_id` (unlike a reusable PID).
Notable Ext fields? ||| `process.Ext.token.integrity_level_name`, `process.Ext.relative_file_creation_time`, `process.Ext.effective_parent.*`.
API event fields? ||| `process.Ext.api.name`, `process.Ext.api.parameters.*`, `process.Ext.api.behaviors` (tags like cross-process, shellcode, unbacked_rwx, direct_syscall).
Call stack fields? ||| `process.thread.Ext.call_stack_summary`, `call_stack_contains_unbacked`, `call_stack_final_user_module.*`, and `call_stack` frames.
Which event categories exist? ||| process, file, registry, network, library (image loads), api, intrusion_detection.

## Call-stack detection
Why are kernel call stacks powerful? ||| Hooks can be removed in user mode, but a kernel-captured stack can only be spoofed, and spoofing leaves artifacts.
Final user module isn't ntdll/win32u for an Nt* API? ||| Direct syscall.
Unbacked frame on VirtualProtect/LoadLibrary/network event? ||| Shellcode is doing the work.
Frame in a DLL with modified pages? ||| Module stomping.
Return address not preceded by a call? ||| ROP or spoofed stack.
`kernelbase!LoadLibraryW` from unbacked memory loading wininet/winhttp? ||| Classic shellcode stager.

## EQL
EQL: `:` vs `==`? ||| `:` is a case-insensitive match with wildcards; `==` is exact.
EQL sequence syntax? ||| `sequence by field with maxspan=1m [event1] [event2]`; `until` for terminators; `by` per step.
Office spawning scripts rule? ||| `process where event.type == "start" and process.parent.name : ("winword.exe","excel.exe") and process.name : ("cmd.exe","powershell.exe","wscript.exe","mshta.exe")`.
Rule: exec protection from an unbacked caller? ||| `api where process.Ext.api.name == "VirtualProtect" and process.Ext.api.parameters.protection : "*EXECUTE*" and process.thread.Ext.call_stack_summary : "*Unbacked*"`.
Useful EQL functions? ||| `cidrmatch`, `startsWith~`, `endsWith~`, `length`, `stringContains`, `regex~`, `in~`, `== null`, `sample by`.

## Rule quality
Why target behaviour, not tooling? ||| Pyramid of Pain: tool strings and hashes are trivial to change; technique primitives are costly.
How do you build high-confidence rules? ||| Layer weak signals (unsigned + recently created + Downloads + Office parent + rare domain).
Prevention vs detection precision? ||| Prevention needs near-zero FPs (killing legit processes is costly); SIEM alerts can be noisier.
Good exclusion engineering? ||| Use robust attributes (signer subject + path), not attacker-controlled ones like process name alone.
Evasion analysis question? ||| For every rule, ask how you'd bypass it and whether a second rule catches the bypass.
How do you promote a rule? ||| Ship in diagnostic/alert-only mode, review FPs on telemetry, then promote to prevention.
Performance guidance for endpoint EQL? ||| Selective conditions first, bounded sequences (maxspan), limited state.
Response actions? ||| Kill process, kill tree, quarantine file, isolate host, rollback.

## Memory and YARA
When does memory scanning trigger? ||| Thread start in unbacked memory, suspicious API events, periodic scans, injected-region processes.
What should memory YARA anchor on? ||| Code that survives rebuilds (decrypt loops, hash routines, sleep-mask stubs, config parsers), not changeable strings.
Why drop `uint16(0)==0x5A4D` for memory scans? ||| Injected code may have no MZ header.
Why does the ROR13 rule need to match `ror 13` and `rol 19`? ||| They're equivalent rotations and compilers emit either (clang -O2 emitted `rol r12d,0x13`).

## Design notes
How does the sensor protect lsass? ||| ObRegisterCallbacks strips VM_READ/VM_WRITE/DUP_HANDLE except for an allowlist; backed by ETW-TI READVM_REMOTE and call-stack checks.
How does ransomware protection work? ||| Minifilter watches entropy jumps, header/magic changes, renames, canary files, per-process rates; block then roll back from VSS/cache.
How do you tamper-protect an agent? ||| PPL service, ObCallbacks, minifilter and registry callbacks on its own files/keys, uninstall tokens, heartbeats.
How do you detect an EDR being silenced? ||| Heartbeat gaps, WFP filters naming the agent, vulnerable driver loads, callback-array integrity checks, killed/downgraded process, event volume drop.
BYOVD defence summary? ||| Hash/imphash and blocklist checks on driver loads, HVCI, alert on new kernel service creation by non-installers.

## Trade-offs
User-mode hooks vs kernel telemetry? ||| Hooks are rich but tamperable and costly per call; kernel callbacks/ETW-TI are tamper-resistant (short of BYOVD). Prefer kernel and correlate.
Local vs cloud decisions? ||| Local: offline, low latency. Cloud: global context. The sensor decides prevention locally.
Why publish rules openly? ||| Behaviour-primitive rules stay robust when public; community review and trust; attackers are pushed to costlier techniques.

## Design template
Nine steps for "design a protection for X"? ||| Threat model → primitive → telemetry → logic (EQL) → false positives → evasion → action → validation/rollout → performance.
Name seven practice targets. ||| LSASS dumping, process hollowing, indirect syscalls, BYOVD EDR killer, malicious MSI/ClickOnce, DLL side-loading, sleep obfuscation.

## ES|QL and KQL
What is KQL used for, and its core syntax? ||| Fielded search for hunting and query rules: `field : value`, wildcards `*`/`?`, `and/or/not`, ranges, `field : *` for existence.
What is ES|QL and what can it do that KQL can't? ||| A piped query language (`from ... | where | stats | sort`) with aggregation and cross-dataset joins (`lookup`); KQL is single-event search only.
Name five ES|QL commands. ||| `| where`, `| keep/drop`, `| eval`, `| stats ... by`, `| sort`/`| limit`, `| dissect`, `| grok`, `| mv_expand`, `| enrich ... with lookup`.
ES|QL `==` vs `like` vs `rlike`? ||| `==` exact, `like` wildcards, `rlike` regex.
When do you pick threshold vs new_terms vs indicator match? ||| Threshold: N same-type events in a window. New terms: a value never seen in index history. Indicator match: known IOCs from a threat feed.
When is a correlation/ES|QL rule the right tool? ||| When the signal spans multiple datasets (process + network + registry) and needs a join or aggregation.
