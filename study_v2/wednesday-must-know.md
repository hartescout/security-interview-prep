# Wednesday Must-Know: Interview 2

**Wednesday 25 November.** Building protections. Detection and prevention engineering, the EDR sensor style.
**Interviewers:** Interviewer 4 (reverse engineering) (software engineer, RE background, Madrid) and Interviewer 3 (detection engineering) (Detection Engineering, the vendor's research team).

Read this twice on Wednesday: once in the morning, once 90 minutes before. Nothing new after lunch.

---

## If you read nothing else

1. **Use the "life of a protection" arc for every design question:** research finding → telemetry gap → sensor enrichment or new event → behaviour rule (diagnostic) → FP tuning on telemetry → production prevention → publication. Interviewer 3's DLL-hijacking post IS this arc — cite it.
2. **The sensor's job is to make the rule writer's job simple.** Move complexity from rule content into sensor-side enrichment (the 88-lines-to-1 lesson). New abusable DLLs need no rule change.
3. **Prevention needs near-zero FPs.** Detection can be noisier (alert → triage). Know the diagnostic → production promotion path.
4. **For Interviewer 4 (engineer):** be ready to talk data structures, caching, performance budgets, and testing — not just detection logic.
5. **For Interviewer 3 (detection engineer):** be ready to walk the DLL-hijacking post end to end, then design a bypass and counter.

---

## Wednesday plan

| Time | Do |
|---|---|
| Morning | Read this sheet. Say the **6 core answers** out loud, timed at ~2 min each |
| Late morning | Fill in the "design a protection" template for LSASS dumping and shellcode loaders (use the filled-out versions in `protections-design-exercises.md`) |
| Lunch → 1:00 pm | Read the behavioral prep; have your project story ready (90 seconds, STAR) |
| **1:00 pm** | **Stop learning.** Rest |
| 2:30 pm | Second read of this sheet. Only the bold lines |
| 3:00 pm | Set up. Paper and pen. Have Interviewer 3's blog post open |

---

## When you blank: scripts

Same as Tuesday, plus these protections-specific ones:

- *"Let me start with the primitive — the one thing every variant of this technique must do. Then I'll work out which sensor sees it."*
- *"I'd start in diagnostic mode, measure the FP rate on our telemetry corpus, and only promote to prevention once we're confident."*
- *"The performance budget per event is tight, so I'd put the cheapest filter first and cache anything expensive."*
- *"I'd test it with Atomic Red Team for the known variants, then our internal red team for the creative ones."*

---

## The 6 core answers (say each out loud Wednesday morning)

Full spoken versions: `wednesday-model-answers.md`.

### 1. "Walk me through the life of a protection, from research finding to production rule."

Research finds a technique (e.g. DLL sideloading via masquerading). You identify the **telemetry gap**: what should the sensor see that it currently doesn't? Maybe the image-load event fires but there's no field that says "this DLL name matches a system DLL but isn't Microsoft-signed." You add a **sensor-side enrichment** — a cached inventory of system DLL names, checked at load time — so the rule becomes one line. You write the **behaviour rule** in diagnostic mode, test it against your telemetry corpus for FPs, tune the exclusions (publisher + path + loading process, scoped narrowly), verify against emulated and real attacks, then **promote to prevention**. Finally you publish the rule and a blog post explaining the research. **Cite Interviewer 3's 88-lines-to-1 post as the canonical example.**

### 2. "Design a protection against LSASS dumping."

Start with the **primitive**: any LSASS dump requires a handle with VM_READ to lsass, or a direct memory read across the process boundary. The invariant is "reading lsass memory."

**Telemetry**: ObRegisterCallbacks sees the handle open and can strip VM_READ. ETW-TI sees READVM_REMOTE targeting lsass. Call stacks show the path: through dbghelp/dbgcore = MiniDumpWriteDump; through unknown code = custom reader.

**Logic**: handle callback strips access for non-allowlisted processes. EQL rule on ETW-TI READVM_REMOTE where target is lsass and caller isn't allowlisted. Call-stack rule: lsass read with dbghelp/dbgcore frames from rundll32 or an unusual parent.

**FPs**: security products, debugging tools, Task Manager (legitimate dumps). Exclude by signed publisher + known path.

**Evasion**: attacker duplicates an existing handle from an allowlisted process, or uses a driver. Counter: handle-dup events targeting lsass; driver-load rules.

**Action**: prevent (strip handle access) + detect (ETW-TI rule) + hardening (RunAsPPL, Credential Guard).

**Also say**: on modern Windows 11 with LSA protection and Credential Guard on by default, there's often nothing to dump. Start with that.

### 3. "The 88-lines-to-1 post: what was the problem, what was the solution, and how would you bypass it?"

**Problem**: detecting DLL sideloading where a signed EXE loads an unsigned DLL with the same name as a system DLL. The old rule was ~88 lines: a hard-coded list of ~2,600 abusable DLL names, 10 excluded paths, a 6-branch signature condition, and a file-age check. Maintenance burden: every new abusable DLL required a rule update.

**Solution (the sensor v9.5+)**: the sensor now enriches image-load events with `dll.Ext.defense_evasions : "DLL Hijack: Masquerading"`. Set when the DLL is **not Microsoft-signed** and its **name matches a cached inventory of Windows system DLLs**. The rule becomes one EQL line. New abusable DLLs need no rule change.

**Bypass**: (1) hijack a DLL name NOT in the system inventory — an app-specific DLL like `libcurl.dll` or a vendor DLL. (2) Use a signed-but-vulnerable third-party DLL. (3) Proxy-load through a legitimately signed DLL. (4) Avoid the load event entirely via reflective loading or module stomping.

**Counters**: prevalence of the (host, DLL name, path) tuple; signed-binary-from-user-writable-path rules; memory protections for module stomping.

**The lesson**: move complexity into the sensor. Enrich once, use everywhere.

### 4. "Your prevention rule kills a popular game's anti-cheat. Walk me through your response."

Immediate: revert to diagnostic mode. Find which condition matched. The anti-cheat likely does something that overlaps with malware behaviour — RWX memory, code injection into its own process, kernel driver. Exclude on **robust attributes**: signer subject + path + the specific behaviour detail that distinguishes it from malware. Don't exclude on process name alone (attackers rename things). Add the anti-cheat to the FP test corpus. Ask: does the anti-cheat's behaviour differ from malware in a way the rule can express? If not, accept the exclusion is necessary and tighten the rule on the *malicious* invariant. Document the decision.

### 5. "How do you measure whether a detection rule is good?"

Four dimensions. **Coverage**: does it catch all known variants of the technique? Test with Atomic Red Team, Caldera, real samples, and red-team exercises. **False-positive rate**: run against a large benign telemetry corpus (days or weeks of production data) and measure matches per host-day. **Evasion resistance**: ask a red-teamer to bypass it; does a second rule catch the bypass? **Performance**: rule evaluation time per event, state size, and worst-case memory per endpoint. The goal is high recall, near-zero FPs for prevention, and fast evaluation. Track MTTD (mean time to detect) before and after the rule ships.

### 6. "User-mode hooks vs kernel telemetry: which would you build on and why?"

Kernel telemetry (callbacks, ETW-TI) as the backbone. It's tamper-resistant short of BYOVD, can't be unhooked from user mode, and the kernel-captured call stack can't be erased — only spoofed, and spoofing leaves artifacts. User-mode hooks are richer (synchronous, can inspect arguments in detail) but live in attacker-controlled memory. The right answer: correlate both. Kernel sources give you the tamper-resistant signal; user-mode hooks give you the detail. When they disagree — the kernel sees a syscall that the hook didn't fire for — that disagreement is itself a detection. Performance: kernel callbacks run inline on the acting thread, so keep them thin (filter early, cache, hand heavy work to a worker thread).

---

## Interviewer 4: likely angles (software engineer)

His title says "security software engineer." Expect implementation questions, not just detection logic:

- **"How would you build the masquerading enrichment in the sensor?"** Cache a set of known system DLL names at startup (from a signed manifest or by enumerating System32). On image-load callback, check the DLL's base name against the cache. If matched and the signature isn't Microsoft, set the enrichment field. Cache signature results per file ID + change marker to avoid re-verifying on every load. Memory: a few MB for the name cache. Latency: string lookup + signature cache hit = microseconds.
- **"What's the performance budget per image-load event?"** Callbacks run inline, so microseconds matter. Filter early: is the DLL name even in the cache? No → exit. Is the process already known-trusted? Exit. Then do the signature check from cache. Only then set the enrichment.
- **"How do you test a sensor enrichment?"** Unit tests on the enrichment logic. Integration: deploy to a test fleet, trigger known-good and known-bad loads, verify the field appears correctly. Scale test: measure event rate under load (many short-lived processes). FP test: run on production telemetry, check for unexpected matches.
- **"What data structure for the DLL name cache?"** A hash set (or trie for prefix matching). Build it once at startup, refresh on Windows Update (watch the USN journal or a file-change notification on System32).
- **"Trade-off: enrich on the endpoint or in the backend?"** On the endpoint: lower latency for prevention decisions, works offline, reduces backend load. Backend: more compute, easier to update logic, but adds delay and can't block. For prevention, enrich on the endpoint.

---

## Interviewer 3: likely angles (detection engineer)

His DLL-hijacking post is the centerpiece. Expect follow-ups from it:

- **"Walk me through the campaign the post describes."** ClickFix lure → PowerShell drops `vb7to8.exe` (signed MS binary) + `mscoree.dll` (malicious NativeAOT DLL, ~231 real exports, mostly stubs) → sideload → process hollowing of Remus infostealer into `ServiceModelReg.exe` (CREATE_SUSPENDED). Bonus: the campaign also drops a BYOVD driver to kill EDRs.
- **"What other enrichments would you add to the sensor?"** "Image modified after section creation" (herpaderping), "process image deleted at creation" (ghosting), "signed binary from unusual path relative to its known install location," "unbacked call-stack origin" (already exists).
- **"How do you decide between a single-event rule and a sequence?"** Single-event when the signal is strong on its own (masquerading DLL load). Sequence when you need temporal correlation (Office → script host → network within 30s). Sequences cost more state; use maxspan and until.
- **"What's your rule-writing philosophy?"** Target behaviour primitives, not tooling. Layer weak signals into one high-confidence condition. Exclusion engineering: use the same robust attributes for FPs as for detection. Know your blind spots and have a second rule for the bypass.

---

## Numbers to know cold

| What | Value |
|---|---|
| EQL event categories | `process`, `file`, `registry`, `network`, `library`, `api`, `intrusion_detection` |
| Process identity fields | `process.entity_id` (stable), `process.parent.*`, `process.executable`, `process.command_line`, `process.code_signature.{trusted,subject_name,status}` |
| Call-stack fields | `process.thread.Ext.call_stack_summary`, `..._contains_unbacked`, `..._final_user_module.{name,path,code_signature,hash}` |
| API event fields | `process.Ext.api.name`, `process.Ext.api.parameters.*`, `process.Ext.api.behaviors` |
| EQL operators | `:` wildcard match, `sequence by ... with maxspan=`, `until`, `cidrmatch`, `startsWith~`, `length`, `stringContains` |
| Rule types | KQL query, EQL, Threshold, New Terms, Indicator Match, ML job, Correlation (ES|QL) |
| Diagnostic → production | Start in diagnostic mode, measure FPs, promote when confident |
| Prevention actions | Kill process, kill tree, quarantine file, isolate host, rollback |
| MASQUERADING enrichment | `dll.Ext.defense_evasions : "DLL Hijack: Masquerading"` — not MS-signed, name matches system DLL inventory |
| Post-CrowdStrike shift | Microsoft push to move security out of the kernel; Rust in Windows kernel; VBS enclaves |

---

## Your protections story (fill in, say out loud twice)

Pick one project where you built or improved a detection, protection, or analysis tool. 90 seconds, STAR:

- **Situation:** what was the detection gap or problem?
- **Task:** what were you trying to achieve?
- **Action:** what did you build? Name the tech. What data did you use? What was the hardest part?
- **Result:** what improved? (FP rate down, coverage up, new technique class covered)
- **Trade-off:** what did you sacrifice? (speed vs accuracy, coverage vs FPs)
- **What you'd change now:** one thing you'd do differently.

My story: ______________________________________________

---

## Questions to ask them (pick two)

- *For Interviewer 3:* "The masquerading enrichment is elegant. What other enrichments are on the roadmap, and how do you decide which ones to build into the sensor vs handle in rules?"
- *For Interviewer 4:* "How do you performance-test a new sensor enrichment before it ships? What's the bar for 'fast enough'?"
- "What's the hardest technique class for the sensor's prevention engine right now?"
- "How does the research team hand off to detection engineering? Does a Security Labs finding become a rule, and who writes it?"
- "How do you handle a rule that's great in testing but noisy in production?"

---

## Pre-interview checklist

- [ ] Camera, mic, internet checked; notifications off
- [ ] Water, paper and pen for diagrams
- [ ] Have Interviewer 3's DLL-hijacking blog post open in a tab
- [ ] Have the `the vendor's protections-artifacts repo` open — reference real rules if asked
- [ ] This sheet closed 15 minutes before. You know this material.
