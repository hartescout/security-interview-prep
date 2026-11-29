# Wednesday Must-Know: Interview 2

**Wednesday 25 November, 8:00 am.** Building protections: detection and prevention engineering, the EDR sensor style.
**Interviewers:** Interviewer 3 (detection engineering) (Detection Engineering, the vendor's research team) and Interviewer 4 (reverse engineering) (security software engineer, RE background).

**It's an early start, so the studying happens Tuesday evening, not Wednesday morning.** Wednesday morning is only for warming up: say the skeletons, then reread the bold lines. **Sleep beats one more hour of cramming.**
Quick-reference tables (fields, EQL syntax, rule types, bypass/counter): [wednesday-cheat-sheet.md](wednesday-cheat-sheet.md).

---

## If you read nothing else

1. **Catch the behaviour, not the tool.** Ask *"what must every version of this attack do?"* and build on that. Hashes and tool names break on a recompile (Pyramid of Pain).
2. **Prevention needs near-zero false positives.** A prevention rule kills a real process, while a SIEM alert only gets triaged. New rules start in **diagnostic mode** and get promoted later.
3. **Move complexity into the sensor.** Interviewer 3's post shows this: the DLL-hijacking rule went from **88 lines to 1**, because the sensor now labels the load `DLL Hijack: Masquerading`.
4. **Exclude with things the attacker can't fake:** signer + path + the loading process. **Never exclude on process name alone.**
5. **Every rule has a bypass.** Say it before they ask, then say what catches the bypass.

---

## The design template (for any "design a protection for X" question)

Say the steps in this order. Draw the first three on paper.

1. **Threat:** what the attacker achieves, and 3 ways to do it.
2. **Invariant:** the one thing every version must do.
3. **Telemetry:** which sensor sees it (kernel callback, ETW-TI, minifilter, call stack).
4. **Logic:** sketch the EQL.
5. **False positives:** who does this legitimately, and how you exclude them robustly.
6. **Evasion:** the bypass, and the second rule that catches it.
7. **Action:** prevent, detect or diagnostic; kill the process or the whole tree.
8. **Rollout:** emulate, test against normal telemetry, diagnostic, then production.
9. **Cost:** events per second, memory held, and what gets cached.

---

## The plan

**Tuesday evening** (after interview 1: eat and rest for an hour first)

| When | Do |
|---|---|
| ~6:00 pm | Read this sheet once. Say the **6 core answers** out loud, about 2 minutes each |
| ~7:00 pm | Run the template out loud for **LSASS dumping**. Worked version: [study_v2/protections-design-exercises.md](study_v2/protections-design-exercises.md) |
| ~7:45 pm | Reread Interviewer 3's post notes ([study_v2/interviewer3-dll-hijacking.md](study_v2/interviewer3-dll-hijacking.md)). Practise "bypass the masquerading label" out loud |
| ~8:30 pm | Skim the [cheat sheet](wednesday-cheat-sheet.md) once. Fill in "Your protections story" |
| **9:00 pm** | **Stop.** Lay out water, paper and pen; open the tabs you'll need. Screens off, early night |

**Wednesday morning**

| When | Do |
|---|---|
| 6:15 am | Up. Shower, breakfast, coffee. **No new material** |
| 6:45 am | Say the 6 skeletons out loud, once. This wakes your voice up as much as your memory |
| 7:15 am | Read the bold lines on this sheet |
| 7:30 am | Set up (checklist at the bottom) |
| 7:50 am | Reread "If you read nothing else". Breathe |

---

## When you blank: scripts that earn credit

- *"Let me start with the invariant, the one thing every version of this has to do. Then I'll work out which sensor sees it."*
- *"I'd ship it in diagnostic mode first, measure false positives on real telemetry, and only promote it to prevention once I trust it."*
- *"The budget per event is tight, so I'd put the cheapest, most selective check first and cache anything expensive."*
- *"Here's how I'd bypass my own rule, and here's the second rule that catches that."*
- *"Can I draw this?"*

---

## The 6 core answers (say each out loud Wednesday morning)

Full spoken versions: [study_v2/wednesday-model-answers.md](study_v2/wednesday-model-answers.md).

### 1. "Walk me through the life of a protection."
**Skeleton:** research finding → telemetry gap → sensor enrichment → rule in diagnostic mode → tune false positives on real telemetry → promote to prevention → publish.
**Land it with:** "Interviewer 3's 88-lines-to-1 post is exactly this arc."

### 2. "Design a protection against LSASS dumping."
**Skeleton:**
- **Invariant:** every dump has to *read lsass memory*.
- **Telemetry:** the handle callback (`ObRegisterCallbacks`) strips `PROCESS_VM_READ` from non-allowlisted processes; ETW-TI `READVM_REMOTE` on lsass; the call stack shows `dbghelp`/`dbgcore` when `MiniDumpWriteDump` is used (for example `rundll32` + `comsvcs.dll`).
- **False positives:** security products, debuggers, Task Manager dumps. Exclude by signer + path.
- **Bypass:** duplicating an existing handle, or a driver. **Counter:** handle-duplication events targeting lsass; driver-load rules.
- **Hardening:** RunAsPPL and Credential Guard.

**Land it with:** "Where LSA protection and Credential Guard are on, there's much less to dump, so I'd check that first."

### 3. "The 88-lines-to-1 post: problem, solution, bypass."
**Skeleton:**
- **Problem:** the old rule carried a list of about 2,600 DLL names, plus path exclusions and signature checks, and needed an update for every new abusable DLL.
- **Solution (the sensor v9.5+):** the sensor sets `dll.Ext.defense_evasions : "DLL Hijack: Masquerading"` when the DLL is **not Microsoft-signed** and its **name matches a Windows system DLL**. The rule is one line.
- **Bypass:** an app-specific DLL name, a signed but vulnerable DLL, a proxy load, or reflective loading or module stomping (which avoid the load event).
- **Counter:** rarity of the (program, DLL, folder) combination; signed programs running from user folders; memory protection.

**Land it with:** "Enrich once in the sensor, and every rule benefits."

### 4. "Your prevention rule kills a popular game's anti-cheat. Now what?"
**Skeleton:**
1. Switch the rule to diagnostic mode immediately.
2. Find which condition matched.
3. Ask: does the anti-cheat differ from malware in a way the rule can express?
4. Exclude narrowly on signer + path + the specific behaviour, never on the name alone.
5. Add the anti-cheat to the false-positive test set, and document the decision.

### 5. "How do you know a rule is good?"
**Skeleton:** measure four things:
- **Coverage:** emulate the known variants (Atomic Red Team, real samples, red team).
- **False positives:** run over days or weeks of benign telemetry and count hits per host per day.
- **Evasion resistance:** ask a red-teamer to beat it, and check whether a second rule catches them.
- **Cost:** evaluation time per event and state held.

### 6. "User-mode hooks or kernel telemetry?"
**Skeleton:**
- **Kernel telemetry is the backbone:** callbacks and ETW-TI can't be unhooked from user mode, and a kernel-captured call stack can only be spoofed, not erased.
- **Hooks give richer detail**, but they live in memory the attacker controls.
- **Correlate the two:** if the kernel sees a syscall but the hook never fired, that disagreement is a detection in itself.
- **Keep callbacks thin:** they run inline on the acting thread.

---

## Interviewer 3: likely angles (detection engineer)

- **Walk the campaign:**
  1. A ClickFix lure gets the user to paste a command.
  2. PowerShell drops the Microsoft-signed `vb7to8.exe` plus a fake `mscoree.dll`.
  3. `vb7to8.exe` sideloads the fake DLL.
  4. The DLL hollows `ServiceModelReg.exe` and runs the Remus stealer inside it.
  5. A BYOVD driver is shipped to kill EDRs.

  This is Lesson 9.
- **"Design another enrichment like masquerading."** Ideas:
  - "Image file modified after its section was created" catches herpaderping.
  - "Image file deleted before the process started" catches ghosting.
  - "Signed binary running from somewhere other than its normal install path" catches copied LOLBins.
- **"Single event or sequence?"** Use a single event when the signal is strong on its own, like the masquerading label. Use a sequence when the order matters, like Office → script host → network within 30 seconds. Sequences cost state, so always set `maxspan`.

## Interviewer 4: likely angles (software engineer)

- **"How would you build the masquerading enrichment?"**
  - At startup, build a **hash set** of Windows system DLL names, and refresh it after OS updates.
  - On each image load, check the DLL's name against the set. Most loads miss, so most events exit early.
  - Only on a hit, check the signature. Cache the result per file ID + change marker, so the same file is never verified twice.
  - **Cost:** a few MB of memory; each lookup takes microseconds.
- **"What's the performance budget?"** Callbacks delay the real program, so the work must be microseconds. Order the checks: cheap and selective first, expensive and cached last. Hand heavy work (hashing, full verification) to a worker thread.
- **"How do you test it?"**
  - Unit tests on the logic.
  - A test fleet with known-good and known-bad loads.
  - A load test with many short-lived processes.
  - A run over production telemetry to look for surprise hits.
- **"Enrich on the endpoint or in the backend?"** For prevention, it has to be the endpoint: it's fast, works offline, and can block. The backend has more compute and is easier to update, but it's too late to block.

---

## Lines that show you're current (drop one or two)

- "The 9.5 masquerading enrichment is a nice example of moving rule complexity into the sensor."
- "Kernel call stacks shifted the arms race: attackers now have to spoof stacks, and spoofing leaves its own artifacts."
- "the vendor publishes its endpoint rules in `protections-artifacts`, betting that behaviour rules hold up even when attackers can read them."

---

## Your protections story (fill in, say out loud twice)

One project, 90 seconds:
- **Gap:** what wasn't being caught, or what was noisy?
- **What you built:** a rule, tool or analysis. Name the tech and the data.
- **Hard part:** what broke, and how you fixed it.
- **Result:** fewer false positives, more coverage, faster triage.
- **Trade-off:** coverage vs noise, speed vs accuracy.
- **What you'd change now.**

My story: ______________________________________________

More behavioural prep: [study_v2/behavioral-prep.md](study_v2/behavioral-prep.md).

---

## Questions to ask them (pick two)

- *For Interviewer 3:* "How do you decide whether something becomes a sensor enrichment or stays in rule logic?"
- *For Interviewer 4:* "How do you performance-test a new enrichment before it ships? What counts as fast enough?"
- "What's the hardest technique class for the sensor's prevention engine right now?"
- "How does a Security Labs finding become a production protection, and who owns each step?"

---

## Checklist, 7:30 am

- [ ] Camera, mic, internet checked; notifications off
- [ ] Water, paper and pen for diagrams
- [ ] Interviewer 3's post open in a tab; `the vendor's protections-artifacts repo` open in case you want to point at a real rule
- [ ] This sheet closed 10 minutes before. You've done the work.
