# Wednesday Model Answers: the 6 Core Protections Questions

Spoken-style answers to the 6 core questions in `wednesday-must-know.md`, each about 2 minutes out loud.

**How to study each one (about 10 minutes):**
1. Read the answer out loud once.
2. Cover it and say the skeleton in your own words.
3. Read the follow-up, answer it, then check.
4. Next day: say the skeleton cold, glance at the answer for anything dropped.

---

## Q1. "Walk me through the life of a protection, from research finding to production rule."

> "I'd start from a finding — either from our own research or from something we see in the wild. Say we keep seeing DLL sideloading where a signed binary loads an unsigned DLL that impersonates a system DLL.
>
> First I'd ask: what does the sensor see today? We get an image-load event, we have the DLL path, its signature, the loading process. But there's no field that answers the key question: *is this DLL name supposed to be a Microsoft-signed system file?* That's the telemetry gap.
>
> So we add a **sensor-side enrichment**. The sensor keeps a cached inventory of Windows system DLL names. On each image-load event, if the DLL's base name is in the inventory and its signature isn't Microsoft, the sensor sets a field — something like `defense_evasions: "DLL Hijack: Masquerading"`. Now the rule doesn't need a 2,600-name list; it's one EQL line.
>
> Then the rule lifecycle: we write it in **diagnostic mode** and run it against production telemetry. We measure the false-positive rate, tune exclusions — publisher, path, the loading process — scoped as narrowly as we can. We verify it catches the known variants with Atomic Red Team and our own detonations. Once FPs are understood, we **promote to prevention**, where the endpoint blocks the load.
>
> Finally we publish the rule and the research. That transparency invites review and pushes attackers to techniques that cost them more. Interviewer 3's post — 88 lines to one — is exactly this arc."

**Skeleton:** finding → telemetry gap → sensor enrichment → diagnostic rule → FP tuning → prevention → publication.

**Likely follow-up:** *"Why put the logic in the sensor instead of the rule?"*
> "Maintenance. Every new abusable DLL would otherwise need a rule change, and the rule was ~88 lines with ~2,600 names and 10 excluded paths. Enrich once in the sensor, and every future rule — and every analyst hunting — benefits. It also makes the rule cheaper to evaluate: a single field comparison instead of a giant name list."

---

## Q2. "Design a protection against LSASS dumping."

> "I'd start with the primitive. Every LSASS dump, however it's done, has to **read lsass's memory**. That's the invariant. The variants — MiniDumpWriteDump, handle duplication, direct read with custom parsing — all reduce to that.
>
> So I'd build three layers on top of that invariant.
>
> First, **prevent the handle from ever being opened**. `ObRegisterCallbacks` fires at handle-create and duplicate time, and we strip `VM_READ` from any non-allowlisted process asking for it on lsass. That kills MiniDumpWriteDump and procdump cold.
>
> Second, **catch the direct reads**. If someone bypasses the handle layer — say they already hold a valid handle from an allowlisted process — ETW Threat-Intelligence sees `READVM_REMOTE` with lsass as the target. A rule on that event, excluding signed, known-good security tools, catches the custom readers like nanodump.
>
> Third, **call-stack context**. When a read does happen, the captured stack names the method: frames through `dbghelp`/`dbgcore` mean MiniDumpWriteDump; a stack through `comsvcs.dll` from rundll32 is the classic MiniDump trick. A stack through entirely unbacked code means shellcode reading lsass.
>
> False positives: legitimate debugging and security products. I'd exclude by **signer subject plus path**, not process name. And I'd layer OS hardening on top — RunAsPPL makes lsass PPL-Lsa, and Credential Guard moves the secrets out of lsass entirely, so on many Windows 11 boxes a dump yields nothing anyway. Worth saying that up front: on a modern box, there's often nothing to protect because the secrets aren't there."

**Skeleton:** primitive = read lsass memory → handle callback (strip VM_READ) → ETW-TI READVM_REMOTE rule → call stacks name the method → exclude by signer+path → RunAsPPL / Credential Guard.

**Likely follow-up:** *"How would an attacker still get the hashes?"*
> "They'd try to reuse a handle that already exists in an allowlisted process — so the handle-duplicate callback and dup events matter. Or they'd go kernel: a BYOVD driver to disable the protection or read memory directly. That's a different fight — driver-load rules against the vulnerable-driver blocklist, HVCI to stop unsigned kernel code, and telemetry that alerts when the agent itself goes quiet."

---

## Q3. "The 88-lines-to-1 post: problem, solution, and how would you bypass it?"

> "The problem was detecting DLL sideloading: a signed executable loading an unsigned DLL that carries the same name as a legitimate system DLL. The detection was an 88-line rule with a hard-coded list of about 2,600 abusable DLL names, 10 excluded system paths, a 6-branch signature condition, and a file-creation-time check. It worked, but every newly-abused DLL meant editing the rule.
>
> The solution, in the sensor v9.5 and later, is a **sensor-side enrichment**. The sensor caches an inventory of Windows system DLL names. On image load, if the DLL's name matches that inventory but the file isn't Microsoft-signed, the event is tagged `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"`. The rule collapses to one line — match that field. New abusable DLLs need no rule change, and the rule is far cheaper to evaluate.
>
> If I were the attacker, I'd try four things. **First**, pick a DLL name that isn't in the system inventory — an application-specific DLL like `libcurl.dll` or a vendor component; the enrichment only covers system DLL names. **Second**, use a signed but vulnerable third-party DLL, so the signature check doesn't flag it. **Third**, proxy-load: use a legitimately signed DLL that itself loads my malicious one. **Fourth**, skip the load event entirely — reflective loading or module stomping, where there's no image-load event to enrich.
>
> Each bypass has a counter: for app-specific DLLs, prevalence of the host-plus-DLL pair; for signed vulnerable DLLs, watching for known-vulnerable certificates; for proxy loading, the same masquerading check one hop deeper; for stomping and reflective loading, memory protections — modified image pages and unbacked executable memory."

**Skeleton:** 88-line rule problem → sensor inventory + enrichment → one-line rule → bypasses (non-inventory name, signed vulnerable, proxy, no load event) → counters.

**Likely follow-up:** *"Why is the enrichment better than just a better rule?"*
> "Two reasons. Maintenance: the rule no longer chases a list. And correctness: the sensor can answer the question at the exact moment of the event, with the loading context it already has, instead of the rule recomputing it from fields. The complexity lives in one place, tested once, reused everywhere."

---

## Q4. "Your prevention rule kills a popular game's anti-cheat. What now?"

> "First, **revert to diagnostic mode immediately**. A prevention rule that kills legitimate software is worse than no rule — it breaks the user's machine, and we lose trust.
>
> Then I'd triage the false positive. Which condition matched? Anti-cheat software often does things that look like malware: it allocates RWX memory, injects into the game process, loads kernel drivers. The question is whether it does something *distinctive* that the rule can express.
>
> Exclusions have to be robust. I'd exclude on **signature subject plus path** — the anti-cheat's publisher and its installed location — not on the process name, because process names can be spoofed. If the anti-cheat's behaviour is genuinely indistinguishable from the malicious primitive, I accept the exclusion is necessary and tighten the rule on the *malicious* invariant instead. For instance, if both allocate RWX, the differentiator might be *where the code came from* — a network download vs a signed module.
>
> I'd add this case to the FP corpus so our regression tests catch it forever, and I'd document the decision for the next engineer. Finally, I'd ask whether we can engage the anti-cheat vendor — maybe they're willing to add a signal we can trust, like a specific manifest or a signed marker."

**Skeleton:** revert to diagnostic → find matching condition → exclude on signer+path not name → tighten on malicious invariant → add to FP corpus → document.

**Likely follow-up:** *"The anti-cheat publisher is unknown or self-signed. Now what?"*
> "Then signer-based exclusion fails, and I lean on behaviour. What does the anti-cheat do that malware wouldn't? It loads from a stable installed path, it persists across reboots by design, it talks to a fixed update server. I can exclude on path plus the network destination plus the persistence pattern. If even that doesn't separate them, I keep the rule in detect-only mode and alert instead of block — a noisy alert is survivable; a false prevention is not."

---

## Q5. "How do you measure whether a detection rule is good?"

> "Four things: coverage, false positives, evasion resistance, and performance.
>
> **Coverage** — does it catch every variant of the technique? I test against Atomic Red Team and Caldera for the public techniques, our internal red team for the creative variants, and real malware detonations in a sandbox. I want high recall across implementations, not just the one sample I wrote the rule for.
>
> **False positives** — run it against a large benign telemetry corpus, weeks of production data, and measure matches per host per day. For a *detection* rule, some noise is acceptable because it goes to an analyst. For a *prevention* rule, the bar is near-zero: blocking legitimate software is a real cost.
>
> **Evasion resistance** — hand it to someone adversarial and ask them to bypass it. Then check: does a second rule catch that bypass? A rule that only catches the naive version is half a rule. Know the blind spots.
>
> **Performance** — evaluation time per event, memory for sequence state, worst-case behaviour under load. A rule that scans a giant name list on every event is expensive; a field comparison is cheap. This matters because the endpoint evaluates everything in real time.
>
> And at the top level, I measure the outcome: time-to-detect before and after the rule ships. If MTTD doesn't move, the rule isn't earning its keep."

**Skeleton:** coverage (ATT&CK variants, red team, detonations) → FP rate on corpus → evasion resistance (red team the bypass) → performance cost → MTTD before/after.

**Likely follow-up:** *"What FP rate is acceptable for prevention?"*
> "Effectively zero per host. A prevention rule runs autonomously — no analyst in the loop — so a single false block can take down a business application. That's why we stage in diagnostic mode, measure FPs across a broad corpus and a diverse fleet, and only promote when we're confident. Detection rules can tolerate more noise because the cost is triage time, not an outage."

---

## Q6. "User-mode hooks vs kernel telemetry: which would you build on and why?"

> "I'd build on **kernel telemetry** — callbacks and ETW Threat-Intelligence — as the backbone, and correlate user-mode signals on top.
>
> The argument for kernel: user-mode hooks live in the attacker's address space. They can be unhooked by mapping a fresh ntdll and copying over `.text`; they can be skipped with direct syscalls; they can be patched. ETW-TI, by contrast, is emitted inside the kernel from the memory and thread functions, and only a PPL-Antimalware process can consume it — user-mode code can't even read the feed, let alone patch it. Kernel-captured call stacks can't be erased from user mode, only spoofed, and spoofing leaves artifacts.
>
> But hooks aren't useless. They're synchronous and rich — you can inspect arguments in detail at the moment of the call. So the right architecture is **both, correlated**: kernel sources give the tamper-resistant signal; hooks give detail. And the disagreement is itself a signal: if the kernel sees a syscall whose hook never fired, someone bypassed the hook.
>
> The cost is real and worth naming. Kernel callbacks run inline on the thread doing the work, so every microsecond slows every process start or DLL load. You keep callbacks thin — filter early, cache expensive results like signature verification per file ID, hand heavy work to a worker thread. Capture stacks only on the events that need them. That's the performance discipline a sensor engineer lives by."

**Skeleton:** kernel = tamper-resistant, can't unhook/patch, call stacks can't be erased → user hooks = rich but removable → correlate both, disagreement is a signal → cost: callbacks run inline, keep thin, cache.

**Likely follow-up:** *"If you had to pick only one?"*
> "Kernel telemetry. It's the difference between a sensor that can be removed by the malware it's watching and one that can't. User-mode hooks are an optimization on top, not a foundation. Short of a BYOVD kernel write — which we fight with the vulnerable-driver blocklist and HVCI — the kernel view holds."

---

## Extra Q7. "How do you write a rule that survives the technique evolving?"

> "Anchor on the **primitive**, not the implementation. Every injection technique, from classic CreateRemoteThread to PoolParty, has to get code into a target and make it run. So I write rules on the invariants: executable memory that's private or unbacked, a remote write to another process, a thread starting in unbacked memory. Those hold when the API changes.
>
> I avoid anchoring on strings, hash values, or specific tooling — those churn per build and per operator. Where I do use bytes, in YARA, I use wildcards for registers and offsets so the rule survives recompilation.
>
> And I layer. One weak signal is noisy; several weak signals together — unbacked executable memory *plus* a network connection *plus* an unusual parent — make a strong rule. Then I ask: how would I bypass this, and does a second rule catch that? That's the evasion analysis, and it's how the rule stays ahead of the technique."

**Skeleton:** primitive over implementation → no strings/tooling anchors → wildcard YARA → layer weak signals → evasion analysis with a counter-rule.
