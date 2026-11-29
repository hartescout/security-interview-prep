# System Design Questions for Detection Engineering

Interviewer 4 (reverse engineering) is a software engineer — expect him to probe implementation, architecture, and scale. These questions go beyond "write a rule" into "how would you build the thing that evaluates the rule."

---

## 1. "Design a detection pipeline that handles millions of events per second across a fleet."

Start with **where decisions happen**. Prevention must be **on-endpoint**: low latency, works offline. The endpoint runs an EQL engine evaluating behaviour rules against a local event stream. Detection (alerting) can be **cloud-side**: events are shipped to the search backend and rules run in the SIEM console.

**On-endpoint pipeline:**
- Kernel callbacks and ETW providers produce raw events.
- A **thin kernel driver** collects, filters, and forwards to the user-mode service.
- The user-mode service **enriches** events (signature verification, call-stack classification, DLL name cache lookup, prevalence data).
- Enriched events enter the **EQL evaluation engine** — a stream processor that matches single events and sequences.
- Prevention rules fire inline; detection rules forward to the SIEM.

**Scale considerations:**
- Event rate per endpoint: hundreds to low thousands per second under load (many short-lived processes, heavy file I/O).
- **Filtering is the first line**: drop uninteresting events early (kernel-side or at the earliest user-mode stage). Only enrich events that match initial filters.
- **Batching**: ship events to the SIEM in batches with compression, not one-by-one.
- **SIEM side**: the search backend sharding by host or time, with hot/warm/cold tiering. Detection rules run on a schedule (e.g. every 5 minutes) against recent data, or as a continuous stream.

**Trade-offs to name:**
- Enrich on endpoint vs backend: endpoint enrichment enables prevention but consumes local CPU; backend enrichment is cheaper to update but adds latency.
- Filter more to reduce volume vs keep more for future hunting: ship summary events, keep raw detail for a limited window.
- Stateful rules (sequences) cost memory — bound them with maxspan and until.

---

## 2. "How would you design the masquerading-DLL enrichment in the sensor?"

This is Interviewer 3 (detection engineering)'s 88-lines-to-1 enrichment. Talk through it end to end.

**Data structure:** a **hash set** of known system DLL base names (lowercased, without path). Built at sensor startup by enumerating `C:\Windows\System32\*.dll` and `C:\Windows\SysWOW64\*.dll`, extracting just the filename. Memory: ~5,000 names × ~30 bytes average = ~150 KB. Refreshed on Windows Update: watch the USN journal on System32, or use a directory change notification.

**Logic on image-load callback:**
```
1. Extract the DLL's base name from the full path (last component).
2. O(1) lookup in the hash set. If not found → exit (not a system DLL name).
3. Check signature. If Microsoft-signed → exit (legitimate).
4. Set dll.Ext.defense_evasions = "DLL Hijack: Masquerading"
```

**Performance budget:** callbacks run inline on the thread doing the load. Each load blocks until the callback returns. Target: **single-digit microseconds** for the common case (not in cache, or MS-signed). Signature verification is the expensive part, so **cache signature results per file ID** (file reference number + USN or volume serial) with a TTL — re-verify only when the file changes.

**Testing:**
- Unit: verify the name cache returns correct membership, signature check handles edge cases (expired, revoked, self-signed).
- Integration: deploy to test fleet, trigger known-bad loads (signed EXE + unsigned version.dll), verify enrichment appears.
- FP: run on production telemetry, check for unexpected enrichment matches (false "masquerading" tags).
- Performance: measure callback latency distribution; ensure p99 is below budget.

**Edge cases:**
- What about hardlinks? File ID is the same — cache hit keeps working.
- What about renamed files? Signature is tied to the file content, not the name.
- What if the DLL is signed but not by Microsoft? That's exactly the masquerading case.
- What about side-by-side (WinSxS) DLLs? SxS loads have different paths; the name still matches.

---

## 3. "How do you decide what data to ship to the SIEM vs keep on the endpoint?"

The tension: ship everything and you drown in cost and storage; ship too little and you can't hunt.

**Principles:**
1. **Ship what detection rules need.** Map every production rule to the fields it consumes; those fields must be present.
2. **Ship what investigations need.** Process lineage (parent chain), network connections with process context, file creates/modifies/deletes, registry writes, loaded DLLs, and authentication events. These answer the first questions in any triage.
3. **Summarize high-volume sources.** API events (ETW-TI) are enormous — millions per host per day. Don't ship every `NtAllocateVirtualMemory`. Instead, ship **aggregated summaries** (counts by process and API) or **only the suspicious ones** (cross-process, unbacked callers, protection changes).
4. **Keep raw detail on the endpoint** for a rolling window (hours to days). When an alert fires, the investigator can pull detailed logs from that window.
5. **Prevalence and rarity data** should be available on the backend: how common is this (process, DLL, parent-child pair, command-line argument) across the fleet? That's a backend computation, fed back to the endpoint as a lookup.

**Cost to name:** eBPF-style filtering in the kernel, event rate × field cardinality for the search backend mapping explosion, storage cost per TB, network bandwidth per host.

---

## 4. "Walk me through how you'd test and roll out a new prevention rule."

**Phase 1: Offline development.**
- Write the rule in EQL. Verify syntax with the EQL parser.
- Test against a corpus of known-bad events (from malware detonations, red team, Atomic Red Team). Verify it fires.
- Test against a corpus of known-good events (production telemetry sample). Verify it does NOT fire. This is the first FP check.

**Phase 2: Diagnostic deployment.**
- Deploy the rule to a **staging fleet** (engineering workstations, a test lab) in diagnostic mode — it evaluates and logs matches but doesn't block.
- Monitor for 1–2 weeks. Every match is reviewed manually: is it a true positive or a false positive?
- Tune exclusions based on FP review. Scope narrow: publisher + path + process lineage, not loose attributes.

**Phase 3: Broader diagnostic rollout.**
- Expand to **production fleets** in diagnostic mode. Monitor at scale for several weeks.
- Measure: matches per host per day, FP rate, TP coverage against known-attack detonations.
- If FP rate is above threshold for prevention (remember: near-zero), iterate on exclusions.

**Phase 4: Prevention rollout.**
- Promote to prevention for a subset of fleets. Monitor closely — any unexpected blocks are an incident.
- Gradual expansion to all fleets. Monitor.
- Publish the rule.

**Phase 5: Ongoing.**
- Track MTTD for the technique class before and after.
- Watch for evasion: run red-team exercises against it.
- Retire or update when the technique shifts.

**The rule promotion decision:** who makes it, and what's the bar? Ideally, data-driven: FP rate below X per million hosts per day, TP coverage above Y% across known variants, and all FPs reviewed and excluded.

---

## 5. "How would you build a CI/CD pipeline for detection rules?"

**Version control:** rules live in a Git repo (like `the vendor's protections-artifacts repo`). Each rule is a file (TOML/YAML). Changes go through PRs with mandatory review.

**Pipeline stages:**
1. **Lint and validate**: schema check, EQL syntax parse, required fields present, no duplicate rule IDs, metadata complete (ATT&CK mapping, severity, risk score).
2. **Unit test**: run the rule against known-bad event fixtures (JSON) → must fire. Run against known-good fixtures → must not fire. Run against edge-case fixtures (missing fields, null values) → must not crash.
3. **FP regression test**: run against a snapshot of production telemetry (anonymized). Compare FP count to the previous version. Flag if FPs increase above threshold.
4. **Performance benchmark**: measure evaluation time per event at scale. Flag regressions.
5. **Staging deploy**: push to a staging SIEM or endpoint fleet. Monitor for a burn-in period.
6. **Production deploy**: phased rollout with monitoring.

**Canary deployment:** roll out to 1% of fleet, monitor FP rate and performance, then 10%, then 50%, then all.

**Rollback:** automated if error rate or FP rate exceeds threshold during canary.

---

## 6. "How would you detect that the EDR itself has been tampered with?"

**Multiple independent signals — no single point of failure.**

1. **Heartbeat.** The endpoint sends a periodic heartbeat (every few seconds). If heartbeats stop but the host is still online (network ARP, DHCP renewal, other services), the agent may be dead or silenced.
2. **Callback array integrity.** From the kernel driver, periodically read the callback arrays (`PspCreateProcessNotifyRoutine`, etc.) and verify your own entries are still present and pointing to the right function. Use KDP (Kernel Data Protection) where available.
3. **Service and process integrity.** Watchdog threads in the user-mode service monitor the agent processes. If the service stops, the driver notices. If the driver's device is closed, the service notices.
4. **Telemetry volume anomaly.** If a host's event volume drops to near-zero while user activity continues (other signals like DHCP, network flows), flag it. Normal hosts have a baseline; a silent host is suspicious.
5. **WFP filter monitoring.** Watch for new WFP filters that block the agent's outbound traffic (the EDRSilencer technique).
6. **Driver load detection.** Monitor new kernel-driver loads. Check hashes, signatures, and paths against the LOLDrivers database.
7. **Tamper protection at the OS level.** Run as PPL-Antimalware (requires BYOVD to kill). Protect agent files with a minifilter. Protect agent registry config with registry callbacks. Require an uninstall token to remove.

**The detection rule:**

```eql
// Heartbeat gap: agent was talking, then stopped, host still online
sequence by host.name with maxspan=5m
 [any where event.provider == "endpoint-service"]
 ![any where event.provider == "endpoint-service" by host.name]
```

This is a backend/SIEM rule — it detects the absence of events, which the endpoint can't do if it's dead.

---

## 7. "Design a rule testing framework."

**Input:** a rule (EQL/KQL/ES|QL) and a corpus of events (JSON documents).

**Test types:**
1. **True-positive tests:** event sequences from real attack executions. The rule must fire. Each variant of the technique should have its own test case.
2. **False-positive tests:** event sequences from benign software (JIT compilers, installers, security products, games). The rule must NOT fire.
3. **Boundary tests:** edge cases — missing optional fields, unusually large values, Unicode paths, null values, events in unexpected order.
4. **Performance tests:** the rule evaluated against a large event stream (100K+ events). Measures evaluation time per event distribution (p50, p95, p99).

**Architecture:**
- A test harness that takes a rule file + a directory of test fixtures.
- Fixtures are JSON event documents (the data model format) with a `.json` extension and metadata: `expected: true/false`, `description`, `technique_id`.
- For sequences, fixtures are ordered lists of events with timestamps.
- The harness evaluates the rule, compares to expected, and reports pass/fail with diffs on failure.
- Integrated into CI: runs on every PR.

**Stretch goals:** fuzzing — generate random event fields and verify the rule doesn't crash or panic. Mutation testing — randomly modify fields of known-TP events and verify the rule still fires (or doesn't, with an explanation).

---

## 8. "How do you think about the trade-off between rule complexity and maintainability?"

**The Interviewer 3 (detection engineering) principle:** complexity belongs in the sensor, not the rule. A 1-line rule that checks an enrichment field is better than an 88-line rule with a 2,600-name list, because:
- Adding coverage requires zero rule changes (the sensor handles it).
- The rule is cheaper to evaluate (field comparison vs list scan).
- Debugging is simpler: "this field is set" means one thing.
- Onboarding: a new analyst can read and understand a 1-line rule.

**When complexity in the rule IS justified:**
- The signal genuinely requires temporal correlation (Office → script host → network) — a sequence rule.
- Multiple data sources must be joined — ES|QL correlation rule.
- The exclusion list is small and stable (e.g., known Microsoft-signed security products).

**Signs a rule is too complex:**
- It names specific tools or file paths that change across versions.
- It has more than ~5 conditions ANDed together.
- It has a growing exclusion list.
- It requires domain expertise to understand why it fires.

**Refactoring strategy:** when a rule gets complex, ask: can I move this into a sensor enrichment? Can I split it into a simpler rule + a refinement rule? Can I express the invariant (the primitive) instead of the symptom?
