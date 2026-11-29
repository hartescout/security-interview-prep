# Interviewer 3 (detection engineering): DLL Hijacking Detection Deep-Dive

Reference for the Wednesday interview. Interviewer 3 (detection engineering) is your Detection Engineering interviewer. His 2026-08-28 post is the single most important thing to understand cold — it's the Rosetta Stone for how the vendor thinks about protections.

Source: "From 88 lines to 1: Detecting DLL hijacking with an EDR sensor"

---

## The campaign (what the post describes)

**Delivery:** ClickFix lure → PowerShell execution.

**Payload:**
1. Drops `vb7to8.exe` — a legitimate, Microsoft-signed binary (part of Visual Basic 7 to 8 migration tooling).
2. Drops `mscoree.dll` — a malicious DLL that impersonates the real .NET runtime host DLL.
   - Written in .NET NativeAOT (ahead-of-time compiled, no JIT, harder to reverse).
   - Exports ~231 functions — mirrors the real `mscoree.dll`'s export table.
   - Almost all exports are **forwarder stubs**: they redirect to the real `C:\Windows\System32\mscoree.dll` so legitimate calls work.
   - The one export `vb7to8.exe` actually calls carries the payload.

**Execution chain:**
- `vb7to8.exe` loads `mscoree.dll` from its own directory (DLL search order: app directory comes before System32 for non-KnownDLLs).
- `DllMain` runs the payload on `DLL_PROCESS_ATTACH`.
- The payload: process hollowing of the **Remus infostealer** into `ServiceModelReg.exe` (`CREATE_SUSPENDED` → hollow → resume).

**Bonus:** the campaign ships a BYOVD driver (vulnerable signed driver) to kill EDRs, including the endpoint sensor.

**ATT&CK:** T1574.001 (DLL Search Order Hijacking), T1036 (Masquerading), T1055.012 (Process Hollowing).

---

## The old rule: ~88 lines

Before the sensor v9.5, the detection rule was a monster:

```
library where event.action == "load" and
  dll.name in (
    "version.dll", "dbghelp.dll", "winmm.dll", "uxtheme.dll",
    "dwmapi.dll", "wtsapi32.dll", "cryptbase.dll", "mscoree.dll",
    ... ~2,600 entries total ...
  ) and
  not dll.path in (
    "C:\\Windows\\System32\\*", "C:\\Windows\\SysWOW64\\*",
    ... ~10 excluded paths ...
  ) and
  not (dll.code_signature.status == "Valid" and
       dll.code_signature.subject_name in (*, *, *, *, *, *)) and
  dll.Ext.relative_file_creation_time <= 900
```

Problems:
- Adding a newly-abused DLL name required a rule update → slow, manual, error-prone.
- The name list was never complete — attackers just pick a DLL not on the list.
- The exclusion logic was fragile: path-based exclusions miss edge cases (junctions, mounted volumes).
- The rule was expensive to evaluate: ~2,600 string comparisons per image-load event.

---

## The new approach: sensor-side enrichment (the sensor v9.5+)

**The idea:** the sensor knows more at event time than the rule can recompute from fields. Enrich once, use everywhere.

**What the sensor does:**
1. At startup, builds a **cached inventory** of Windows system DLL names by enumerating `System32` and `SysWOW64`.
2. On every image-load event, checks: is the DLL's **base name** in the inventory? If yes, is it **not Microsoft-signed**?
3. If both conditions true, sets: `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"`

**The new rule (one line):**
```eql
library where host.os.type == "windows" and event.action == "load" and
 dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

**What this unlocks:**
- New abusable DLL name discovered? Zero work — the enrichment catches it if the name is in System32.
- Rule evaluation is a single field comparison — orders of magnitude faster.
- Analysts hunting in the SIEM console can filter on the same field: `dll.Ext.defense_evasions : "DLL Hijack: Masquerading"`.
- The complexity lives in one well-tested place (the sensor), not scattered across rules.

---

## If Interviewer 3 asks: "How would you bypass this enrichment?"

Prepare to walk through these, because he WILL ask.

### Bypass 1: Pick a DLL name NOT in the system inventory
The enrichment only covers DLLs present in System32. Application-specific DLLs (`libcurl.dll`, `Qt5Core.dll`, Electron `ffmpeg.dll`, AV/Office/Adobe component DLLs) aren't in System32 and won't match.

**Counter:** prevalence rule. If a (host binary, loaded DLL name, DLL path) tuple has near-zero prevalence across the fleet, it's suspicious. Signed-binary-from-user-writable-path rules cover the host side. And you can extend the inventory to known-vendor DLLs over time.

### Bypass 2: Use a signed but vulnerable third-party DLL
If the DLL is signed (not by Microsoft, but by a real CA), the enrichment won't fire — it only flags unsigned DLLs. An attacker finds a signed DLL with a DllMain they can abuse, or a DLL they can proxy-load through.

**Counter:** certificate reputation monitoring. Known-abused signing certificates. And behavioral rules: what does the DLL actually DO — does it spawn a suspicious child, allocate RWX, hollow another process?

### Bypass 3: Proxy-load through a legitimately signed DLL
Drop `legit.dll` (signed by a real vendor) + `payload.dll`. `legit.dll` loads `payload.dll` in its DllMain. The image-load event for `legit.dll` looks clean (signed, not Microsoft but signed). The masquerading enrichment won't fire. The real payload is one hop away.

**Counter:** DLL load chains. If `legit.dll` loads `payload.dll` and `payload.dll` IS a masquerading match, you still catch it. And `legit.dll` loading a DLL from its own directory (not System32) with no import dependency is itself suspicious.

### Bypass 4: Avoid the image-load event entirely
- **Reflective DLL loading**: the PE is loaded manually, no image-load callback fires.
- **Module stomping**: overwrite an already-loaded DLL's `.text`, no new load event.
- **Shellcode-only**: no DLL at all.

**Counter:** memory protections. Reflective loading → unbacked executable memory. Module stomping → modified image pages. Shellcode → ETW-TI ALLOCVM + PROTECTVM + unbacked call stacks. These are different detection surfaces; they don't render the masquerading enrichment useless — they just move the fight to a different layer.

---

## If Interviewer 3 asks: "Design another sensor-side enrichment like this one."

Have 2–3 ideas ready. The best ones share the pattern: "the sensor can answer this at event time with a small cached data structure."

### Idea 1: "Process image modified after section creation" (herpaderping)
- **Cache:** nothing needed — check the file's last-write timestamp at process creation.
- **Enrichment field:** `process.Ext.image_modified_after_section_created: true`
- **Set when:** the file on disk has a different hash or modification time than when the section was created.
- **Catches:** herpaderping (overwrite after section), and any post-creation tampering.
- **Cost:** stat the file (syscall) in the process callback. Cache the result. One extra disk access per process creation.

### Idea 2: "Process image deleted at creation" (ghosting)
- **Enrichment field:** `process.Ext.image_deleted_at_creation: true`
- **Set when:** the file object backing the image section has `DeletePending = TRUE` or the file no longer exists on disk.
- **Catches:** process ghosting specifically.
- **Cost:** check the file object's delete-pending flag (already available in the callback) or stat the path. Cheap.

### Idea 3: "Signed binary running from unusual path"
- **Cache:** for each well-known signed binary, record its expected install directory (or directories).
- **Enrichment field:** `process.Ext.unusual_install_path: true`
- **Set when:** the process is signed (trusted) but running from a path that doesn't match its known install location (e.g., `svchost.exe` from `%TEMP%`, `winword.exe` from `Downloads`).
- **Catches:** renamed LOLBins and legitimate binaries used as sideload hosts.
- **Cost:** the name→expected-path cache is small (hundreds of entries, built from a manifest). String prefix match. Microseconds.

---

## If Interviewer 3 asks: "What does the sensor need to cache, and what does it cost?"

The masquerading enrichment needs three caches:

| Cache | Size | Build/refresh | Cost per lookup |
|---|---|---|---|
| System DLL name inventory | ~5,000 names × ~30 bytes = ~150 KB | Startup + refresh on Windows Update (USN journal watch) | O(1) hash lookup |
| Signature verification results | Varies; per unique file ID | Cache on first load, invalidate on file change (USN) | O(1) hash lookup (hit); signature verification (miss) |
| Prevalence data (optional) | Backend-fed, small TTL | Periodic push from SIEM | O(1) hash lookup |

**Memory budget:** a few MB total. Trivial on modern endpoints.

**Performance budget:** the image-load callback is inline — it blocks the thread doing the load until it returns. Target: low single-digit microseconds for the common case.
- Fast path: DLL name not in inventory → exit (~1 µs).
- Medium path: in inventory, signature cached as Microsoft → exit (~1 µs).
- Slow path: in inventory, uncached signature → verify (~hundreds of µs to ms). This is rare (first load of a DLL on a fresh boot).

**CPU budget:** image loads are frequent (hundreds per process start for complex apps). The fast path must be very fast. The slow path is amortized by caching.

---

## The lesson to repeat back in the interview

Interviewer 3's post is a perfect example of the vendor protections philosophy. The key takeaways to name:

1. **Move complexity from rules into the sensor.** The sensor enriches events at collection time; rules become simpler, faster, and easier to maintain.
2. **Behavior over tooling.** Don't detect "mscoree.dll sideloaded by vb7to8.exe" — detect "unsigned DLL with a system DLL name." The latter survives tooling changes.
3. **Precision through enrichment.** A single enrichment field is worth more than a dozen rule conditions, because it's computed once with full context and reused everywhere.
4. **The rule lifecycle in practice:** research finding → sensor enrichment → 1-line rule in diagnostic → FP tuning → production prevention → publication.
5. **Publishing is not a weakness.** Robust behaviour rules hold up even when public. The community reviews them, and transparency pushes attackers to more expensive techniques.

If you can walk through the post, explain the enrichment design, list the bypasses and counters, and articulate these five lessons, you've nailed the Interviewer 3 (detection engineering) part of the interview.
