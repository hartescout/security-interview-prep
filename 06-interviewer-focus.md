# 06 — Interviewer Focus

What I could find publicly as of 2026-11-16. It's thin for some people, so confirm on LinkedIn and the vendor's research team author pages.

## Interview 1: internals, RE, tradecraft

**Interviewer 1 (Windows EDR sensor engineer)**: Senior Security Research Engineer at the vendor since 2022. Previously about 10 years of software-security R&D at NTT. Founder of CTF for GIRLS, Black Hat review board, Black Hat speaker (USA 2019, Asia 2020/21).
- Per their public profile, she **develops Windows EDR features inside the EDR sensor**. So expect *sensor-builder* questions, not just attacker trivia. For example:
  - Which kernel callback or ETW provider would you use to see X?
  - What's the cost of collecting it?
  - How do you collect a call stack, and how would an attacker spoof it?
- Re-drill: 01 §12–13 (callbacks, ETW-TI), 01 §3 (memory), 04 §3 (call stacks), 03 §2 (evasions that target sensors).
- Look up her Black Hat / CODE BLUE talk titles before the interview and skim the abstracts.

**Interviewer 2 (offensive/kernel specialist)**: listed as Sophos Labs Offensive Security (Vancouver) in older conference records, with a 2018 Shakacon talk on WebAssembly VM internals. This matches "a known GEF/kernel-tooling contributor" (author of GEF, Windows kernel/driver tooling, blahcat.github.io), but **that identity is still my inference**.
- Expect: debugger internals, driver and IOCTL reversing (01 §15), exploitation-adjacent questions (arbitrary R/W primitives, BYOVD, HVCI limits), and "how would you build a tool to observe X".
- Have one story ready about a tool or debugger script you've written.

## Interview 2: building protections

**Interviewer 3 (detection engineering)**: Senior Security Research Engineer, **Detection Engineering**, the vendor's research team.
- Recent post (2026-08-28): **"From 88 lines to 1: Detecting DLL hijacking with an EDR sensor"**. **Read it in full.** Key points:
  - **Campaign**: a ClickFix lure → PowerShell drops the signed MS binary `vb7to8.exe` + a malicious `mscoree.dll` (a .NET NativeAOT DLL that mirrors about 231 real exports) → sideload → process hollowing of the Remus infostealer into `ServiceModelReg.exe` (`CREATE_SUSPENDED`). The campaign also ships a BYOVD driver to disable EDRs, including the endpoint sensor.
  - **Before the sensor v9.5**: an ~88-line rule with ~2,600 named abusable DLLs, 10 excluded system paths, a 6-branch signature condition, and `dll.Ext.relative_file_creation_time <= 900`.
  - **9.5+**: the sensor enriches loads with **`dll.Ext.defense_evasions : "DLL Hijack: Masquerading"`**. That value is set when the DLL is **not Microsoft-signed** and its **name matches a cached inventory of Windows system DLLs**. The rule becomes:
    ```eql
    library where host.os.type == "windows" and event.action == "load" and
      dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
    ```
  - **The lesson to repeat back**: move complexity from rule content into **sensor-side enrichment**. Then new abusable DLLs need no rule change, the rule is cheaper to evaluate, and its maintenance cost drops.
  - **FP guidance**: unsigned is suspicious but not proof. Path context matters (installers use AppData/ProgramData). Drop-to-load timing is supporting evidence only. Scope exclusions narrowly (publisher + path + loading process), and check local prevalence.
  - **ATT&CK**: T1574.001 (DLL hijacking), T1036 (Masquerading).
- Likely follow-ups you should be ready for:
  1. *"Bypass the masquerading enrichment."* Ways to do it:
     - Hijack a DLL name **not** in the system inventory (an app-specific DLL).
     - Use a **signed but vulnerable** third-party DLL.
     - Proxy-load through a legitimately signed DLL that loads yours.
     - Avoid the load event entirely: reflective loading or module stomping.

     Counters: prevalence of the (host process, DLL name, path) tuple; signed-binary-from-user-writable-path rules; memory protections.
  2. *"Design another sensor-side enrichment like this."* Ideas:
     - "image modified after section creation" (herpaderping)
     - "process image deleted at creation" (ghosting)
     - "signed binary running from an unusual path relative to its known install location"
     - "unbacked call stack origin" (already exists as call stack fields)
  3. *"What does the sensor need to cache, and what does it cost?"* The DLL inventory (build it at startup, refresh on OS updates), the signature verification cost (cache per file ID + USN/hash), and memory footprint.
  4. *"The campaign kills the EDR with a driver. What protects the sensor?"* See 04 §7 (anti-tamper, BYOVD) and 03 §2.

**Interviewer 4 (reverse engineering)**: security software engineer, researcher and reverse engineer, Madrid (per his X profile, @interviewer4). no published vendor work found. "Software engineer" in his title suggests he may probe **implementation**:
- How would you build the enrichment above in the endpoint (C/C++, kernel vs user mode, data structures, caching)?
- What's the performance budget per image-load event?
- How do you test it?

Be ready to reason about engineering trade-offs, not just detection logic.

## Two narratives to have ready

1. **The life of a protection**: research finding → telemetry gap → sensor enrichment or new event → behaviour rule (diagnostic) → FP tuning on telemetry → production prevention → publication. Interviewer 3's post is a perfect example of this; cite it.
2. **One technique end to end**: pick DLL side-loading or process hollowing (both appear in that campaign). Walk through attacker mechanism → Windows internals → telemetry → rule → bypass → counter.

## Sources
- [Interviewer 3 (detection engineering) author page] (reference removed)
- [From 88 lines to 1: Detecting DLL hijacking with the EDR sensor] (reference removed)
- Interviewer 1 (Windows EDR sensor engineer), the vendor's Women in Tech profile (link removed), [Black Hat USA 2019 speaker page](https://www.blackhat.com/us-19/speakers/Interviewer 1-Interviewer 1.html), Nullcon (link removed)
- Interviewer 2 (offensive/kernel specialist) on InfoConDB (link removed)
- [Interviewer 4 (reverse engineering) on X](https://x.com/interviewer4)

---

## 2024–2025 shifts worth mentioning

- **Windows 11 defaults**: Memory Integrity (HVCI) and VBS are on by default on capable machines; **LSA protection is on by default** (22H2+, UEFI-locked). So "dump lsass" is increasingly a non-issue — say it.
- **Smart App Control**: cloud-reputation gate for unsigned binaries; a real additional hurdle for initial access (and why signed, proxied execution is more attractive).
- **Post-CrowdStrike (July 2024)**: Microsoft's push to move security products **out of the kernel** (VBS enclaves, user-mode services) and **Rust in the Windows kernel** (new NTFS/GDI). Feed this into "where is EDR going" and "how do you defend against BYOVD".
- **BYOVD is getting harder**: the Microsoft vulnerable-driver **blocklist is on by default** (Win11 22H2+ and with HVCI), and attestation signing keeps tightening — so old vulnerable drivers are a shrinking, watched resource. Data-only attacks (zeroing callback arrays) remain, which is why integrity-checking the callback arrays and heartbeats still matter.
- **EDR arms race recap** to drop into any answer: user-mode hooks → direct syscalls → kernel call stacks → call-stack spoofing → CET shadow stacks + sleep-obfuscation detection. Each step is a response to the last; the sensor's call-stack work sits in the middle of it.
