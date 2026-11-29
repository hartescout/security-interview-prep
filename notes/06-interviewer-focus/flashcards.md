# Flashcards: 06 Interviewer focus
# Format: Question ||| Answer   (public info as of 2026-11-16; confirm on LinkedIn/Security Labs pages)

## People
Interviewer 1 (Windows EDR sensor engineer): role and focus? ||| Senior Security Research Engineer at the vendor since 2022; develops Windows EDR features in the EDR sensor; ~10 years at NTT before; founded CTF for GIRLS; Black Hat review board.
What to expect from Interviewer 1? ||| Sensor-builder questions: callback/ETW choice, collection cost, call stacks and their spoofing.
Interviewer 2 (offensive/kernel specialist): what is known? ||| Listed at Sophos Labs Offensive Security (Vancouver) in older records; 2018 Shakacon talk on WebAssembly VM. Likely "a known GEF/kernel-tooling contributor" (GEF, Windows kernel tooling), unconfirmed.
What to expect from Interviewer 2? ||| Debugger internals, driver/IOCTL reversing, arbitrary R/W primitives, BYOVD, HVCI limits, "how would you build a tool to observe X".
Interviewer 3 (detection engineering): role? ||| Senior Security Research Engineer, Detection Engineering, the vendor's research team.
Interviewer 4 (reverse engineering): what is known? ||| Security software engineer, researcher and reverse engineer in Madrid (X: @interviewer4). No vendor publications found. Expect implementation questions.

## Interviewer 3's DLL hijacking post (2026-08-28)
Title of Interviewer 3's post? ||| "From 88 lines to 1: Detecting DLL hijacking with an EDR sensor".
Campaign chain in the post? ||| ClickFix lure → PowerShell drops `vb7to8.exe` + malicious `mscoree.dll` (.NET 7 NativeAOT, ~231 mirrored exports) → sideload → hollowing of Remus infostealer into `ServiceModelReg.exe` (`CREATE_SUSPENDED`) → BYOVD driver to disable EDR.
What did the old rule contain? ||| ~88 lines: ~2,600 named DLLs, 10 excluded system paths, a 6-branch signature condition, and `dll.Ext.relative_file_creation_time <= 900`.
What is the sensor v9.5 enrichment? ||| `dll.Ext.defense_evasions : "DLL Hijack: Masquerading"`, set when the DLL is not Microsoft-signed and its name matches a cached inventory of Windows system DLLs.
What does the new rule look like? ||| `library where host.os.type == "windows" and event.action == "load" and dll.Ext.defense_evasions : "DLL Hijack: Masquerading"`.
Main lesson of the post? ||| Move complexity from rule content to sensor-side enrichment: new abusable DLLs need no rule change, evaluation is cheaper, maintenance drops.
FP guidance from the post? ||| Unsigned is suspicious, not proof; path context matters (installers use AppData/ProgramData); drop-to-load timing is supporting evidence; narrow exclusions (publisher+path+process); check local prevalence.
ATT&CK mapping for the post? ||| T1574.001 (DLL hijacking), T1036 (Masquerading).
Four likely follow-up questions? ||| Bypass the enrichment; design another sensor-side enrichment; cost of the cache; how the sensor resists the BYOVD driver.
How could an attacker bypass the masquerading enrichment? ||| Hijack a DLL name not in the system inventory; use a signed vulnerable third-party DLL; proxy through a legit signed DLL; avoid the load event (reflective loading, module stomping).
Counters to those bypasses? ||| Prevalence of (host process, DLL name, path); signed-binary-from-user-writable-path rules; memory protections.
Other sensor-side enrichment ideas? ||| Image modified after section creation (herpaderping); process image deleted at creation (ghosting); signed binary running from an unusual path vs known install location; unbacked call-stack origin.
What does the sensor cache cost? ||| DLL inventory (build at startup, refresh on OS updates), signature verification (cache per file ID + USN/hash), memory footprint.

## Narratives
Life of a protection narrative? ||| Research finding → telemetry gap → sensor enrichment or event → behaviour rule (diagnostic) → FP tuning → production prevention → publication.
Which technique to prepare end to end? ||| DLL side-loading or process hollowing: mechanism → internals → telemetry → rule → bypass → counter.

## Current events
What Windows 11 security is now default-on? ||| Memory Integrity (HVCI) and VBS on capable machines; LSA protection on by default (22H2+, UEFI-locked).
What is Smart App Control? ||| A cloud-reputation gate for unsigned binaries — an extra initial-access hurdle that pushes attackers toward signed/proxied execution.
What shifted after CrowdStrike (July 2024)? ||| Microsoft's push to move security products out of the kernel (VBS enclaves, user-mode services) and Rust in the Windows kernel.
Why is BYOVD getting harder, and what remains? ||| The vulnerable-driver blocklist is on by default and attestation signing tightened. Data-only attacks (zeroing callbacks) remain, so integrity checks + heartbeats still matter.
Recite the EDR arms race. ||| Hooks → direct syscalls → kernel call stacks → call-stack spoofing → CET shadow stacks + sleep-obfuscation detection. the sensor's call-stack work is the middle step.
