# Security Interview Cram Kit

Two interviews:

1. **Windows internals, reverse engineering, tradecraft.** Interviewers: Interviewer 1 (Windows EDR sensor engineer) and Interviewer 2 (offensive/kernel specialist) (the vendor's research team side).
2. **Building protections.** Detection and prevention engineering, in the style of the EDR sensor. Interviewers: Interviewer 4 (reverse engineering) and Interviewer 3 (detection engineering).

## Files

| # | File | Use it for |
|---|------|-----------|
| 01 | [01-windows-internals.md](01-windows-internals.md) | Processes, memory, syscalls, objects, security, kernel callbacks, ETW, PE format, WinDbg, debugger internals, WFP/minifilters/ALPC |
| 02 | [02-reverse-engineering.md](02-reverse-engineering.md) | x64 ABI, recognising compiled constructs, obfuscation, anti-analysis, a Ghidra workflow |
| 03 | [03-tradecraft.md](03-tradecraft.md) | Offensive techniques, each paired with the telemetry that catches it; authentication (Kerberos/NTLM/DPAPI), privilege escalation |
| 04 | [04-building-protections.md](04-building-protections.md) | the EDR sensor architecture, EQL behaviour rules, call stacks, memory and YARA, design trade-offs, ES|QL/KQL |
| 05 | [05-mock-interview-qa.md](05-mock-interview-qa.md) | Questions to drill out loud, with model answers |
| 06 | [06-interviewer-focus.md](06-interviewer-focus.md) | **What each interviewer works on**, plus Interviewer 3 (detection engineering)'s DLL-hijacking post, and 2024–2025 shifts to mention. Read it first |
| 07 | [07-malware-reversing-cheatsheet.md](07-malware-reversing-cheatsheet.md) | Malware RE field guide: API clusters, spotting XOR/RC4/AES and their keys, sideloading, loaders, Ghidra scripts, attribution |
| 08 | [08-internals-one-pager.md](08-internals-one-pager.md) | **The 20 internals answers to say out loud**, plus numbers to know cold. Night-before and hour-before review |
| 09 | [09-arms-race-one-pager.md](09-arms-race-one-pager.md) | **The EDR evasion arms race as a 12-move chain** (hooks → syscalls → stacks → sleep → tampering). Night-before review |
| 10 | [10-kerberos-one-pager.md](10-kerberos-one-pager.md) | **Kerberos/AD auth: ticket flow, attacks, and the events that catch them**, plus NTLM fallback and DPAPI. Night-before review |
| 09 | [09-internals-lessons.md](09-internals-lessons.md) | **Plain-language lessons 1–9** (process start, memory, callbacks/ETW, syscalls and call stacks, DLL sideloading, PPL/VBS, drivers/BYOVD, APCs, an end-to-end campaign), each with a quiz and in-depth answers |
| Tue | [tuesday-must-know.md](tuesday-must-know.md) | **Interview 1 day-of sheet** (Tue 24 Nov, 4:00 pm): the 8 core answers, per-interviewer angles, blank-out scripts, timetable |
| Wed | [wednesday-must-know.md](wednesday-must-know.md) | **Interview 2 day-of sheet** (Wed 25 Nov, 8:00 am): 6 core answers as skeletons, design template, Interviewer 3 and Interviewer 4 angles, timetable |
| Wed | [wednesday-cheat-sheet.md](wednesday-cheat-sheet.md) | **Interview 2 quick reference**: the sensor architecture, fields, EQL syntax, rule types, Interviewer 3's post, design notes by technique, trade-offs |
| labs | [labs/](labs/README.md) | Small Windows PE samples you build on macOS and reverse in Ghidra |

## 3-day plan

**Day 1: internals and RE**
- Morning: 01 §1–7 (processes, loader, **memory in depth**, mitigations, syscalls, objects, security).
- Afternoon: 01 §8–17 (**registry**, NTFS, services, APCs, callbacks, ETW, PE, drivers, memory forensics, WinDbg). Then 02 in full.
- Evening: labs 1 and 2 in Ghidra. Explain each one out loud as if you were in the interview.

**Day 2: tradecraft and protections**
- Morning: 03 in full. For every technique, say what telemetry catches it.
- Afternoon: 04 in full. Write 3 EQL rules of your own from memory.
- Evening: lab 3 (write a YARA rule for lab 1).

**Day 3: drill**
- Go through 05 out loud with a timer: about 2 minutes per answer.
- Run through the design-question template in 04 §9 twice, once for "LSASS dumping" and once for "a novel injection technique".
- Say each item in 08 out loud. Re-read the 01 section for any you stumbled on.
- Recite the arms race in 09 top to bottom, then the Kerberos flow in 10. These are the two "say it as one story" drills.
- Read 06 and Interviewer 3 (detection engineering)'s DLL-hijacking post. Practise the "bypass the masquerading enrichment" follow-up.

## Read their public work beforehand

Spend 30–60 minutes on the **vendor's research blog** and the
**the vendor's protections-artifacts repo** (behaviour rules, YARA rules). Interviewers tend to ask
about their own areas, so search the blog for each interviewer's name and skim their recent posts.
Interviewer 2 (offensive/kernel specialist) is, as far as I know, "a known GEF/kernel-tooling contributor": author of GEF (a GDB extension) and of Windows
kernel and driver tooling (blog at blahcat.github.io). If that's right, expect debugger, driver/IRP and
kernel questions. Check this yourself; don't rely on my recollection.

## How to answer in the interview

- **Mechanism → artifact → detection → bypass → counter-detection.** This works for almost any tradecraft question.
- Say what you don't know. Then reason from first principles: "I'd expect X, because Y. I'd check in WinDbg with Z."
- Name the exact APIs, structures and fields. Precise detail is what sets a strong answer apart.
