# Labs: build on macOS, reverse in Ghidra

All samples are benign. You don't need Windows: you compile PE files with the mingw cross-compiler and analyse them statically.

## Setup
```sh
brew install mingw-w64 yara
brew install --cask temurin@21 ghidra
cd labs
x86_64-w64-mingw32-gcc -O2 -s -o lab1.exe lab1_api_hash.c
x86_64-w64-mingw32-gcc -O2 -s -o lab2.exe lab2_antidebug_strings.c
```
`-s` strips symbols so it feels like a real sample. For an answer key, build a second copy without `-s` and look at that.

---

## Lab 1: PEB walk and API hashing (about 45 minutes)
Open `lab1.exe` in Ghidra **without reading the source first**.

1. Look at Imports. Notice that VirtualAlloc and WriteConsoleA are **missing**. Why?
2. Find the `gs:[0x60]` read. Follow the offsets `+0x18 → +0x10 → +0x30` and name them: `PEB->Ldr`, `InLoadOrderModuleList`, `DllBase`.
3. Find the export-directory parse: `+0x3C` gives e_lfanew, `+0x88` the export RVA, then `+0x18/+0x1C/+0x20/+0x24`. Apply `IMAGE_EXPORT_DIRECTORY` as a type.
4. Find the hash loop. Is it `ror 0xD` or `rol 0x13`? Explain why these are the same.
5. Find the hash constants passed to (or compared in) the resolver. Look them up:
   `python3 hashdb.py --lookup 0x91AFCA54 0x88D2F963 0x7487D823`
6. **Interview talk-through**: what would the EDR sensor see when this runs? (Hint: no IAT entries, but kernel call stacks for the VirtualAlloc would still show `lab1.exe|kernelbase|ntdll`, which is image-backed. Why is that a weaker signal than shellcode doing the same thing?)
7. Bonus: the resolver ignores **forwarded exports**. Which kernel32 exports would it resolve to garbage, and why?

## Lab 2: anti-debug, TLS callbacks, encrypted strings (about 45 minutes)
1. Find the TLS callback (it's in the TLS directory in the PE headers). What does it run before?
2. Name each anti-debug check: `PEB+0x2`, `PEB+0xBC & 0x70`, NtQueryInformationProcess class 7, and the `rdtsc` delta.
3. Find the stack string and the rolling-XOR routine. Recover the plaintext **statically**, either by hand, with a 5-line Python script, or with Ghidra's Emulator.
4. Write down how you'd neutralise each check if you were debugging it on Windows.

## Lab 3: write and validate a YARA rule (about 30 minutes)
1. Copy the `Lab_ROR13_API_Resolver` rule from `../04-building-protections.md` §6 into `lab1.yar`.
2. `yara -s lab1.yar lab1.exe`. Does it match? If not, look at the actual bytes in Ghidra and fix the rule. gcc and clang may encode the rotate, or the `gs:` load, differently.
3. Rebuild with `-O0` and `-Os`. Does the rule still match? Make it robust to all three builds without matching `lab2.exe`.
4. Discussion: this rule needs `uint16(0) == 0x5A4D`. What changes for a **memory** scan of injected shellcode?

## Optional: real-world practice
- Download benign Windows binaries (Sysinternals tools) and practise import/export triage.
- If you analyse real malware (MalwareBazaar), do it in a disposable VM, keep samples zipped with a password, and never extract them into a synced folder. On macOS a Windows PE won't run, but use the precautions anyway.
