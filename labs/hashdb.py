#!/usr/bin/env python3
"""ROR13 API-hash lookup helper for lab 1 / lab 3.

  python3 hashdb.py VirtualAlloc LoadLibraryA      # name -> hash
  python3 hashdb.py --lookup 0x91AFCA54            # hash -> name (built-in list)
  python3 hashdb.py --dll path/to/kernel32.dll --lookup 0x91AFCA54   # use a real DLL's exports (needs `pip install pefile`)
"""
import sys

COMMON = """VirtualAlloc VirtualAllocEx VirtualProtect VirtualProtectEx VirtualFree WriteProcessMemory ReadProcessMemory
CreateRemoteThread CreateThread OpenProcess LoadLibraryA LoadLibraryW GetProcAddress GetModuleHandleA ExitProcess
GetStdHandle WriteConsoleA WriteFile CreateFileA Sleep WinExec CreateProcessA QueueUserAPC ResumeThread
SetThreadContext GetThreadContext NtAllocateVirtualMemory NtProtectVirtualMemory NtWriteVirtualMemory
NtCreateThreadEx NtQueueApcThread NtMapViewOfSection NtCreateSection InternetOpenA InternetConnectA
HttpOpenRequestA HttpSendRequestA""".split()


def ror13(name: str) -> int:
    h = 0
    for c in name.encode():
        h = ((h >> 13) | (h << 19)) & 0xFFFFFFFF
        h = (h + c) & 0xFFFFFFFF
    return h


def exports(dll_path):
    import pefile  # optional dependency
    pe = pefile.PE(dll_path, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    return [e.name.decode() for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name]


def main(argv):
    names = COMMON
    if "--dll" in argv:
        i = argv.index("--dll")
        names = exports(argv[i + 1])
        del argv[i:i + 2]
    if "--lookup" in argv:
        table = {ror13(n): n for n in names}
        for h in argv[argv.index("--lookup") + 1:]:
            v = int(h, 16)
            print(f"{v:#010x} -> {table.get(v, '?')}")
        return
    for n in argv or names:
        h = ror13(n)
        print(f"{n:28s} {h:#010x}   yara LE: {{ {' '.join(f'{b:02X}' for b in h.to_bytes(4, 'little'))} }}")


if __name__ == "__main__":
    main(sys.argv[1:])
