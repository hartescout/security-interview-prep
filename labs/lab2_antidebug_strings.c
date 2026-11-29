/*
 * Lab 2 - anti-debug checks + XOR-encrypted stack strings + a TLS callback.
 * Benign: prints which checks fired. Your job in Ghidra: find every check,
 * name it, and recover the decrypted strings WITHOUT running the binary.
 *
 * Build (macOS): x86_64-w64-mingw32-gcc -O2 -s -o lab2.exe lab2_antidebug_strings.c
 */
#include <windows.h>
#include <stdio.h>
#include <intrin.h>

static volatile int g_tls_hit = 0;

/* TLS callback: runs before main. */
static void NTAPI tls_cb(PVOID h, DWORD reason, PVOID r) {
    (void)h; (void)r;
    if (reason == DLL_PROCESS_ATTACH) g_tls_hit = 1;
}
#ifdef _MSC_VER
#pragma section(".CRT$XLB", read)
__declspec(allocate(".CRT$XLB")) PIMAGE_TLS_CALLBACK p_tls = tls_cb;
#else
PIMAGE_TLS_CALLBACK p_tls __attribute__((section(".CRT$XLB"), used)) = tls_cb;
#endif

static void xor_dec(char *s, int n, unsigned char k) {
    for (int i = 0; i < n; i++) { s[i] ^= k; k = (unsigned char)(k * 7 + 3); }   /* rolling key */
}

typedef LONG (NTAPI *NtQIP_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);

int main(void) {
    int score = 0;
    unsigned char *peb = (unsigned char *)__readgsqword(0x60);

    if (peb[0x2]) score |= 1;                                   /* PEB.BeingDebugged   */
    if (*(DWORD *)(peb + 0xBC) & 0x70) score |= 2;              /* PEB.NtGlobalFlag    */

    NtQIP_t q = (NtQIP_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    DWORD_PTR port = 0;
    if (q && q(GetCurrentProcess(), 7 /*ProcessDebugPort*/, &port, sizeof port, NULL) == 0 && port)
        score |= 4;

    unsigned long long t0 = __rdtsc();
    for (volatile int i = 0; i < 1000; i++) {}
    if (__rdtsc() - t0 > 10000000ULL) score |= 8;               /* timing check        */

    /* Encrypted stack string. EXERCISE: recover the plaintext statically
       (hint: reimplement xor_dec in a Ghidra Python script or by hand). */
    char s[] = { 0x32, 0x0C, 0x3C, 0x35, 0xEA, 0xE4, 0xAD, 0x35, 0x5F, 0x00 };
    xor_dec(s, 9, 0x5A);

    printf("tls=%d score=%d msg=%s\n", g_tls_hit, score, s);
    return 0;
}
