/*
 * Lab 1 - PEB walk + export parsing + ROR13 API hashing.
 * Benign: resolves VirtualAlloc and WriteConsoleA by hash and prints a message.
 * Deliberately avoids <windows.h> so you must recognise raw offsets in Ghidra.
 *
 * Build (macOS): x86_64-w64-mingw32-gcc -O2 -s -o lab1.exe lab1_api_hash.c
 */
typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;

#define H_VIRTUALALLOC  0x91AFCA54u
#define H_WRITECONSOLEA 0x88D2F963u
#define H_GETSTDHANDLE  0x7487D823u

typedef void *(__attribute__((ms_abi)) *VirtualAlloc_t)(void *, u64, u32, u32);
typedef int   (__attribute__((ms_abi)) *WriteConsoleA_t)(void *, const void *, u32, u32 *, void *);
typedef void *(__attribute__((ms_abi)) *GetStdHandle_t)(u32);

static u8 *get_peb(void) {
    u8 *peb;
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    return peb;
}

static u32 ror13_hash(const char *s) {
    u32 h = 0;
    while (*s) {
        h = (h >> 13) | (h << 19);
        h += (u8)*s++;
    }
    return h;
}

/* Walk every loaded module's export table looking for a name with the given hash. */
static void *resolve(u32 want) {
    u8 *ldr  = *(u8 **)(get_peb() + 0x18);          /* PEB->Ldr                       */
    u8 *head = ldr + 0x10;                           /* &Ldr->InLoadOrderModuleList    */
    for (u8 *e = *(u8 **)head; e != head; e = *(u8 **)e) {
        u8 *base = *(u8 **)(e + 0x30);               /* LDR_DATA_TABLE_ENTRY.DllBase   */
        if (!base) continue;
        u32 nt     = *(u32 *)(base + 0x3C);          /* e_lfanew                       */
        u32 expRva = *(u32 *)(base + nt + 0x88);     /* DataDirectory[0].VirtualAddress*/
        if (!expRva) continue;
        u8  *exp   = base + expRva;
        u32  n     = *(u32 *)(exp + 0x18);           /* NumberOfNames                  */
        u32 *funcs = (u32 *)(base + *(u32 *)(exp + 0x1C));
        u32 *names = (u32 *)(base + *(u32 *)(exp + 0x20));
        u16 *ords  = (u16 *)(base + *(u32 *)(exp + 0x24));
        for (u32 i = 0; i < n; i++)
            if (ror13_hash((const char *)(base + names[i])) == want)
                return base + funcs[ords[i]];        /* NB: ignores forwarders - why is that a bug? */
    }
    return 0;
}

int main(void) {
    VirtualAlloc_t  pVA = (VirtualAlloc_t)resolve(H_VIRTUALALLOC);
    WriteConsoleA_t pWC = (WriteConsoleA_t)resolve(H_WRITECONSOLEA);
    GetStdHandle_t  pGS = (GetStdHandle_t)resolve(H_GETSTDHANDLE);
    if (!pVA || !pWC || !pGS) return 1;

    char *buf = (char *)pVA(0, 0x1000, 0x3000 /*MEM_COMMIT|RESERVE*/, 0x04 /*PAGE_READWRITE*/);
    const char msg[] = "resolved by hash\n";
    for (u32 i = 0; i < sizeof msg; i++) buf[i] = msg[i];
    u32 written;
    pWC(pGS((u32)-11 /*STD_OUTPUT_HANDLE*/), buf, sizeof msg - 1, &written, 0);
    return 0;
}
