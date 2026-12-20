/*
 * PCIHDR.EXE wynik
 *
 * Tylko odczyt: zrzut pełnej przestrzeni konfiguracyjnej PCI (256 bajtów) wszystkich urządzeń
 * i funkcji na szynach 0-2 (mechanizm 1, porty 0xCF8/0xCFC, jak AGPINFO). Diagnoza do docs/33:
 * latency timer karty i mostków, rejestry AGP chipsetu. Niczego nie zapisuje do urządzeń.
 * Format: wiersz "bb:dd.f id VVVVDDDD", potem 16 wierszy po 16 bajtów.
 * Kod wyjścia: 0 zapisano, 2 błąd argumentów, 4 błąd zapisu.
 */
#include "bench.h"

static DWORD cfg_rd(DWORD bus, DWORD dev, DWORD fn, DWORD reg)
{
    DWORD v, a = 0x80000000u | bus << 16 | dev << 11 | fn << 8 | (reg & 0xFC);
    __asm__ volatile("outl %0, %w1" : : "a"(a), "Nd"(0xCF8));
    __asm__ volatile("inl %w1, %0" : "=a"(v) : "Nd"(0xCFC));
    return v;
}

static char *hex(char *o, DWORD v, int n)
{
    while (n--)
        *o++ = "0123456789abcdef"[(v >> (n * 4)) & 15];
    return o;
}

void WinMainCRTStartup(void)
{
    char *p = bench_args(), *dst, line[128], *o;
    DWORD bus, dev, fn, nfn, id, r, i, w, d[64];
    HANDLE out;

    dst = next_arg(&p);
    if (!dst)
        ExitProcess(2);
    out = CreateFileA(dst, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (out == INVALID_HANDLE_VALUE)
        ExitProcess(4);
    for (bus = 0; bus < 3; bus++)
        for (dev = 0; dev < 32; dev++) {
            nfn = 1;
            for (fn = 0; fn < nfn; fn++) {
                id = cfg_rd(bus, dev, fn, 0);
                if (id == 0xFFFFFFFFu || id == 0)
                    continue;
                for (i = 0; i < 64; i++)
                    d[i] = cfg_rd(bus, dev, fn, i * 4);
                if (fn == 0 && (d[3] >> 16) & 0x80)
                    nfn = 8;
                o = line;
                o = hex(o, bus, 2);
                *o++ = ':';
                o = hex(o, dev, 2);
                *o++ = '.';
                o = hex(o, fn, 1);
                *o++ = ' ';
                o = hex(o, id & 0xFFFF, 4);
                *o++ = ':';
                o = hex(o, id >> 16, 4);
                *o++ = '\r';
                *o++ = '\n';
                WriteFile(out, line, (DWORD)(o - line), &w, NULL);
                for (r = 0; r < 16; r++) {
                    o = line;
                    *o++ = ' ';
                    o = hex(o, r * 16, 2);
                    *o++ = ':';
                    for (i = 0; i < 16; i++) {
                        *o++ = ' ';
                        o = hex(o, (d[r * 4 + i / 4] >> ((i & 3) * 8)) & 0xFF, 2);
                    }
                    *o++ = '\r';
                    *o++ = '\n';
                    WriteFile(out, line, (DWORD)(o - line), &w, NULL);
                }
            }
        }
    CloseHandle(out);
    ExitProcess(0);
}
