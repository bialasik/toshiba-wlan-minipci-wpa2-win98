/*
 * PCIW.EXE wynik szyna urządzenie funkcja rejestr wartość   (liczby szesnastkowo)
 *
 * Zapis jednego bajtu przestrzeni konfiguracyjnej PCI (mechanizm 1, dostęp bajtowy przez
 * 0xCFC + (rejestr & 3)) i odczyt kontrolny. Diagnoza do docs/33: cache line size i latency
 * timer karty na czas pomiaru, potem przywrócenie tym samym programem. Dopisuje do pliku
 * wynik wiersz "bb:dd.f reg: przed -> zapis -> po". Kod wyjścia: 0 zapisano i odczyt zgodny,
 * 1 odczyt niezgodny, 2 błąd argumentów, 3 brak urządzenia, 4 błąd pliku.
 */
#include "bench.h"

static void cfg_addr(DWORD bus, DWORD dev, DWORD fn, DWORD reg)
{
    DWORD a = 0x80000000u | bus << 16 | dev << 11 | fn << 8 | (reg & 0xFC);
    __asm__ volatile("outl %0, %w1" : : "a"(a), "Nd"(0xCF8));
}

static BYTE cfg_rd8(DWORD bus, DWORD dev, DWORD fn, DWORD reg)
{
    BYTE v;
    cfg_addr(bus, dev, fn, reg);
    __asm__ volatile("inb %w1, %0" : "=a"(v) : "Nd"((WORD)(0xCFC + (reg & 3))));
    return v;
}

static void cfg_wr8(DWORD bus, DWORD dev, DWORD fn, DWORD reg, BYTE v)
{
    cfg_addr(bus, dev, fn, reg);
    __asm__ volatile("outb %0, %w1" : : "a"(v), "Nd"((WORD)(0xCFC + (reg & 3))));
}

static int hexarg(char **p, DWORD *v)
{
    char *a = next_arg(p);
    DWORD x = 0;
    if (!a || !*a)
        return 0;
    for (; *a; a++) {
        int d = *a >= '0' && *a <= '9' ? *a - '0' : (*a | 32) >= 'a' && (*a | 32) <= 'f' ? (*a | 32) - 'a' + 10 : -1;
        if (d < 0)
            return 0;
        x = x * 16 + (DWORD)d;
    }
    *v = x;
    return 1;
}

void WinMainCRTStartup(void)
{
    char *p = bench_args(), *dst, line[96];
    DWORD bus, dev, fn, reg, val, id, w;
    BYTE before, after;
    HANDLE out;

    dst = next_arg(&p);
    if (!dst || !hexarg(&p, &bus) || !hexarg(&p, &dev) || !hexarg(&p, &fn) || !hexarg(&p, &reg)
        || !hexarg(&p, &val) || bus > 255 || dev > 31 || fn > 7 || reg > 255 || val > 255)
        ExitProcess(2);
    cfg_addr(bus, dev, fn, 0);
    __asm__ volatile("inl %w1, %0" : "=a"(id) : "Nd"(0xCFC));
    if (id == 0xFFFFFFFFu || id == 0)
        ExitProcess(3);
    before = cfg_rd8(bus, dev, fn, reg);
    cfg_wr8(bus, dev, fn, reg, (BYTE)val);
    after = cfg_rd8(bus, dev, fn, reg);
    out = CreateFileA(dst, GENERIC_WRITE, 0, NULL, OPEN_ALWAYS, 0, NULL);
    if (out == INVALID_HANDLE_VALUE)
        ExitProcess(4);
    SetFilePointer(out, 0, NULL, FILE_END);
    wsprintfA(line, "%02lx:%02lx.%lx reg %02lx: %02x -> %02lx -> %02x\r\n", bus, dev, fn, reg, before, val, after);
    WriteFile(out, line, lstrlenA(line), &w, NULL);
    CloseHandle(out);
    ExitProcess(after == (BYTE)val ? 0 : 1);
}
