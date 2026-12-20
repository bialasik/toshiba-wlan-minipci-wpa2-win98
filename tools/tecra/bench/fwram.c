/*
 * FWRAM.EXE wynik port(hex) pda
 * FWRAM.EXE wynik port(hex) load obraz
 *
 * Firmware karty Hermes-I ładowany WYŁĄCZNIE do jej pamięci RAM. Znika po resecie karty
 * (CARDRST.EXE) albo wyłączeniu zasilania; wraca wtedy firmware z pamięci flash.
 * Program nie zna kodów programowania pamięci flash i ma ich nie mieć (CLAUDE.md).
 *   pda   tylko odczyt: dane fabryczne karty (kalibracja, kanały) jako hex
 *   load  zapis obrazu do RAM, odczyt zwrotny całości, dopiero potem uruchomienie;
 *         na końcu wersja i kanały, które muszą być takie same jak przed ładowaniem
 * Obraz składa na Macu tools/hermesfw.py. Zakres adresów sprawdzany tu drugi raz.
 * Kod wyjścia: 0 OK, 2 argumenty, 3 zły obraz, 4 plik wyniku, 5 brak karty, 6 INIT nieudany,
 * 7 port pomocniczy zamknięty, 8 karta odmówiła trybu RAM, 9 odczyt zwrotny niezgodny (nie
 * uruchomiono), 10 nowy firmware nie odpowiada, 11 zmieniły się kanały albo adres MAC.
 * Po kodach 8-11 zresetować kartę (CARDRST.EXE).
 */
#include "bench.h"
#include "hermes.h"

#define HR_CONTROL    0x14
#define HR_AUXPAGE    0x3A      /* adres w pamięci karty: strona po 128 bajtów */
#define HR_AUXOFF     0x3C
#define HR_AUXDATA    0x3E      /* adres rośnie sam */
#define AUX_OPEN      0x8000
#define AUX_CLOSE     0x4000
#define AUX_STATE     0xC000    /* odczyt: 0xC000 otwarty, 0 zamknięty */
#define HCMD_RAMLOAD  0x0122    /* początek zapisu do RAM; P0, P1 = adres startu */
#define HCMD_RAMRUN   0x0022    /* koniec zapisu i start */
#define HCMD_INIT2    0x0100

#define PDA_ADDR      0x390000
#define PDA_WORDS     500
#define RAM_LO        0x1EF000
#define RAM_HI        0x1FEC00

static WORD io;

static WORD rd(int r)
{
    WORD v;
    __asm__ volatile("inw %w1, %w0" : "=a"(v) : "Nd"((WORD)(io + r)));
    return v;
}

static void wr(int r, WORD v)
{
    __asm__ volatile("outw %w0, %w1" : : "a"(v), "Nd"((WORD)(io + r)));
}

static int wait_reg(int r, WORD mask, WORD val, DWORD lim_us)
{
    LONGLONG t0 = now();
    do {
        if ((rd(r) & mask) == val)
            return 0;
    } while (us(now() - t0) < lim_us);
    return -1;
}

static int cmd(WORD c, WORD p0, WORD p1)
{
    WORD st;

    if (wait_reg(HR_CMD, HC_BUSY, 0, 200000))
        return -1;
    wr(HR_EVACK, HEV_CMD);
    wr(HR_P2, 0);
    wr(HR_P1, p1);
    wr(HR_P0, p0);
    wr(HR_CMD, c);
    if (wait_reg(HR_CMD, HC_BUSY, 0, 2000000))
        return -1;
    if (wait_reg(HR_EVSTAT, HEV_CMD, HEV_CMD, 2000000))
        return -2;
    st = rd(HR_STATUS);
    wr(HR_EVACK, HEV_CMD);
    return (st & HS_RESULT) >> 8;
}

static int aux(int open)
{
    if ((rd(HR_CONTROL) & AUX_STATE) == (open ? AUX_STATE : 0))
        return 0;
    wr(HR_P0, 0xFE01);
    wr(HR_P1, 0xDC23);
    wr(HR_P2, 0xBA45);
    wr(HR_CONTROL, open ? AUX_OPEN : AUX_CLOSE);
    return wait_reg(HR_CONTROL, AUX_STATE, open ? AUX_STATE : 0, 20000);
}

static void aux_addr(DWORD a)
{
    wr(HR_AUXPAGE, (WORD)(a >> 7));
    wr(HR_AUXOFF, (WORD)(a & 0x7F));
}

/* Rekord tylko do odczytu: do n słów; zwraca ich liczbę albo <0. */
static int rec(WORD rid, WORD *d, int n)
{
    int i, len;

    if (cmd(HCMD_ACCESS, rid, 0))
        return -1;
    if (wait_reg(HR_OFFSET0, HO_BUSY, 0, 20000))
        return -2;
    wr(HR_SELECT0, rid);
    wr(HR_OFFSET0, 0);
    if (wait_reg(HR_OFFSET0, HO_BUSY, 0, 20000) || rd(HR_OFFSET0) & HO_ERR)
        return -2;
    len = rd(HR_DATA0) - 1;
    if (rd(HR_DATA0) != rid || len < 1)
        return -3;
    for (i = 0; i < len && i < n; i++)
        d[i] = rd(HR_DATA0);
    return i;
}

static int ident(const char *when, WORD *chan, WORD mac[3])
{
    WORD v[4] = { 0 };
    int r = rec(0xFD20, v, 4);

    *chan = 0;
    memset(mac, 0, 6);
    rec(0xFD10, chan, 1);
    rec(HRID_OWNMAC, mac, 3);
    out("%s: firmware %04x wersja %u.%02u (rekord FD20: %d), kanaly %04x\r\n", when, v[0], v[2], v[3], r,
        *chan);
    return r == 4 ? 0 : -1;
}

static void fin(int code)
{
    out("koniec: %d\r\n", code);
    bench_close();
    ExitProcess(code);
}

void WinMainCRTStartup(void)
{
    static BYTE img[70000];
    char *p = bench_args(), *dst = next_arg(&p), *port = next_arg(&p), *mode = next_arg(&p), *file = next_arg(&p);
    DWORD v = 0, len = 0, entry = 0, n = 0, i, k, a, l, o, bad = 0;
    WORD chan, chan2, mac[3], mac2[3];
    int r, load;

    if (!dst || !port || !mode || (lstrcmpA(mode, "pda") && (lstrcmpA(mode, "load") || !file)))
        ExitProcess(2);
    load = *mode == 'l';
    for (; *port; port++) {
        char c = *port | 0x20;
        v = v * 16 + (c >= 'a' ? c - 'a' + 10 : c - '0');
    }
    if (v < 0x100 || v > 0xFFC0 || (v & 0x3F))
        ExitProcess(2);
    io = (WORD)v;
    if (load) {                                 /* HRAM, start, liczba bloków, {adres, długość, dane} */
        HANDLE f = CreateFileA(file, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (f == INVALID_HANDLE_VALUE)
            ExitProcess(3);
        ReadFile(f, img, sizeof img, &len, NULL);
        CloseHandle(f);
        if (len < 12 || len == sizeof img || memcmp(img, "HRAM", 4))
            ExitProcess(3);
        entry = *(DWORD *)(img + 4);
        n = *(DWORD *)(img + 8);
        for (o = 12, i = 0; i < n; i++, o += 8 + l) {
            if (o + 8 > len)
                ExitProcess(3);
            a = *(DWORD *)(img + o);
            l = *(DWORD *)(img + o + 4);
            if (a < RAM_LO || l > RAM_HI - RAM_LO || a + l > RAM_HI || (a | l) & 1 || l > len - o - 8)
                ExitProcess(3);
        }
        if (o != len || !n)
            ExitProcess(3);
    }
    if (bench_open(dst))
        ExitProcess(4);
    wr(HR_SW0, 0x5AA5);
    if (rd(HR_SW0) != 0x5AA5)
        fin(5);
    wr(HR_INTEN, 0);
    wr(HR_EVACK, 0xFFFF);
    if ((r = cmd(HCMD_INIT, 0, 0))) {
        out("INIT: %d\r\n", r);
        fin(6);
    }
    ident("przed", &chan, mac);

    if (!load) {
        if (aux(1))
            fin(7);
        aux_addr(PDA_ADDR);
        for (i = 0; i < PDA_WORDS; i++)
            out("%s%04x%s", i % 16 ? " " : "PDA ", rd(HR_AUXDATA), i % 16 == 15 || i == PDA_WORDS - 1 ? "\r\n" : "");
        out("zamkniecie portu: %d, INIT: %d\r\n", aux(0), cmd(HCMD_INIT, 0, 0));
        fin(0);
    }

    if ((r = cmd(HCMD_INIT2, 0, 0)) || (r = cmd(HCMD_INIT, 0, 0))) {
        out("INIT przed ladowaniem: %d\r\n", r);
        fin(6);
    }
    if (aux(1))
        fin(7);
    if ((r = cmd(HCMD_RAMLOAD, (WORD)entry, (WORD)(entry >> 16)))) {
        out("tryb RAM: %d\r\n", r);
        aux(0);
        fin(8);
    }
    for (o = 12, i = 0; i < n; i++, o += 8 + l) {
        a = *(DWORD *)(img + o);
        l = *(DWORD *)(img + o + 4);
        aux_addr(a);
        for (k = 0; k < l; k += 2)
            wr(HR_AUXDATA, *(WORD *)(img + o + 8 + k));
    }
    for (o = 12, i = 0; i < n; i++, o += 8 + l) {
        a = *(DWORD *)(img + o);
        l = *(DWORD *)(img + o + 4);
        aux_addr(a);
        for (k = 0; k < l; k += 2) {
            WORD w = rd(HR_AUXDATA);
            if (w != *(WORD *)(img + o + 8 + k) && bad++ < 8)
                out("  %06x: zapisano %04x, odczyt %04x\r\n", a + k, *(WORD *)(img + o + 8 + k), w);
        }
        out("blok %06x, %u bajtow\r\n", a, l);
    }
    out("odczyt zwrotny: roznic %u\r\n", bad);
    if (bad) {
        aux(0);
        fin(9);
    }
    r = cmd(HCMD_RAMRUN, 0, 0);
    out("start: %d, zamkniecie portu: %d\r\n", r, aux(0));
    wr(HR_EVACK, 0xFFFF);
    r = cmd(HCMD_INIT, 0, 0);
    wr(HR_INTEN, 0);
    wr(HR_EVACK, 0xFFFF);
    out("INIT nowego firmware: %d\r\n", r);
    if (r || ident("po", &chan2, mac2))
        fin(10);
    fin(chan2 != chan || memcmp(mac, mac2, 6) ? 11 : 0);
}
