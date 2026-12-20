/*
 * CARDRST.EXE wynik port(hex)
 *
 * Reset wbudowanej karty Wi-Fi bez restartu Windows: wyłącza i włącza jej urządzenie przez
 * CFGMGR32 (jak w Menedżerze urządzeń, bez zapisu na stałe). Gniazdo konfiguruje kartę od nowa.
 * Dotyczy tylko urządzenia o identyfikatorze DEV. Port służy do sprawdzenia, czy karta wróciła.
 * Kod wyjścia: 0 karta odpowiada, 2 argumenty, 3 brak funkcji albo urządzenia, 4 plik wyniku,
 * 5 wyłączenie nieudane, 6 włączenie nieudane, 7 karta nie odpowiada pod portem.
 */
#include "bench.h"
#include "hermes.h"

#define DEV "PCMCIA\\TOSHIBA-WIRELESS_LAN_CARD-E5D7\\0"

typedef DWORD (WINAPI *LOCATE)(DWORD *, const char *, DWORD);
typedef DWORD (WINAPI *ONOFF)(DWORD, DWORD);
typedef DWORD (WINAPI *STATUS)(DWORD *, DWORD *, DWORD, DWORD);

static WORD io;

static int alive(void)                  /* rejestr do użytku hosta pamięta wartość? */
{
    WORD v, w;
    __asm__ volatile("outw %w0, %w1" : : "a"(0x5AA5), "Nd"((WORD)(io + HR_SW0)));
    __asm__ volatile("inw %w1, %w0" : "=a"(v) : "Nd"((WORD)(io + HR_SW0)));
    __asm__ volatile("outw %w0, %w1" : : "a"(0x1234), "Nd"((WORD)(io + HR_SW0)));
    __asm__ volatile("inw %w1, %w0" : "=a"(w) : "Nd"((WORD)(io + HR_SW0)));
    return v == 0x5AA5 && w == 0x1234;
}

static void fin(int code)
{
    out("kod %d\r\n", code);
    bench_close();
    ExitProcess(code);
}

void WinMainCRTStartup(void)
{
    char *p = bench_args(), *dst = next_arg(&p), *port = next_arg(&p);
    HMODULE m;
    LOCATE locate;
    ONOFF off, on;
    STATUS status;
    DWORD dn = 0, st = 0, pr = 0, v = 0, r;
    LONGLONG t;

    if (!dst || !port)
        ExitProcess(2);
    for (; *port; port++) {
        char c = *port | 0x20;
        v = v * 16 + (c >= 'a' ? c - 'a' + 10 : c - '0');
    }
    if (v < 0x100 || v > 0xFFC0 || (v & 0x3F))
        ExitProcess(2);
    io = (WORD)v;
    if (bench_open(dst))
        ExitProcess(4);
    m = LoadLibraryA("CFGMGR32.DLL");
    locate = (LOCATE)(void *)GetProcAddress(m, "CM_Locate_DevNodeA");
    off = (ONOFF)(void *)GetProcAddress(m, "CM_Disable_DevNode");
    on = (ONOFF)(void *)GetProcAddress(m, "CM_Enable_DevNode");
    status = (STATUS)(void *)GetProcAddress(m, "CM_Get_DevNode_Status");
    if (!m || !locate || !off || !on || !status)
        fin(3);
    r = locate(&dn, DEV, 0);
    out("urzadzenie: %u, wezel %08x\r\n", r, dn);
    if (r)
        fin(3);
    r = status(&st, &pr, dn, 0);
    out("przed: %u, stan %08x, problem %u, port %s\r\n", r, st, pr, alive() ? "odpowiada" : "milczy");
    r = off(dn, 0);
    status(&st, &pr, dn, 0);
    out("wylaczenie: %u, stan %08x, problem %u, port %s\r\n", r, st, pr,
        alive() ? "odpowiada" : "milczy");
    if (r)
        fin(5);
    r = on(dn, 0);
    out("wlaczenie: %u\r\n", r);
    t = now();
    while (!alive() && us(now() - t) < 5000000)
        Sleep(20);
    status(&st, &pr, dn, 0);
    out("po %u ms: stan %08x, problem %u, port %s\r\n", us(now() - t) / 1000, st, pr,
        alive() ? "odpowiada" : "milczy");
    fin(r ? 6 : alive() ? 0 : 7);
}
