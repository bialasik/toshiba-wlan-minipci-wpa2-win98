/*
 * FPART.EXE plik offset długość wynik
 *
 * Kopiuje fragment pliku (offset i długość dziesiętnie, w bajtach) do pliku wynik. Służy do
 * odczytu nagłówków i części dużych plików, których agent nie przesyła w całości (limit 64 MB).
 * Kod wyjścia: 0 skopiowano, 2 błąd argumentów, 3 brak pliku, 4 błąd zapisu.
 */
#include "bench.h"

static DWORD num(const char *s)
{
    DWORD v = 0;
    while (*s >= '0' && *s <= '9')
        v = v * 10 + (DWORD)(*s++ - '0');
    return v;
}

void WinMainCRTStartup(void)
{
    char *p = bench_args(), *src, *off, *len, *dst;
    static char buf[65536];
    HANDLE in, out;
    DWORD left, n, w;

    src = next_arg(&p);
    off = next_arg(&p);
    len = next_arg(&p);
    dst = next_arg(&p);
    if (!src || !off || !len || !dst)
        ExitProcess(2);
    in = CreateFileA(src, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (in == INVALID_HANDLE_VALUE)
        ExitProcess(3);
    out = CreateFileA(dst, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (out == INVALID_HANDLE_VALUE)
        ExitProcess(4);
    SetFilePointer(in, (LONG)num(off), NULL, FILE_BEGIN);
    for (left = num(len); left; left -= n) {
        if (!ReadFile(in, buf, left < sizeof buf ? left : sizeof buf, &n, NULL) || !n)
            break;
        if (!WriteFile(out, buf, n, &w, NULL) || w != n)
            ExitProcess(4);
    }
    CloseHandle(in);
    CloseHandle(out);
    ExitProcess(0);
}
