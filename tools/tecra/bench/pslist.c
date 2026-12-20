/*
 * PSLIST.EXE wynik [NAZWA.EXE]
 *
 * Zapisuje do pliku wynik listę procesów (Toolhelp32, jest w Windows 98): PID, liczba
 * wątków, priorytet bazowy, ścieżka programu. Z NAZWA.EXE kończy procesy o tej nazwie pliku
 * (bez ścieżki, wielkość liter bez znaczenia; np. DEMO32.EXE, reklama po wyjściu z dema
 * Serious Sama): najpierw zamyka ich okna, po 3 s TerminateProcess, i dopisuje „zakończony”
 * albo „nie zakończony” (sprawdzone na liście procesów) przy ich wierszu. Kod wyjścia: 0 zapisano,
 * 2 błąd argumentów, 3 brak migawki, 4 błąd zapisu.
 */
#include "bench.h"
#include <tlhelp32.h>

static char *put_hex(char *o, DWORD v)
{
    int i;
    for (i = 28; i >= 0; i -= 4)
        *o++ = "0123456789ABCDEF"[(v >> i) & 15];
    return o;
}

static char *put_dec(char *o, DWORD v)
{
    char t[12];
    int n = 0;
    do { t[n++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (n)
        *o++ = t[--n];
    return o;
}

static BOOL CALLBACK close_wnd(HWND w, LPARAM pid)
{
    DWORD p = 0;
    GetWindowThreadProcessId(w, &p);
    if (p == (DWORD)pid) {
        PostMessageA(w, WM_SYSCOMMAND, SC_CLOSE, 0);
        PostMessageA(w, WM_CLOSE, 0, 0);
    }
    return TRUE;
}

/* 1, gdy proces pid jeszcze jest na liście. */
static int alive(DWORD pid)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe;
    int r = 0;
    if (snap == INVALID_HANDLE_VALUE)
        return 0;
    pe.dwSize = sizeof pe;
    for (BOOL ok = Process32First(snap, &pe); ok; ok = Process32Next(snap, &pe))
        if (pe.th32ProcessID == pid)
            r = 1;
    CloseHandle(snap);
    return r;
}

/* Najpierw zamknięcie okien programu (jak przez użytkownika), po 3 s TerminateProcess. W Windows
 * 98 TerminateProcess potrafi zgłosić sukces procesowi zablokowanemu, który dalej działa. */
static int end_process(DWORD pid)
{
    HANDLE h;
    int i;

    EnumWindows(close_wnd, (LPARAM)pid);
    for (i = 0; i < 30 && alive(pid); i++)
        Sleep(100);
    if (!alive(pid))
        return 1;
    h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (h) {
        TerminateProcess(h, 0);
        CloseHandle(h);
    }
    for (i = 0; i < 20 && alive(pid); i++)
        Sleep(100);
    return !alive(pid);
}

void WinMainCRTStartup(void)
{
    char *p = bench_args(), *dst, *kill, line[400], *o;
    const char *s, *base;
    HANDLE snap, out;
    PROCESSENTRY32 pe;
    DWORD w;

    dst = next_arg(&p);
    kill = next_arg(&p);
    if (!dst)
        ExitProcess(2);
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        ExitProcess(3);
    out = CreateFileA(dst, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (out == INVALID_HANDLE_VALUE)
        ExitProcess(4);
    pe.dwSize = sizeof pe;
    for (BOOL ok = Process32First(snap, &pe); ok; ok = Process32Next(snap, &pe)) {
        o = put_hex(line, pe.th32ProcessID);
        *o++ = ' ';
        o = put_dec(o, pe.cntThreads);
        *o++ = ' ';
        o = put_dec(o, (DWORD)pe.pcPriClassBase);
        *o++ = ' ';
        for (s = pe.szExeFile; *s && o < line + sizeof line - 16; s++)
            *o++ = *s;
        for (base = s = pe.szExeFile; *s; s++)
            if (*s == '\\')
                base = s + 1;
        if (kill && !lstrcmpiA(base, kill))
            for (s = end_process(pe.th32ProcessID) ? " zakonczony" : " nie zakonczony"; *s; s++)
                *o++ = *s;
        *o++ = '\r';
        *o++ = '\n';
        WriteFile(out, line, (DWORD)(o - line), &w, NULL);
    }
    CloseHandle(out);
    CloseHandle(snap);
    ExitProcess(0);
}
