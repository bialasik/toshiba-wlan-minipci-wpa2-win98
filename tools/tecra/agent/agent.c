/*
 * TAGENT.EXE: agent stanowiska testowego na Tecrze (Windows 98).
 * Opis stanowiska: docs/05-testing-on-the-tecra.md; protokół: nagłówek tools/tecra/tecractl.py.
 *
 * Agent sam łączy się z Makiem (adres w C:\TRIDTEST\AGENT.INI) i wykonuje jego polecenia:
 * pliki, uruchamianie programów z limitem czasu, podmiana plików przy starcie (WININIT.INI),
 * restart. Co sekundę wysyła po UDP puls, a na bieżąco rekordy z pierścienia zdarzeń HAL-a
 * (tools/tecra/tridev.h), który sam tworzy.
 *
 * Po starcie sprawdza znacznik C:\TRIDTEST\RUNNING. Jeśli został po poprzednim przebiegu,
 * system się zawiesił: agent ustawia HAL w tryb "orig" i zgłasza to Makowi.
 *
 * Pierwsze uruchomienie bez AGENT.INI: konfiguracja z bloku wpisanego do pliku przez
 * "tecractl.py serve-agent", kopia do C:\TRIDTEST, wpis w autostarcie.
 *
 * Bez CRT (jak HAL): importy tylko z KERNEL32, USER32, ADVAPI32 i WSOCK32 (Winsock 1.1).
 */
#include <stdarg.h>
#include <windows.h>
#include <winsock.h>
#include <tlhelp32.h>
#include "../tridev.h"

#define AGENT_VERSION 5
#define PROTO_VERSION 1
#define DIR_TEST      "C:\\TRIDTEST"
#define EXE_NAME      "TAGENT.EXE"
#define RUN_KEY       "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
#define RUN_VALUE     "TridAgent"
#define MAX_TOK       16
#define HDR_MAX       1024              /* wsprintfA i tak nie zapisze więcej */
#define PAYLOAD_MAX   (64u << 20)
#define IO_TIMEOUT    30000             /* ms na dane w środku polecenia */

/* Blok konfiguracji wypełniany przez tecractl.py serve-agent: po znaczniku i zerze
 * tekst "host=...;port=...;udp=...;token=...". */
#define CFG_MARK "TAGENT-CONFIG-BLOCK"
__attribute__((used)) static volatile char g_embedded[256] = CFG_MARK;

static char g_exe[MAX_PATH];
static char g_host[128];
static int g_port = 7099, g_udp = 7100;
static char g_token[64];
static struct sockaddr_in g_mac;        /* adres Maca (TCP; UDP różni się portem) */
static SOCKET g_usock = INVALID_SOCKET;
static DWORD g_bootid;
static int g_crashed;
static int g_stream = 1;

static HANDLE g_map;
static TRIDEV_RING *g_ring;
static unsigned g_next, g_lost, g_lost_total;
static DWORD g_last_poll, g_last_hb;
static int g_child;
static DWORD g_child_start;

/* ---------- drobne funkcje zamiast CRT ---------- */

static int slen(const char *s) { return lstrlenA(s); }

static void scpy(char *d, const char *s, int cap) { lstrcpynA(d, s, cap); }

static void scat(char *d, const char *s, int cap)
{
    int n = slen(d);
    if (n < cap - 1)
        lstrcpynA(d + n, s, cap - n);
}

static unsigned parse_u(const char *s, int *ok)
{
    unsigned v = 0;
    int any = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (unsigned)(*s++ - '0');
        any = 1;
    }
    if (ok)
        *ok = any && *s == 0;
    return v;
}

static unsigned long long rdtsc(void)
{
    unsigned long long v;
    __asm__ volatile("rdtsc" : "=A"(v));
    return v;
}

/* ---------- log w C:\TRIDTEST\AGENT.LOG ---------- */

static void log_msg(const char *fmt, ...)
{
    char buf[1100];
    va_list ap;
    int n;
    HANDLE h;
    DWORD w;

    n = wsprintfA(buf, "%10lu ", GetTickCount());
    va_start(ap, fmt);
    n += wvsprintfA(buf + n, fmt, ap);
    va_end(ap);
    buf[n++] = '\r';
    buf[n++] = '\n';
    h = CreateFileA(DIR_TEST "\\AGENT.LOG", GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return;
    SetFilePointer(h, 0, NULL, FILE_END);
    WriteFile(h, buf, (DWORD)n, &w, NULL);
    CloseHandle(h);
}

static void log_trim(void)
{
    WIN32_FIND_DATAA fd;
    HANDLE f = FindFirstFileA(DIR_TEST "\\AGENT.LOG", &fd);
    if (f == INVALID_HANDLE_VALUE)
        return;
    FindClose(f);
    if (fd.nFileSizeLow > (256u << 10)) {
        DeleteFileA(DIR_TEST "\\AGENT.OLD");
        MoveFileA(DIR_TEST "\\AGENT.LOG", DIR_TEST "\\AGENT.OLD");
    }
}

/* ---------- kodowanie pól nagłówka ---------- */

/* Bajty spoza 0x21..0x7E i '%' jako %XX; pusty tekst jako %00. */
static int enc(char *out, int cap, const char *in)
{
    static const char hex[] = "0123456789ABCDEF";
    int n = 0;
    if (!*in) {
        if (cap < 4)
            return -1;
        scpy(out, "%00", cap);
        return 3;
    }
    for (; *in; in++) {
        unsigned char c = (unsigned char)*in;
        if (c > 0x20 && c < 0x7F && c != '%') {
            if (n + 1 >= cap)
                return -1;
            out[n++] = (char)c;
        } else {
            if (n + 3 >= cap)
                return -1;
            out[n++] = '%';
            out[n++] = hex[c >> 4];
            out[n++] = hex[c & 15];
        }
    }
    out[n] = 0;
    return n;
}

static int hexv(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static void dec(char *s)
{
    char *d = s;
    while (*s) {
        int h, l;
        if (*s == '%' && (h = hexv(s[1])) >= 0 && (l = hexv(s[2])) >= 0) {
            *d++ = (char)(h * 16 + l);
            s += 3;
        } else {
            *d++ = *s++;
        }
    }
    *d = 0;
}

typedef struct {
    char buf[HDR_MAX + 64];
} HDR;

static void hdr_begin(HDR *h, const char *word) { scpy(h->buf, word, sizeof h->buf); }

static void hdr_str(HDR *h, const char *s)
{
    char e[HDR_MAX];
    if (enc(e, sizeof e, s) < 0)
        scpy(e, "%00", sizeof e);
    scat(h->buf, " ", sizeof h->buf);
    scat(h->buf, e, sizeof h->buf);
}

static void hdr_num(HDR *h, unsigned v)
{
    char t[16];
    wsprintfA(t, " %lu", (unsigned long)v);
    scat(h->buf, t, sizeof h->buf);
}

/* ---------- gniazdo: bufor odczytu, wysyłanie ---------- */

static void idle(void);

typedef struct {
    SOCKET s;
    char buf[8192];
    int pos, len;
} RD;

/* Czeka na dane do timeout ms (INFINITE: bez końca), w międzyczasie idle().
 * Zwraca liczbę odczytanych bajtów, 0 przy zamknięciu, -1 przy błędzie lub limicie. */
static int rd_fill(RD *r, DWORD timeout)
{
    DWORD start = GetTickCount();
    for (;;) {
        fd_set fs;
        struct timeval tv = {0, 200000};
        int k;
        FD_ZERO(&fs);
        FD_SET(r->s, &fs);
        k = select(0, &fs, NULL, NULL, &tv);
        if (k < 0)
            return -1;
        if (k > 0) {
            k = recv(r->s, r->buf, sizeof r->buf, 0);
            if (k <= 0)
                return k == 0 ? 0 : -1;
            r->pos = 0;
            r->len = k;
            return k;
        }
        idle();
        if (timeout != INFINITE && GetTickCount() - start > timeout)
            return -1;
    }
}

static int rd_line(RD *r, char *line, int cap, DWORD timeout)
{
    int n = 0;
    for (;;) {
        char c;
        if (r->pos >= r->len && rd_fill(r, n ? IO_TIMEOUT : timeout) <= 0)
            return -1;
        c = r->buf[r->pos++];
        if (c == '\n') {
            line[n] = 0;
            return n;
        }
        if (n >= cap - 1)
            return -1;
        line[n++] = c;
    }
}

static int rd_bytes(RD *r, char *dst, int n)
{
    while (n > 0) {
        int k;
        if (r->pos >= r->len && rd_fill(r, IO_TIMEOUT) <= 0)
            return -1;
        k = r->len - r->pos;
        if (k > n)
            k = n;
        CopyMemory(dst, r->buf + r->pos, k);
        r->pos += k;
        dst += k;
        n -= k;
    }
    return 0;
}

static int send_all(SOCKET s, const char *p, int n)
{
    while (n > 0) {
        int k = send(s, p, n, 0);
        if (k <= 0)
            return -1;
        p += k;
        n -= k;
    }
    return 0;
}

/* Wysyła nagłówek z długością danych na końcu, potem dane. */
static int send_msg(SOCKET s, HDR *h, const void *data, unsigned len)
{
    hdr_num(h, len);
    scat(h->buf, "\n", sizeof h->buf);
    if (send_all(s, h->buf, slen(h->buf)) < 0)
        return -1;
    return len ? send_all(s, data, (int)len) : 0;
}

static int send_ok(SOCKET s) { HDR h; hdr_begin(&h, "OK"); return send_msg(s, &h, NULL, 0); }

static int send_err(SOCKET s, const char *what, DWORD code)
{
    HDR h;
    char t[300];
    wsprintfA(t, "%s (blad %lu)", what, code);
    hdr_begin(&h, "ERR");
    hdr_str(&h, t);
    log_msg("ERR %s", t);
    return send_msg(s, &h, NULL, 0);
}

/* ---------- pierścień zdarzeń i UDP ---------- */

static void ring_open(void)
{
    g_map = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(TRIDEV_RING),
                               TRIDEV_NAME);
    if (!g_map) {
        log_msg("pierscien: CreateFileMapping blad %lu", GetLastError());
        return;
    }
    g_ring = (TRIDEV_RING *)MapViewOfFile(g_map, FILE_MAP_WRITE, 0, 0, 0);
    if (!g_ring) {
        log_msg("pierscien: MapViewOfFile blad %lu", GetLastError());
        return;
    }
    if (g_ring->magic != TRIDEV_MAGIC) {
        g_ring->version = TRIDEV_VERSION;
        g_ring->count = TRIDEV_COUNT;
        g_ring->head = 0;
        g_ring->magic = TRIDEV_MAGIC;
    }
    if (g_ring->version != TRIDEV_VERSION || g_ring->count != TRIDEV_COUNT) {
        log_msg("pierscien: inna wersja (%lu), nie uzywam", (DWORD)g_ring->version);
        g_ring = NULL;
        return;
    }
    g_next = g_ring->head;
    log_msg("pierscien %s pod %08lx, head %lu", TRIDEV_NAME, (DWORD)g_ring, (DWORD)g_next);
}

/* STATS reset: nagłówek i liczniki pośrednika (TRIDEV_STATS_BYTES), potem opcjonalnie zerowanie.
 * Zerowanie nie jest atomowe względem HAL-a: wywołanie trwające w tej chwili może się
 * policzyć połowicznie, co przy pomiarach rzędu sekund nie ma znaczenia. */
static int cmd_stats(SOCKET s, DWORD reset)
{
    HDR h;
    int r;
    DWORD i;

    if (!g_ring)
        return send_err(s, "STATS: brak pierscienia", 0);
    hdr_begin(&h, "OK");
    r = send_msg(s, &h, g_ring, TRIDEV_STATS_BYTES);
    if (reset)
        for (i = 0; i < TRIDEV_SLOTS; i++) {
            TRIDEV_STAT *st = &g_ring->stat[i];
            st->calls = st->errors = st->busy = st->max = st->cyc_lo = st->cyc_hi = 0;
        }
    return r;
}

static void udp_send(const void *p, int n)
{
    struct sockaddr_in a = g_mac;
    if (g_usock == INVALID_SOCKET || !a.sin_addr.s_addr)
        return;
    a.sin_port = htons((u_short)g_udp);
    sendto(g_usock, (const char *)p, n, 0, (struct sockaddr *)&a, sizeof a);
}

static void ring_poll(void)
{
    struct {
        unsigned magic, bootid, n, lost;
        TRIDEV_REC rec[TRIDEV_UDP_MAX];
    } pkt;
    unsigned head, seq;

    if (!g_ring)
        return;
    head = g_ring->head;
    if (head - g_next > TRIDEV_COUNT) {
        g_lost += head - g_next - TRIDEV_COUNT;
        g_next = head - TRIDEV_COUNT;
    }
    if (!g_stream) {
        g_next = head;
        return;
    }
    seq = g_next;
    while (seq != head) {
        unsigned n = 0;
        while (seq != head && n < TRIDEV_UDP_MAX) {
            TRIDEV_REC *r = &g_ring->rec[seq & (TRIDEV_COUNT - 1)];
            if (r->seq != seq + 1) {
                /* niezatwierdzony: albo zapis trwa, albo pisarz zginął w połowie */
                if (head - seq < 256)
                    break;
                g_lost++;
                seq++;
                continue;
            }
            pkt.rec[n++] = *r;
            seq++;
        }
        if (n) {
            pkt.magic = TRIDEV_UDP_EV;
            pkt.bootid = g_bootid;
            pkt.n = n;
            pkt.lost = g_lost;
            g_lost_total += g_lost;
            g_lost = 0;
            udp_send(&pkt, 16 + (int)(n * sizeof(TRIDEV_REC)));
        } else {
            break;
        }
    }
    g_next = seq;
}

static void heartbeat(void)
{
    unsigned hb[8];
    hb[0] = TRIDEV_UDP_HB;
    hb[1] = g_bootid;
    hb[2] = GetTickCount();
    hb[3] = g_ring ? g_ring->head : 0;
    hb[4] = (unsigned)g_child;
    hb[5] = g_child ? GetTickCount() - g_child_start : 0;
    hb[6] = (unsigned)g_stream;
    hb[7] = g_lost_total + g_lost;
    udp_send(hb, sizeof hb);
}

static void idle(void)
{
    DWORD now = GetTickCount();
    if (now - g_last_poll >= 100) {
        g_last_poll = now;
        ring_poll();
    }
    if (now - g_last_hb >= 1000) {
        g_last_hb = now;
        heartbeat();
    }
}

/* ---------- znacznik przebiegu, konfiguracja ---------- */

static void mark_set(void)
{
    DWORD w;
    HANDLE h = CreateFileA(DIR_TEST "\\RUNNING", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return;
    WriteFile(h, "1\r\n", 3, &w, NULL);
    FlushFileBuffers(h);
    CloseHandle(h);
}

static void mark_clear(void) { DeleteFileA(DIR_TEST "\\RUNNING"); }

static void set_hal_mode(const char *mode)
{
    WritePrivateProfileStringA("hal", "mode", mode, DIR_TEST "\\HAL.INI");
    WritePrivateProfileStringA(NULL, NULL, NULL, DIR_TEST "\\HAL.INI");
}

static void crash_check(void)
{
    if (GetFileAttributesA(DIR_TEST "\\RUNNING") == 0xFFFFFFFF)
        return;
    g_crashed = 1;
    set_hal_mode("orig");
    DeleteFileA(DIR_TEST "\\RUNNING.OLD");
    MoveFileA(DIR_TEST "\\RUNNING", DIR_TEST "\\RUNNING.OLD");
    log_msg("znacznik RUNNING z poprzedniego startu: zawieszenie, HAL w tryb orig");
}

/* Tekst "klucz=wartosc;..." z bloku osadzonego w pliku. */
static int embedded_get(const char *key, char *out, int cap)
{
    char cfg[256];
    int i, n = (int)sizeof g_embedded, start = slen(CFG_MARK) + 1, klen = slen(key);
    for (i = 0; i < n - start && i < (int)sizeof cfg - 1; i++)
        cfg[i] = g_embedded[start + i];
    cfg[i] = 0;
    for (i = 0; cfg[i];) {
        int j = i;
        while (cfg[j] && cfg[j] != ';')
            j++;
        if (j - i > klen && cfg[i + klen] == '=' && CompareStringA(LOCALE_SYSTEM_DEFAULT,
                NORM_IGNORECASE, cfg + i, klen, key, klen) == CSTR_EQUAL) {
            int m = j - i - klen - 1;
            if (m > cap - 1)
                m = cap - 1;
            CopyMemory(out, cfg + i + klen + 1, m);
            out[m] = 0;
            return 1;
        }
        i = cfg[j] ? j + 1 : j;
    }
    return 0;
}

static int config_load(void)
{
    char t[32];
    const char *ini = DIR_TEST "\\AGENT.INI";
    GetPrivateProfileStringA("agent", "host", "", g_host, sizeof g_host, ini);
    GetPrivateProfileStringA("agent", "token", "", g_token, sizeof g_token, ini);
    GetPrivateProfileStringA("agent", "port", "7099", t, sizeof t, ini);
    g_port = (int)parse_u(t, NULL);
    GetPrivateProfileStringA("agent", "udp", "7100", t, sizeof t, ini);
    g_udp = (int)parse_u(t, NULL);
    return g_host[0] != 0;
}

static int resolve_mac(void)
{
    unsigned long ip = inet_addr(g_host);
    if (ip == INADDR_NONE) {
        struct hostent *he = gethostbyname(g_host);
        if (!he)
            return 0;
        CopyMemory(&ip, he->h_addr_list[0], 4);
    }
    ZeroMemory(&g_mac, sizeof g_mac);
    g_mac.sin_family = AF_INET;
    g_mac.sin_port = htons((u_short)g_port);
    g_mac.sin_addr.s_addr = ip;
    return 1;
}

/* Instalacja: AGENT.INI z bloku osadzonego, kopia do C:\TRIDTEST, autostart.
 * Zwraca 1, gdy ten proces ma dalej działać jako agent. */
static int install(void)
{
    char host[128], port[16], udp[16], token[64], dst[MAX_PATH], msg[400];
    HKEY k;

    if (!embedded_get("host", host, sizeof host) || !host[0]) {
        MessageBoxA(NULL, "Brak konfiguracji. Pobierz agenta z \"tecractl.py serve-agent\" "
                    "albo utworz C:\\TRIDTEST\\AGENT.INI.", "Agent Tecry", MB_ICONERROR);
        return 0;
    }
    if (!embedded_get("port", port, sizeof port)) scpy(port, "7099", sizeof port);
    if (!embedded_get("udp", udp, sizeof udp)) scpy(udp, "7100", sizeof udp);
    if (!embedded_get("token", token, sizeof token)) token[0] = 0;

    CreateDirectoryA(DIR_TEST, NULL);
    WritePrivateProfileStringA("agent", "host", host, DIR_TEST "\\AGENT.INI");
    WritePrivateProfileStringA("agent", "port", port, DIR_TEST "\\AGENT.INI");
    WritePrivateProfileStringA("agent", "udp", udp, DIR_TEST "\\AGENT.INI");
    WritePrivateProfileStringA("agent", "token", token, DIR_TEST "\\AGENT.INI");
    WritePrivateProfileStringA(NULL, NULL, NULL, DIR_TEST "\\AGENT.INI");

    scpy(dst, DIR_TEST "\\" EXE_NAME, sizeof dst);
    if (lstrcmpiA(g_exe, dst) != 0 && !CopyFileA(g_exe, dst, FALSE)) {
        wsprintfA(msg, "Nie moge skopiowac agenta do %s (blad %lu).", dst, GetLastError());
        MessageBoxA(NULL, msg, "Agent Tecry", MB_ICONERROR);
        return 0;
    }
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, RUN_KEY, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) == ERROR_SUCCESS) {
        RegSetValueExA(k, RUN_VALUE, 0, REG_SZ, (const BYTE *)dst, (DWORD)slen(dst) + 1);
        RegCloseKey(k);
    }
    wsprintfA(msg, "Agent zainstalowany w %s.\nMac: %s, port %s (UDP %s).\n"
              "Bedzie startowal razem z Windows.", dst, host, port, udp);
    MessageBoxA(NULL, msg, "Agent Tecry", MB_ICONINFORMATION);

    if (lstrcmpiA(g_exe, dst) != 0) {
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        ZeroMemory(&si, sizeof si);
        si.cb = sizeof si;
        if (CreateProcessA(dst, NULL, NULL, NULL, FALSE, 0, NULL, DIR_TEST, &si, &pi)) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        return 0;
    }
    return 1;
}

static void uninstall(void)
{
    HKEY k;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, RUN_KEY, 0, KEY_WRITE, &k) == ERROR_SUCCESS) {
        RegDeleteValueA(k, RUN_VALUE);
        RegCloseKey(k);
    }
    MessageBoxA(NULL, "Agent usuniety z autostartu. Pliki w C:\\TRIDTEST zostaja.",
                "Agent Tecry", MB_ICONINFORMATION);
}

/* ---------- informacje o systemie ---------- */

/* Licznik cykli (TSC) stoi, gdy bezczynny procesor śpi (na Tecrze w Sleep pracuje < 1%
 * czasu). Częstotliwość mierzymy więc na zajętym procesorze (250 ms kręcenia na
 * QueryPerformanceCounter), a osobno, w czasie Sleep(250), ile procent czasu procesor nie śpi. */
static struct {
    unsigned long long dtsc, dqpc, qpf, dtsc_idle;
    DWORD dtick, mhz, awake_pct;
} g_clk;

static void measure_clock(void)
{
    LARGE_INTEGER f, a, b;
    unsigned long long t0, t1;
    DWORD k0;
    ZeroMemory(&g_clk, sizeof g_clk);
    if (!QueryPerformanceFrequency(&f) || !f.QuadPart)
        return;
    g_clk.qpf = (unsigned long long)f.QuadPart;
    QueryPerformanceCounter(&a);
    k0 = GetTickCount();
    t0 = rdtsc();
    do {
        QueryPerformanceCounter(&b);
    } while ((unsigned long long)(b.QuadPart - a.QuadPart) < g_clk.qpf / 4);
    t1 = rdtsc();
    g_clk.dtick = GetTickCount() - k0;
    g_clk.dtsc = t1 - t0;
    g_clk.dqpc = (unsigned long long)(b.QuadPart - a.QuadPart);
    g_clk.mhz = (DWORD)((g_clk.dtsc * g_clk.qpf) / (g_clk.dqpc * 1000000ull));

    t0 = rdtsc();
    Sleep(250);
    g_clk.dtsc_idle = rdtsc() - t0;
    if (g_clk.dtsc)
        g_clk.awake_pct = (DWORD)((g_clk.dtsc_idle * 100ull) / g_clk.dtsc);
}

/* Pierwszy adres IP tego komputera (do logu). */
static void local_ip(char *out, int cap)
{
    char name[128];
    struct hostent *he;
    scpy(out, "?", cap);
    if (gethostname(name, sizeof name) == 0 && (he = gethostbyname(name)) && he->h_addr_list[0]) {
        struct in_addr ia;
        CopyMemory(&ia, he->h_addr_list[0], 4);
        scpy(out, inet_ntoa(ia), cap);
    }
}

typedef struct {
    char *p;
    int n, cap;
} TXT;

static void tx(TXT *t, const char *fmt, ...)
{
    char buf[1100];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = wvsprintfA(buf, fmt, ap);
    va_end(ap);
    if (t->n + n < t->cap) {
        CopyMemory(t->p + t->n, buf, n);
        t->n += n;
    }
}

/* Procesy, które mają załadowany HAL (nasz albo oryginał). */
static void hal_modules(TXT *t)
{
    HANDLE ps = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe;
    int any = 0, ddhelp = 0;
    tx(t, "hal_loaded=");
    if (ps == INVALID_HANDLE_VALUE) {
        tx(t, "?\n");
        return;
    }
    pe.dwSize = sizeof pe;
    if (Process32First(ps, &pe)) {
        do {
            HANDLE ms;
            MODULEENTRY32 me;
            const char *base = pe.szExeFile, *q;
            for (q = pe.szExeFile; *q; q++)
                if (*q == '\\')
                    base = q + 1;
            if (!lstrcmpiA(base, "DDHELP.EXE"))
                ddhelp = 1;
            ms = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pe.th32ProcessID);
            if (ms == INVALID_HANDLE_VALUE)
                continue;
            me.dwSize = sizeof me;
            if (Module32First(ms, &me)) {
                do {
                    if (!lstrcmpiA(me.szModule, "TRID9910.DLL") || !lstrcmpiA(me.szModule, "TRI9910O.DLL")) {
                        tx(t, "%s%s:%s@%08lx", any ? ";" : "", base, me.szModule, (DWORD)me.modBaseAddr);
                        any = 1;
                    }
                } while (Module32Next(ms, &me));
            }
            CloseHandle(ms);
        } while (Process32Next(ps, &pe));
    }
    CloseHandle(ps);
    tx(t, "%s\nddhelp=%d\n", any ? "" : "-", ddhelp);
}

static void cmd_info(SOCKET s)
{
    static char buf[4096];
    TXT t = {buf, 0, sizeof buf};
    OSVERSIONINFOA v;
    MEMORYSTATUS m;
    DWORD spc, bps, fc, tc;
    char wd[MAX_PATH], sd[MAX_PATH];
    HDR h;

    measure_clock();
    ZeroMemory(&v, sizeof v);
    v.dwOSVersionInfoSize = sizeof v;
    GetVersionExA(&v);
    m.dwLength = sizeof m;
    GlobalMemoryStatus(&m);
    GetWindowsDirectoryA(wd, sizeof wd);
    GetSystemDirectoryA(sd, sizeof sd);

    tx(&t, "agent=%d\nproto=%d\nbootid=%08lx\nuptime_ms=%lu\ncrashed=%d\n", AGENT_VERSION,
       PROTO_VERSION, g_bootid, GetTickCount(), g_crashed);
    tx(&t, "winver=%lu.%lu.%lu %s\n", v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber & 0xFFFF,
       v.szCSDVersion);
    tx(&t, "windir=%s\nsysdir=%s\nexe=%s\n", wd, sd, g_exe);
    tx(&t, "cpu_mhz=%lu\ncpu_awake_idle_pct=%lu\n", g_clk.mhz, g_clk.awake_pct);
    tx(&t, "clk_raw=tsc %lu qpc %lu qpf %lu tick %lu idle_tsc %lu\n", (DWORD)g_clk.dtsc,
       (DWORD)g_clk.dqpc, (DWORD)g_clk.qpf, g_clk.dtick, (DWORD)g_clk.dtsc_idle);
    {
        char ip[32];
        local_ip(ip, sizeof ip);
        tx(&t, "ip=%s\n", ip);
    }
    tx(&t, "mem_total_kb=%lu\nmem_avail_kb=%lu\n", m.dwTotalPhys >> 10, m.dwAvailPhys >> 10);
    if (GetDiskFreeSpaceA("C:\\", &spc, &bps, &fc, &tc))
        tx(&t, "disk_free_kb=%lu\n", (DWORD)(((unsigned long long)spc * bps * fc) >> 10));
    tx(&t, "ring=%s\nring_head=%lu\nstream=%d\nlost_total=%lu\n", g_ring ? "ok" : "brak",
       g_ring ? (DWORD)g_ring->head : 0, g_stream, (DWORD)(g_lost_total + g_lost));
    if (g_ring)
        tx(&t, "hal_mode=%lu\nhal_inits=%lu\nhal_slots=%lu\nhal_events=%lu\n",
           (DWORD)g_ring->hal_mode, (DWORD)g_ring->hal_inits, (DWORD)g_ring->hal_slots,
           (DWORD)g_ring->events);
    hal_modules(&t);
    hdr_begin(&h, "OK");
    send_msg(s, &h, buf, (unsigned)t.n);
}

/* ---------- polecenia plikowe ---------- */

/* Pomija dane polecenia, gdy nie da się ich zapisać. */
static int drain(RD *r, unsigned len)
{
    char tmp[4096];
    while (len) {
        unsigned k = len > sizeof tmp ? sizeof tmp : len;
        if (rd_bytes(r, tmp, (int)k) < 0)
            return -1;
        len -= k;
    }
    return 0;
}

static int cmd_put(RD *r, const char *path, unsigned len)
{
    char tmp[MAX_PATH + 8], chunk[8192];
    HANDLE h;
    DWORD err = 0, w;
    unsigned left = len;

    if (len > PAYLOAD_MAX)
        return -1;                      /* nie da się sensownie odpowiedzieć: zrywamy */
    wsprintfA(tmp, "%s.tmp", path);
    h = CreateFileA(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        err = GetLastError();
    while (left) {
        unsigned k = left > sizeof chunk ? sizeof chunk : left;
        if (rd_bytes(r, chunk, (int)k) < 0) {
            if (h != INVALID_HANDLE_VALUE) {
                CloseHandle(h);
                DeleteFileA(tmp);
            }
            return -1;
        }
        if (!err && (!WriteFile(h, chunk, k, &w, NULL) || w != k))
            err = GetLastError() ? GetLastError() : 1;
        left -= k;
    }
    if (h != INVALID_HANDLE_VALUE) {
        if (!err && !FlushFileBuffers(h))
            err = GetLastError();
        CloseHandle(h);
    }
    if (!err && GetFileAttributesA(path) != 0xFFFFFFFF && !DeleteFileA(path))
        err = GetLastError();
    if (!err && !MoveFileA(tmp, path))
        err = GetLastError();
    if (err) {
        DeleteFileA(tmp);
        return send_err(r->s, "PUT", err);
    }
    log_msg("PUT %s (%lu B)", path, (DWORD)len);
    return send_ok(r->s);
}

/* GET: nagłówek "OK <len>", potem dane. */
static int cmd_get(SOCKET s, const char *path)
{
    char chunk[8192];
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD size, left, rd;
    HDR hd;
    if (h == INVALID_HANDLE_VALUE)
        return send_err(s, "GET", GetLastError());
    size = GetFileSize(h, NULL);
    if (size == 0xFFFFFFFF || size > PAYLOAD_MAX) {
        CloseHandle(h);
        return send_err(s, "GET: rozmiar", GetLastError());
    }
    hdr_begin(&hd, "OK");
    hdr_num(&hd, size);
    scat(hd.buf, "\n", sizeof hd.buf);
    if (send_all(s, hd.buf, slen(hd.buf)) < 0) {
        CloseHandle(h);
        return -1;
    }
    for (left = size; left;) {
        DWORD k = left > sizeof chunk ? sizeof chunk : left;
        if (!ReadFile(h, chunk, k, &rd, NULL) || rd != k) {
            /* długość już wysłana: jedyne uczciwe wyjście to zerwać połączenie */
            CloseHandle(h);
            return -1;
        }
        if (send_all(s, chunk, (int)k) < 0) {
            CloseHandle(h);
            return -1;
        }
        left -= k;
        idle();
    }
    CloseHandle(h);
    return 0;
}

static int cmd_list(SOCKET s, const char *dir)
{
    static char buf[32768];
    TXT t = {buf, 0, sizeof buf};
    char pat[MAX_PATH + 4];
    WIN32_FIND_DATAA fd;
    HANDLE f;
    HDR h;
    /* katalog: jego zawartość; inaczej ścieżka jako wzorzec (plik albo * i ?) */
    {
        DWORD at = GetFileAttributesA(dir);
        if (at != 0xFFFFFFFF && (at & FILE_ATTRIBUTE_DIRECTORY))
            wsprintfA(pat, "%s\\*.*", dir);
        else
            scpy(pat, dir, sizeof pat);
    }
    f = FindFirstFileA(pat, &fd);
    if (f == INVALID_HANDLE_VALUE)
        return send_err(s, "LIST", GetLastError());
    do {
        tx(&t, "%s\t%s\t%lu\t%lx\n", fd.cFileName, fd.cAlternateFileName[0] ? fd.cAlternateFileName : "-",
           fd.nFileSizeLow, fd.dwFileAttributes);
    } while (FindNextFileA(f, &fd));
    FindClose(f);
    hdr_begin(&h, "OK");
    return send_msg(s, &h, buf, (unsigned)t.n);
}

/* Nazwa 8.3 z pełną ścieżką (X:\KAT\PLIK.EXT): tylko takie rozumie WININIT.EXE. */
static int is_short_path(const char *p)
{
    int name = 0, ext = -1;
    if (!((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) || p[1] != ':' || p[2] != '\\')
        return 0;
    for (p += 3; *p; p++) {
        char c = *p;
        if (c == '\\') {
            if (!name)
                return 0;
            name = 0;
            ext = -1;
        } else if (c == '.') {
            if (ext >= 0 || !name)
                return 0;
            ext = 0;
        } else {
            const char *bad = "\"*+,/:;<=>?[]|";
            if ((unsigned char)c <= ' ')
                return 0;
            for (; *bad; bad++)
                if (*bad == c)
                    return 0;
            if (ext >= 0) {
                if (++ext > 3)
                    return 0;
            } else if (++name > 8) {
                return 0;
            }
        }
    }
    return name > 0;
}

static int cmd_replace(SOCKET s, const char *dst, const char *src)
{
    char ini[MAX_PATH + 16], d[MAX_PATH], sr[MAX_PATH];
    if (!is_short_path(dst) || !is_short_path(src))
        return send_err(s, "REPLACE: potrzebne pelne sciezki 8.3", 0);
    if (GetFileAttributesA(src) == 0xFFFFFFFF)
        return send_err(s, "REPLACE: brak zrodla", GetLastError());
    scpy(d, dst, sizeof d);
    scpy(sr, src, sizeof sr);
    CharUpperA(d);
    CharUpperA(sr);
    GetWindowsDirectoryA(ini, MAX_PATH);
    scat(ini, "\\WININIT.INI", sizeof ini);
    if (!WritePrivateProfileStringA("rename", d, sr, ini))
        return send_err(s, "REPLACE: WININIT.INI", GetLastError());
    WritePrivateProfileStringA(NULL, NULL, NULL, ini);
    log_msg("REPLACE %s=%s", d, sr);
    return send_ok(s);
}

static int cmd_run(SOCKET s, unsigned timeout, unsigned flags, const char *cwd, char *cmdline)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD code = 0, start;
    int timed_out = 0;
    HDR h;

    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    if (flags & 1)
        mark_set();
    if (!CreateProcessA(NULL, cmdline, NULL, NULL, FALSE, 0, NULL, cwd[0] ? cwd : NULL, &si, &pi)) {
        DWORD e = GetLastError();
        if (flags & 1)
            mark_clear();
        return send_err(s, "RUN: CreateProcess", e);
    }
    log_msg("RUN %s (limit %lu ms)", cmdline, (DWORD)timeout);
    CloseHandle(pi.hThread);
    g_child = 1;
    g_child_start = start = GetTickCount();
    while (WaitForSingleObject(pi.hProcess, 100) == WAIT_TIMEOUT) {
        idle();
        if (timeout && GetTickCount() - start > timeout) {
            TerminateProcess(pi.hProcess, 0xDEAD);
            WaitForSingleObject(pi.hProcess, 5000);
            timed_out = 1;
            break;
        }
    }
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    g_child = 0;
    if (flags & 1)
        mark_clear();
    hdr_begin(&h, "OK");
    hdr_num(&h, code);
    hdr_num(&h, (unsigned)timed_out);
    hdr_num(&h, GetTickCount() - start);
    log_msg("RUN koniec: kod %lu, limit %d", code, timed_out);
    return send_msg(s, &h, NULL, 0);
}

/* ---------- sesja ---------- */

/* Zwraca 1, gdy po zakończeniu sesji trzeba zrestartować system. */
static int session(SOCKET s)
{
    static RD r;
    char line[HDR_MAX];
    char *tok[MAX_TOK];
    HDR h;
    char t[32];

    r.s = s;
    r.pos = r.len = 0;
    hdr_begin(&h, "HELLO");
    hdr_num(&h, PROTO_VERSION);
    hdr_str(&h, g_token);
    hdr_num(&h, AGENT_VERSION);
    wsprintfA(t, "%08lx", g_bootid);
    hdr_str(&h, t);
    hdr_num(&h, GetTickCount());
    hdr_num(&h, (unsigned)g_crashed);
    {
        char name[64];
        DWORD n = sizeof name;
        if (!GetComputerNameA(name, &n))
            scpy(name, "?", sizeof name);
        hdr_str(&h, name);
    }
    if (send_msg(s, &h, NULL, 0) < 0)
        return 0;

    for (;;) {
        int nt = 0, ok = 1;
        unsigned len;
        char *p;
        const char *cmd;

        if (rd_line(&r, line, sizeof line, INFINITE) < 0)
            return 0;
        for (p = line; *p && nt < MAX_TOK;) {
            tok[nt++] = p;
            while (*p && *p != ' ')
                p++;
            if (*p)
                *p++ = 0;
        }
        if (nt < 2)
            return 0;
        for (int i = 0; i < nt; i++)
            dec(tok[i]);
        len = parse_u(tok[nt - 1], &ok);
        if (!ok)
            return 0;
        nt--;
        cmd = tok[0];

        if (!lstrcmpiA(cmd, "PING") && nt == 1) {
            hdr_begin(&h, "OK");
            hdr_num(&h, GetTickCount());
            ok = send_msg(s, &h, NULL, 0) == 0;
        } else if (!lstrcmpiA(cmd, "INFO") && nt == 1) {
            cmd_info(s);
        } else if (!lstrcmpiA(cmd, "PUT") && nt == 2) {
            ok = cmd_put(&r, tok[1], len) == 0;
            len = 0;
        } else if (!lstrcmpiA(cmd, "GET") && nt == 2) {
            ok = cmd_get(s, tok[1]) == 0;
        } else if (!lstrcmpiA(cmd, "LIST") && nt == 2) {
            ok = cmd_list(s, tok[1]) == 0;
        } else if (!lstrcmpiA(cmd, "DEL") && nt == 2) {
            ok = (DeleteFileA(tok[1]) ? send_ok(s) : send_err(s, "DEL", GetLastError())) == 0;
        } else if (!lstrcmpiA(cmd, "MKDIR") && nt == 2) {
            ok = (CreateDirectoryA(tok[1], NULL) || GetLastError() == ERROR_ALREADY_EXISTS
                  ? send_ok(s) : send_err(s, "MKDIR", GetLastError())) == 0;
        } else if (!lstrcmpiA(cmd, "COPY") && nt == 3) {
            ok = (CopyFileA(tok[1], tok[2], FALSE) ? send_ok(s) : send_err(s, "COPY", GetLastError())) == 0;
        } else if (!lstrcmpiA(cmd, "REPLACE") && nt == 3) {
            ok = cmd_replace(s, tok[1], tok[2]) == 0;
        } else if (!lstrcmpiA(cmd, "RUN") && nt == 5) {
            ok = cmd_run(s, parse_u(tok[1], NULL), parse_u(tok[2], NULL), tok[3], tok[4]) == 0;
        } else if (!lstrcmpiA(cmd, "MARK") && nt == 2) {
            if (parse_u(tok[1], NULL))
                mark_set();
            else
                mark_clear();
            ok = send_ok(s) == 0;
        } else if (!lstrcmpiA(cmd, "HALMODE") && nt == 2) {
            set_hal_mode(tok[1]);
            ok = send_ok(s) == 0;
        } else if (!lstrcmpiA(cmd, "STATS") && nt == 2) {
            ok = cmd_stats(s, parse_u(tok[1], NULL)) == 0;
        } else if (!lstrcmpiA(cmd, "HALEVENTS") && nt == 2) {
            if (g_ring) {
                g_ring->events = parse_u(tok[1], NULL);
                ok = send_ok(s) == 0;
            } else {
                ok = send_err(s, "HALEVENTS: brak pierscienia", 0) == 0;
            }
        } else if (!lstrcmpiA(cmd, "STREAM") && nt == 2) {
            g_stream = parse_u(tok[1], NULL) != 0;
            ok = send_ok(s) == 0;
        } else if (!lstrcmpiA(cmd, "REBOOT") && nt == 1) {
            send_ok(s);
            return 1;
        } else if (!lstrcmpiA(cmd, "BYE") && nt == 1) {
            send_ok(s);
            return 0;
        } else {
            if (len && drain(&r, len) < 0)
                return 0;
            len = 0;
            ok = send_err(s, "nieznane polecenie albo zla liczba pol", 0) == 0;
        }
        if (len && drain(&r, len) < 0)  /* polecenia bez danych: nadmiar pomijamy */
            return 0;
        if (!ok)
            return 0;
    }
}

/* Łączenie bez blokowania, z limitem 2 s (connect do wyłączonego hosta czekałby ~20 s).
 * W *why zostaje powód porażki: kod Winsocka albo 1 = brak odpowiedzi w 2 s. */
static SOCKET try_connect(int *why)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    u_long nb = 1;
    fd_set wr, ex;
    struct timeval tv = {2, 0};
    int k;
    *why = 0;
    if (s == INVALID_SOCKET) {
        *why = WSAGetLastError();
        return s;
    }
    ioctlsocket(s, FIONBIO, &nb);
    if (connect(s, (struct sockaddr *)&g_mac, sizeof g_mac) != 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
        *why = WSAGetLastError();
        closesocket(s);
        return INVALID_SOCKET;
    }
    FD_ZERO(&wr);
    FD_ZERO(&ex);
    FD_SET(s, &wr);
    FD_SET(s, &ex);
    k = select(0, NULL, &wr, &ex, &tv);
    if (k <= 0 || FD_ISSET(s, &ex) || !FD_ISSET(s, &wr)) {
        int err = 0, len = sizeof err;
        if (k == 0)
            *why = 1;
        else if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &len) == 0 && err)
            *why = err;
        else
            *why = k < 0 ? WSAGetLastError() : 2;
        closesocket(s);
        return INVALID_SOCKET;
    }
    nb = 0;
    ioctlsocket(s, FIONBIO, &nb);
    {
        int one = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
    }
    return s;
}

static void wait_ms(DWORD ms)
{
    DWORD start = GetTickCount();
    while (GetTickCount() - start < ms) {
        idle();
        Sleep(50);
    }
}

static void agent_main(void)
{
    WSADATA wd;
    LARGE_INTEGER q;

    log_trim();
    QueryPerformanceCounter(&q);
    g_bootid = (DWORD)q.LowPart ^ (GetTickCount() << 12) ^ GetCurrentProcessId();
    crash_check();
    ring_open();
    if (WSAStartup(MAKEWORD(1, 1), &wd)) {
        log_msg("WSAStartup blad");
        return;
    }
    g_usock = socket(AF_INET, SOCK_DGRAM, 0);
    /* Stanowisko testowe nie może zasnąć ani wygasić ekranu: uśpienie przerwało przebieg
     * Quake 3, a przy wygaszonym ekranie DirectDraw i pamięć karty zachowują się inaczej
     * (docs/07, G3). Stan trwa, dopóki żyje ten wątek, czyli cały czas pracy agenta. */
    if (!SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED))
        log_msg("SetThreadExecutionState nieudane");
    log_msg("start: agent %d, Mac %s:%d (UDP %d), bootid %08lx", AGENT_VERSION, g_host, g_port, g_udp, g_bootid);

    for (;;) {
        static unsigned fails;
        SOCKET s;
        int why;
        if (!g_mac.sin_addr.s_addr && !resolve_mac()) {
            wait_ms(5000);
            continue;
        }
        s = try_connect(&why);
        if (s == INVALID_SOCKET) {
            if (fails++ % 30 == 0) {
                char ip[32];
                local_ip(ip, sizeof ip);
                log_msg("laczenie nieudane (proba %lu, powod %d, moj adres %s)", (DWORD)fails, why, ip);
            }
            wait_ms(1000);
            continue;
        }
        log_msg("polaczony z Makiem (po %lu nieudanych probach)", (DWORD)fails);
        fails = 0;
        if (session(s)) {
            closesocket(s);
            log_msg("REBOOT");
            ExitWindowsEx(EWX_REBOOT | EWX_FORCE, 0);
            for (;;)
                wait_ms(1000);
        }
        closesocket(s);
        log_msg("rozlaczony");
        wait_ms(300);
    }
}

void WinMainCRTStartup(void)
{
    const char *cl = GetCommandLineA();
    HANDLE mtx;

    GetModuleFileNameA(NULL, g_exe, sizeof g_exe);
    /* argumenty: tylko --uninstall; reszta konfiguracji idzie przez AGENT.INI */
    if (cl) {
        const char *p = cl;
        for (; *p; p++)
            if (p[0] == '-' && p[1] == '-' && !lstrcmpiA(p, "--uninstall")) {
                uninstall();
                ExitProcess(0);
            }
    }
    if (!config_load()) {
        if (!install())
            ExitProcess(0);
        config_load();
    }
    mtx = CreateMutexA(NULL, FALSE, "TridAgentMutex");
    if (mtx && GetLastError() == ERROR_ALREADY_EXISTS)
        ExitProcess(0);
    agent_main();
    ExitProcess(0);
}
