/* Wspólne funkcje programów testowych (bench.h). Kod własny. */
#include "bench.h"
#include "tridev.h"

static HANDLE g_out = INVALID_HANDLE_VALUE;
static TRIDEV_RING *g_ring;
static LARGE_INTEGER g_qpf;
static char g_cmd[512];

void out(const char *fmt, ...)
{
    char buf[512];
    DWORD n, w;
    va_list ap;

    if (g_out == INVALID_HANDLE_VALUE)
        return;
    va_start(ap, fmt);
    n = (DWORD)wvsprintfA(buf, fmt, ap);
    va_end(ap);
    WriteFile(g_out, buf, n, &w, NULL);
}

void mark(DWORD test)
{
    DWORD n;
    TRIDEV_REC *r;
    unsigned long long t;

    if (!g_ring)
        return;
    __asm__ __volatile__("rdtsc" : "=A"(t));
    n = __atomic_fetch_add(&g_ring->head, 1, __ATOMIC_RELAXED);
    r = &g_ring->rec[n & (TRIDEV_COUNT - 1)];
    r->type = TRIDEV_T_MARK;
    r->tsc_lo = (DWORD)t;
    r->tsc_hi = (DWORD)(t >> 32);
    r->a = test;
    r->b = r->c = r->d = 0;
    __atomic_store_n(&r->seq, n + 1, __ATOMIC_RELEASE);
    g_ring->last_mark = test;
}

int bench_ring(void)
{
    return g_ring != NULL;
}

void *bench_ring_ptr(void)
{
    return g_ring;
}

static void ring_open(void)
{
    HANDLE m = OpenFileMappingA(FILE_MAP_WRITE, FALSE, TRIDEV_NAME);
    TRIDEV_RING *r;

    if (!m)
        return;
    r = (TRIDEV_RING *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    if (r && r->magic == TRIDEV_MAGIC && r->version == TRIDEV_VERSION && r->count == TRIDEV_COUNT)
        g_ring = r;
}

LONGLONG now(void)
{
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return t.QuadPart;
}

DWORD bench_qpf(void)
{
    return (DWORD)g_qpf.QuadPart;
}

DWORD us(LONGLONG dt)
{
    return (DWORD)(dt * 1000000 / g_qpf.QuadPart);
}

int bench_open(const char *path)
{
    g_out = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS,
                        FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_out == INVALID_HANDLE_VALUE)
        return -1;
    QueryPerformanceFrequency(&g_qpf);
    ring_open();
    return 0;
}

void bench_close(void)
{
    if (g_out != INVALID_HANDLE_VALUE)
        CloseHandle(g_out);
    g_out = INVALID_HANDLE_VALUE;
}

char *bench_args(void)
{
    char *p = g_cmd;

    lstrcpynA(g_cmd, GetCommandLineA(), sizeof g_cmd);
    if (*p == '"') {                            /* nazwa programu w cudzysłowie */
        p++;
        while (*p && *p != '"')
            p++;
        if (*p)
            p++;
    } else {
        while (*p && *p != ' ')
            p++;
    }
    return p;
}

char *next_arg(char **p)
{
    char *s = *p, *r;

    while (*s == ' ')
        s++;
    if (!*s)
        return NULL;
    r = s;
    while (*s && *s != ' ')
        s++;
    if (*s)
        *s++ = 0;
    *p = s;
    return r;
}
