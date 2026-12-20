/*
 * Wspólne funkcje programów testowych (tools/tecra/bench): plik wyników, zegar
 * QueryPerformanceCounter, znaczniki w pierścieniu HAL-a (tools/tecra/tridev.h),
 * argumenty wiersza poleceń. Bez CRT.
 */
#ifndef BENCH_H
#define BENCH_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

/* Otwiera plik wyników (nadpisuje), mierzy częstotliwość QPC, szuka pierścienia.
 * 0 = OK, -1 = nie da się utworzyć pliku. */
int bench_open(const char *path);
void bench_close(void);

void out(const char *fmt, ...);        /* wvsprintfA do pliku wyników */
void mark(DWORD test);                 /* TRIDEV_T_MARK w pierścieniu, jeśli jest */
int bench_ring(void);                  /* 1: pierścień dostępny */
void *bench_ring_ptr(void);            /* TRIDEV_RING * albo NULL */

LONGLONG now(void);                    /* licznik QPC */
DWORD bench_qpf(void);
DWORD us(LONGLONG dt);                 /* mikrosekundy z różnicy liczników QPC */

/* Argumenty: kopia wiersza poleceń bez nazwy programu; next_arg zwraca kolejne słowo
 * (bez cudzysłowów, więc ścieżki bez spacji) albo NULL. */
char *bench_args(void);
char *next_arg(char **p);

#endif
