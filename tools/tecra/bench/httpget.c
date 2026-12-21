/*
 * HTTPGET.EXE wynik host ścieżka [port]
 *
 * Pomiar pobierania przez stos TCP/IP Windows (Winsock 1.1): jedno żądanie HTTP/1.0 GET, treść
 * jest odrzucana. Do wyniku: adres serwera, czas do pierwszego bajtu, postęp co sekundę,
 * liczba bajtów, czas i średnia prędkość. Którędy idzie ruch, decyduje tablica tras
 * (HWPREF.EXE inet kieruje internet przez Wi-Fi). Limit: 30 s bez danych, 300 s razem.
 * Kod wyjścia: 0 OK, 2 argumenty, 3 Winsock, 4 plik wyniku, 5 nazwa, 6 połączenie,
 * 7 wysłanie, 8 przerwa w danych, 9 limit czasu całości.
 */
#include "bench.h"
#include <winsock.h>

static char buf[16384];

static DWORD num(const char *t)
{
    DWORD v = 0;
    while (*t >= '0' && *t <= '9')
        v = v * 10 + (DWORD)(*t++ - '0');
    return v;
}

static void fin(int code)
{
    out("koniec: %d\r\n", code);
    bench_close();
    WSACleanup();
    ExitProcess(code);
}

void WinMainCRTStartup(void)
{
    char *p = bench_args(), *dst = next_arg(&p), *host = next_arg(&p), *path = next_arg(&p), *port = next_arg(&p);
    WSADATA wd;
    struct hostent *he;
    struct sockaddr_in sa;
    SOCKET s;
    LONGLONG t0, t1 = 0, last;
    DWORD total = 0, mark_bytes = 0, ms;
    int n, len, code = 0;

    if (!dst || !host || !path)
        ExitProcess(2);
    if (WSAStartup(0x0101, &wd))
        ExitProcess(3);
    if (bench_open(dst))
        ExitProcess(4);
    he = gethostbyname(host);
    if (!he || he->h_addrtype != AF_INET)
        fin(5);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((u_short)(port ? num(port) : 80));
    memcpy(&sa.sin_addr, he->h_addr_list[0], 4);
    out("serwer %s = %u.%u.%u.%u\r\n", host, (BYTE)he->h_addr_list[0][0], (BYTE)he->h_addr_list[0][1],
        (BYTE)he->h_addr_list[0][2], (BYTE)he->h_addr_list[0][3]);
    s = socket(AF_INET, SOCK_STREAM, 0);
    t0 = now();
    if (s == INVALID_SOCKET || connect(s, (struct sockaddr *)&sa, sizeof sa))
        fin(6);
    out("polaczenie: %u ms\r\n", us(now() - t0) / 1000);
    len = wsprintfA(buf, "GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: httpget\r\nConnection: close\r\n\r\n",
                    path, host);
    if (send(s, buf, len, 0) != len)
        fin(7);
    t0 = last = now();
    for (;;) {
        fd_set rs;
        struct timeval tv = { 30, 0 };
        FD_ZERO(&rs);
        FD_SET(s, &rs);
        if (select(0, &rs, NULL, NULL, &tv) <= 0) {
            code = 8;
            break;
        }
        n = recv(s, buf, sizeof buf, 0);
        if (n <= 0)
            break;
        if (!total)
            t1 = now();
        total += n;
        if (us(now() - last) >= 1000000) {
            out("  +%u s: %u B, ostatnia sekunda %u B\r\n", us(now() - t0) / 1000000, total, total - mark_bytes);
            mark_bytes = total;
            last = now();
        }
        if (us(now() - t0) > 300000000u) {
            code = 9;
            break;
        }
    }
    ms = us(now() - t0) / 1000;
    closesocket(s);
    out("pierwszy bajt po %u ms\r\n", t1 ? us(t1 - t0) / 1000 : 0);
    out("razem %u B w %u ms = %u B/s\r\n", total, ms, ms ? (DWORD)((unsigned long long)total * 1000 / ms) : 0);
    fin(code);
}
