/*
 * HERMT.EXE wynik port(hex) id
 * HERMT.EXE wynik port(hex) mon|assocTMP|blind000|blind010|blind020|matrix|odbior|czas|predk siec
 * HERMT.EXE wynik port(hex) wpa2 siec plik-klucza [predkosc [odbior]]
 *   siec = adres routera (12 cyfr hex) albo s i nazwa sieci zapisana szesnastkowo
 *
 * Test karty Hermes bezpośrednio przez porty I/O, z odpytywaniem, bez przerwań.
 * Wymaga, żeby żaden sterownik nie używał karty (docs/04-testy-hermes.md), a Windows
 * przydzielił jej porty. Nadaje tylko tryb assoc,
 * wyłącznie do własnego routera i na jego kanale.
 *   id   INIT, potem odczyt rekordów 0xFC00-0xFCFF i 0xFD00-0xFDFF (tylko odczyt)
 *   mon  nasłuch: po 1,5 s na każdym dozwolonym kanale szuka własnego routera (bajty 1-4
 *        BSSID równe bajtom 1-4 podanego adresu albo ta nazwa sieci), potem na jego kanale zbiera do 12 ramek
 *        z bitem Protected (najwyżej 60 s). Z obcych sieci tylko liczby ramek; z własnej
 *        nagłówek i 8 bajtów nagłówka szyfrowania, bez treści.
 *   assoc  jak zwykły klient WPA2 bez hasła: uwierzytelnienie otwarte, asocjacja z elementem
 *        RSN (CCMP, PSK), czeka na pierwszą ramkę EAPOL i żegna się (deauth). Najwyżej
 *        3 próby każdej ramki. Nazwa sieci z beaconu, nie trafia do wyniku.
 *        TMP: T = typ portu (1-6), M = nasłuch: 0 nie, 1 przed
 *        ENABLE, 2 po ENABLE; P = odbiór wszystkich ramek 0/1
 *        w czasie asocjacji; szukanie sieci zawsze jak w mon (311).
 *   blind  port typu 3 bez nasłuchu: auth i asocjacja bez czekania na odpowiedzi, których
 *        firmware nie oddaje; potem 4 s czekania na EAPOL. 010: tuż po nadaniu asocjacji
 *        włącza nasłuch; 020: tak samo, ale przez DISABLE i ENABLE. Każda ramka raz.
 *   odbior bierny: czy firmware oddaje cudzo zaszyfrowane ramki grupowe własnego routera
 *        w kolejnych ustawieniach (nasłuch, odbiór wszystkich, WEP włączony ze znanym kluczem).
 *   predk  które zestawy prędkości punkt dostępu przyjmuje w asocjacji (bez hasła).
 *   czas   czy karta z włączonym WEP szyfruje nasze ramki: WEP dodaje 8 bajtów, czyli 64 us
 *        przy 1 Mb/s. Po 30 ramek do własnego routera, najkrótszy czas i mediana.
 *   matrix kilka ramek EAPOL-Start do własnego routera (port 3): nadawanie z bufora hosta
 *        i z kopii karty, z pilnowaniem adresu 1 i bez; ślad zdarzeń.
 *   wpa2   asocjacja jak blind000, uzgodnienie kluczy WPA2-PSK (plik-klucza: 32 bajty PMK,
 *        kasowany zaraz po odczycie), potem zaszyfrowane DHCPDISCOVER i odbiór przez 6 s.
 *        Kluczy i treści ramek nie zapisuje. predkosc: 0 = automatyczna,
 *        1 = stale 1 Mb/s. odbior po uzgodnieniu: n = bez zmian, p = odbiór wszystkich ramek
 *        od początku, w = odbiór wszystkich i WEP w karcie od
 *        początku (firmware oddaje wtedy ramki CCMP, program cofa RC4), x = jak w, ale bez odbioru
 *        wszystkich i z bitem NOCRYPT w ramkach danych, y = jak x, ale zamiast bitu WEP
 *        wyłączany na czas nadawania danych, z = uzgodnienie bez WEP, potem port włączony od
 *        nowa z WEP, m = nasłuch między pytaniami,
 *        e = próba bitu Protected w wiadomości 2, potem pytania EAPOL szyfrem i jawnie;
 *        r = jak e, ale potem DHCP i ARP, szyfrowane ramki przez wymuszoną powtórkę;
 *        f = kontrola: jawna wiadomość 2 przez wymuszoną powtórkę, koniec po uzgodnieniu;
 *        g = wpis bitu na krawędzi okna (64-73 us): czas każdej wiadomości 2 i reakcja na nią;
 *        t = jak m, ale zgłaszamy oszczędzanie energii i patrzymy na TIM w beaconach;
 *        i = po uzgodnieniu DHCP, ARP bramy, DNS (google.pl) i 4 pingi jak w Windows,
 *        wszystko przez kartę Wi-Fi (CCMP), bez stosu TCP/IP Windows;
 *        wielka litera: to samo, a bit Protected dopisywany w buforze po zleceniu,
 *        już bez nadawania: nadawanie w nasłuchu zawiesiło firmware karty (INIT nie działał
 *        do restartu komputera).
 * Kod wyjścia: 0 OK, 2 argumenty, 4 plik wyniku, 5 brak karty pod portem, 6 INIT nieudany,
 * 7 błąd włączenia nasłuchu, 8 nie znaleziono routera,
 * 10 brak bufora, 11 brak odpowiedzi na auth, 12 brak odpowiedzi na asocjację,
 * 13 odmowa, 14 brak EAPOL,
 * 15 uzgodnienie kluczy nieudane, 16 nic nie odszyfrowano,
 * 17 DHCP nieudane, 18 brama nie odpowiada na ARP, 19 DNS nieudany, 20 brak odpowiedzi na ping.
 */
#include "bench.h"
#include "hermes.h"
#include "../../../lib/wpa2.h"

static int m2_bit, eap_test;            /* próba bitu Protected w wiadomości 2; pytania EAPOL */
static int use_pm, hold, quiet;          /* PM w ramkach; bez rozłączania; bez wypisywania */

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

/* Czeka najwyżej lim_us, aż (rejestr & maska) == wartość; -1 = limit czasu. */
static int wait_reg(int r, WORD mask, WORD val, DWORD lim_us)
{
    LONGLONG t0 = now();
    do {
        if ((rd(r) & mask) == val)
            return 0;
    } while (us(now() - t0) < lim_us);
    return -1;
}

/* 0 = OK; >0 = kod błędu z karty; -1 nie przyjęła, -2 nie skończyła. */
static int cmd(WORD c, WORD p0, DWORD lim_us)
{
    WORD st;

    if (wait_reg(HR_CMD, HC_BUSY, 0, 100000))
        return -1;
    wr(HR_EVACK, HEV_CMD);
    wr(HR_P2, 0);
    wr(HR_P1, 0);
    wr(HR_P0, p0);
    wr(HR_CMD, c);
    if (wait_reg(HR_CMD, HC_BUSY, 0, lim_us))
        return -1;
    if (wait_reg(HR_EVSTAT, HEV_CMD, HEV_CMD, lim_us))
        return -2;
    st = rd(HR_STATUS);
    wr(HR_EVACK, HEV_CMD);
    return (st & HS_RESULT) >> 8;
}

static DWORD n_seek_err;

static int seek(WORD id, WORD off)      /* błąd dostępu bywa przejściowy: do 20 prób */
{
    int k;

    for (k = 0; k < 20; k++) {
        if (wait_reg(HR_OFFSET0, HO_BUSY, 0, 20000))
            return -1;
        wr(HR_SELECT0, id);
        wr(HR_OFFSET0, off);
        if (wait_reg(HR_OFFSET0, HO_BUSY, 0, 20000))
            return -1;
        if (!(rd(HR_OFFSET0) & HO_ERR))
            return 0;
        n_seek_err++;
    }
    return -2;
}

static int rid_word(WORD rid, WORD *v)
{
    int r = cmd(HCMD_ACCESS, rid, 100000);
    if (r || (r = seek(rid, 0)))
        return r;
    if (rd(HR_DATA0) < 2 || rd(HR_DATA0) != rid)
        return -3;
    *v = rd(HR_DATA0);
    return 0;
}

static int rid_set(WORD rid, WORD v)
{
    int r = seek(rid, 0);
    if (r)
        return r;
    wr(HR_DATA0, 2);
    wr(HR_DATA0, rid);
    wr(HR_DATA0, v);
    return cmd(HCMD_ACCESS | HCMD_WRITE, rid, 100000);
}

static int rid_mac(WORD rid, const BYTE *a)
{
    int i, r = seek(rid, 0);
    if (r)
        return r;
    wr(HR_DATA0, 4);
    wr(HR_DATA0, rid);
    for (i = 0; i < 6; i += 2)
        wr(HR_DATA0, a[i] | a[i + 1] << 8);
    return cmd(HCMD_ACCESS | HCMD_WRITE, rid, 100000);
}

/* Znane klucze WEP 40-bit: klucz k to pięć bajtów 0x11 * (k + 1). Tylko RAM karty. */
static int rid_wepkeys(void)
{
    int k, i, r = seek(HRID_WEPKEYS, 0);
    if (r)
        return r;
    wr(HR_DATA0, 33);
    wr(HR_DATA0, HRID_WEPKEYS);
    for (k = 1; k <= 4; k++) {
        wr(HR_DATA0, 5);
        for (i = 0; i < 14; i += 2)
            wr(HR_DATA0, (WORD)(i < 4 ? 0x1111 * k : i == 4 ? 0x11 * k : 0));
    }
    return cmd(HCMD_ACCESS | HCMD_WRITE, HRID_WEPKEYS, 100000);
}

/* ---------- nasłuch ---------- */

static BYTE own[6];
static DWORD n_all, n_crc, n_undecr, n_type[4], n_prot, n_own, n_own_prot;
static int own_chan;                    /* kanał z beaconu własnego routera */
static int ie_done;
static BYTE ssid[34], bssid[6];         /* ssid: gotowy element (typ, długość, nazwa) */
static int use_mon = 1, use_port = 3, use_prom = 1, use_rate, blind, do_wpa2, rx_mode, use_wep;
static BYTE want_ssid[34];              /* element z szukaną nazwą; [1] = 0: szukamy po adresie */
static int have_bss;
static BYTE rates1[34], rates2[34];     /* elementy prędkości z beaconu */

static void rd_bytes(BYTE *b, int n)    /* n parzyste */
{
    int i;
    for (i = 0; i < n; i += 2) {
        WORD v = rd(HR_DATA0);
        b[i] = (BYTE)v;
        b[i + 1] = (BYTE)(v >> 8);
    }
}

static void hexs(const char *name, const BYTE *b, int n)
{
    char line[200], *o = line;
    int i;
    for (i = 0; i < n && i < 60; i++)
        o += wsprintfA(o, " %02x", b[i]);
    *o = 0;
    out("%s%s\r\n", name, line);
}

/* Beacon własnego routera: kanał, prędkości, RSN. Nazwy sieci nie zapisujemy. */
static void beacon(WORD fid, WORD len)
{
    static BYTE b[512];
    int n = len > 512 ? 512 : (len + 1) & ~1, i;

    if (seek(fid, HRX_DATA))
        return;
    rd_bytes(b, n);
    for (i = 12; i + 2 <= n && i + 2 + b[i + 1] <= n; i += 2 + b[i + 1]) {
        if (b[i] == 0 && b[i + 1] && b[i + 1] <= 32)
            memcpy(ssid, b + i, 2 + b[i + 1]);
        if (b[i] == 1 && b[i + 1] <= 8)
            memcpy(rates1, b + i, 2 + b[i + 1]);
        if (b[i] == 50 && b[i + 1] <= 8)
            memcpy(rates2, b + i, 2 + b[i + 1]);
        if (b[i] == 3 && b[i + 1] == 1)
            own_chan = b[i + 2];
        if (ie_done)
            continue;
        if (b[i] == 1)
            hexs("  predkosci:", b + i + 2, b[i + 1]);
        if (b[i] == 50)
            hexs("  predkosci+:", b + i + 2, b[i + 1]);
        if (b[i] == 48)
            hexs("  RSN:", b + i + 2, b[i + 1]);
    }
    if (!ie_done)
        out("  beacon: len=%u, kanal %d, capab %02x%02x\r\n", len, own_chan, b[11], b[10]);
    ie_done = 1;
}

static void rx_one(int log)
{
    WORD fid = rd(HR_RXFID), st, fc, len;
    BYTE d[14], h[32], c[8];
    const BYTE *bss;
    int type, mine;

    if (seek(fid, HRX_STATUS))
        return;
    rd_bytes(d, 14);
    rd_bytes(h, 30);
    len = rd(HR_DATA0);
    st = d[0] | d[1] << 8;
    fc = h[0] | h[1] << 8;
    type = fc >> 2 & 3;
    n_all++;
    if (st & HRXS_BADCRC) {
        n_crc++;
        return;
    }
    if (st & HRXS_UNDECR)
        n_undecr++;
    n_type[type]++;
    if (fc & 0x4000)
        n_prot++;
    if (type == 1 || (fc & 0x0300) == 0x0300)
        return;
    bss = fc & 0x0100 ? h + 4 : fc & 0x0200 ? h + 10 : h + 16;
    if (want_ssid[1]) {
        static BYTE e[12 + 34];
        mine = have_bss && !memcmp(bss, bssid, 6);
        if (!have_bss && (fc & 0xFC) == 0x80 && len >= 12u + 2 + want_ssid[1] && !seek(fid, HRX_DATA)) {
            rd_bytes(e, sizeof e);
            mine = have_bss = !memcmp(e + 12, want_ssid, 2 + want_ssid[1]);
        }
    } else
        mine = bss[1] == own[1] && bss[2] == own[2] && bss[3] == own[3] && bss[4] == own[4];
    if (!mine)
        return;
    n_own++;
    if ((fc & 0xFC) == 0x80) {
        memcpy(bssid, h + 16, 6);
        beacon(fid, len);
        return;
    }
    if (type != 2 || !(fc & 0x4000))
        return;
    n_own_prot++;
    if (!log || seek(fid, HRX_DATA))
        return;
    rd_bytes(c, 8);
    out("  st=%04x fc=%04x %s len=%u sygnal=%02x/%02x rate=%u seq=%u naglowek:", st, fc,
        h[4] & 1 ? "grupowa" : "do stacji", len, d[6], d[7], d[8], (h[22] | h[23] << 8) >> 4);
    hexs("", c, 8);
    if (use_wep && !seek(fid, HRX_LEN)) {       /* okolice danych: co zostało z nagłówka i MIC */
        BYTE q[16];
        rd_bytes(q, 16);
        hexs("    przed danymi:", q, 16);
        if (!seek(fid, (WORD)(HRX_DATA + ((len - 4) & ~1)))) {
            rd_bytes(q, 16);
            hexs("    koniec danych (od len-4):", q, 16);
        }
    }
}

static int use_keys;                    /* 1: wpisać klucze WEP bez włączania WEP */
static WORD enc_rid, enc_val;           /* dodatkowy rekord ustawiany przed ENABLE (0 = żaden) */

static int port_on(int chan)
{
    int r;

    cmd(HCMD_DISABLE, 0, 500000);
    wr(HR_EVACK, 0xFFFF);
    if ((r = rid_set(HRID_PORTTYPE, (WORD)use_port)) || (r = rid_set(HRID_OWNCHAN, (WORD)chan)) ||
        (r = rid_set(HRID_PROMISC, (WORD)use_prom)) ||
        (blind && (r = rid_mac(HRID_WDSADDR, bssid))) ||
        (use_keys && (r = rid_wepkeys())) ||
        (enc_rid && (r = rid_set(enc_rid, enc_val))) ||
        (use_wep && ((r = rid_wepkeys()) || (r = rid_set(HRID_WEPON, 1)))) ||
        (use_rate && (r = rid_set(HRID_TXRATE, (WORD)use_rate))) || (use_mon == 1 && (r = cmd(HCMD_MONITOR, 0, 500000))) ||
        (r = cmd(HCMD_ENABLE, 0, 500000)) ||
        (use_mon == 2 && (r = cmd(HCMD_MONITOR, 0, 500000)))) {
        out("kanal %d: blad wlaczenia %d\r\n", chan, r);
        return r;
    }
    return 0;
}

static int listen(int chan, DWORD ms, DWORD want)
{
    LONGLONG t0 = now();
    int r = port_on(chan);

    if (r)
        return r;
    while (us(now() - t0) / 1000 < ms && (want ? n_own_prot < want : !own_chan)) {
        WORD ev = rd(HR_EVSTAT);
        if (ev & HEV_RX) {
            rx_one(want != 0);
            wr(HR_EVACK, HEV_RX);
        } else if (ev & (HEV_INFO | HEV_TX | HEV_TXEXC | HEV_ALLOC)) {
            wr(HR_EVACK, ev & (HEV_INFO | HEV_TX | HEV_TXEXC | HEV_ALLOC));
        } else
            Sleep(0);
    }
    cmd(HCMD_DISABLE, 0, 500000);
    return 0;
}

static void counts(const char *name, int chan)
{
    out("%s %d: ramek %u (zla suma %u, nieodszyfr. %u) zarz %u ster %u dane %u, Protected %u;"
        " wlasne %u, w tym Protected %u\r\n", name, chan, n_all, n_crc, n_undecr,
        n_type[0], n_type[1], n_type[2], n_prot, n_own, n_own_prot);
    n_all = n_crc = n_undecr = n_type[0] = n_type[1] = n_type[2] = n_prot = n_own = n_own_prot = 0;
}

/* ---------- asocjacja ---------- */

static BYTE me[6];
static WORD txfid;
static int tx_free;
/* Położenie słowa sterującego TX: 0 = 0x0C, a długość w 0x2C (firmware do 8.x); 1 = 0x2C, długość
 * tylko w nagłówku 802.3 (firmware 9.x); 2 = słowo w obu miejscach (próba). */
static int tx_lay;
/* Firmware w porcie typu 3 zeruje adres 1 ramek danych z ToDS. Sposoby obejścia:
 * 0 = poprawianie adresu w buforze aż do końca nadawania, 1 = podtyp Data+CF-Ack,
 * 2 = podtyp QoS Data, 3 = 0 i 1 razem. */
static int tx_var;
static void wr_bytes(const BYTE *b, int n);
static int tx_own;                      /* 1: nadawanie z bufora hosta, bez HCMD_RECLAIM */
static DWORD n_fix;

/* Firmware zeruje adres 1 raz, ok. 0,1 ms po zleceniu. Czekamy na tę zmianę, wpisujemy dobry
 * adres i więcej bufora nie dotykamy: ciągłe odpytywanie do końca nadawania wieszało kartę. */
static int tx_late;                     /* 1: bit Protected dopisywany razem z adresem 1 */
static int tx_nc;                       /* 1: HTXC_NOCRYPT w ramkach danych */
static int tx_retry;                    /* 1: pierwsza próba idzie pod adres zerowy, dobry adres i FC
                                         * wpisujemy w jej trakcie, więc wychodzą w powtórce */
static WORD fc_early;                   /* co wpisać w FC przy fc_at; 0 = FC z nagłówka */
static DWORD fc_us, fix_us;             /* kiedy naprawdę skończył się wpis FC i adresu */
static int fc_at = -1;                  /* >= 0: przy tx_late samo pole FC już tyle us po zleceniu */

static void guard_ra(WORD fid, const BYTE *hdr, int log)
{
    LONGLONG t = now();
    BYTE a[8];

    n_fix = 0;
    if (tx_retry) {
        while (us(now() - t) < 480)
            ;
        if (!(rd(HR_EVSTAT) & (HEV_TX | HEV_TXEXC)) && !seek(fid, HRX_HDR)) {
            wr_bytes(hdr, 10);
            n_fix++;
        }
        return;
    }
    if (tx_late && fc_at >= 0) {
        while (us(now() - t) < (DWORD)fc_at)
            ;
        fc_us = 0;
        if (!seek(fid, HRX_HDR)) {
            wr(HR_DATA0, fc_early ? fc_early : hdr[0] | hdr[1] << 8);
            fc_us = us(now() - t);
        }
    }
    while (us(now() - t) < 60)
        ;
    while (!(rd(HR_EVSTAT) & (HEV_TX | HEV_TXEXC)) && us(now() - t) < (tx_lay ? 20000u : 2000u)) {
        if (seek(fid, HRX_HDR))
            return;
        rd_bytes(a, 8);                         /* fc, czas, pierwsze 4 bajty adresu */
        if (!memcmp(a + 4, hdr + 4, 4))
            continue;
        if (seek(fid, HRX_HDR))
            return;
        wr_bytes(hdr, 10);                      /* fc, czas, adres 1 */
        fix_us = us(now() - t);
        n_fix++;
        if (log)
            out("    +%u us zmieniony adres (fc=%02x%02x), poprawiony\r\n", us(now() - t), a[1], a[0]);
        return;
    }
}
static BYTE g_h[30];                    /* nagłówek ostatniej ramki zwróconej przez wait_frame */
static int g_len, g_rate, any_data, n_exc;     /* g_rate: prędkość ostatniej ramki w 100 kb/s */
static DWORD n_ack, n_realloc, n_rts, n_cts, n_bss_data;
static DWORD n_to_me, n_retry, n_rx, n_log;
static LONGLONG t_start;

static void wr_bytes(const BYTE *b, int n)      /* n parzyste */
{
    int i;
    for (i = 0; i < n; i += 2)
        wr(HR_DATA0, b[i] | b[i + 1] << 8);
}

/* Ramka do własnego routera: zarządzająca (da = BSSID) albo dane przez router do da.
 * 0 = oddana karcie. */
static void make_hdr(BYTE h[30], WORD fc, const BYTE *da)
{
    memset(h, 0, 30);
    h[0] = (BYTE)fc;
    h[1] = (BYTE)(fc >> 8);
    h[2] = 0x3A;                                /* czas na ACK przy 1 Mb/s: 314 us */
    h[3] = 0x01;
    memcpy(h + 4, bssid, 6);
    memcpy(h + 10, me, 6);
    memcpy(h + 16, da, 6);
}

static void wait_reg2(void)             /* koniec nadawania, udany albo nie */
{
    LONGLONG t = now();
    while (!(rd(HR_EVSTAT) & (HEV_TX | HEV_TXEXC)) && us(now() - t) < 60000)
        ;
}

static int buf_used;                    /* firmware 9.x: z tego bufora już nadano, drugi raz odmówi (127) */

static int new_buf(void)                 /* nowy bufor nadawczy; 0 = jest */
{
    int r = cmd(HCMD_ALLOC, 1600, 100000);

    if (r || (r = wait_reg(HR_EVSTAT, HEV_ALLOC, HEV_ALLOC, 100000)))
        return r;
    txfid = rd(HR_ALLOCFID);
    wr(HR_EVACK, HEV_ALLOC);
    tx_free = 1;
    buf_used = 0;
    return 0;
}

static int send_hdr(const BYTE h0[30], const BYTE *body, int len)
{
    static BYTE qb[1600];
    WORD ctl;
    BYTE h[30];
    int r, data = (h0[0] & 0x0C) == 8;

    memcpy(h, h0, 30);
    if (data && (tx_var == 1 || tx_var == 3))
        h[0] |= 0x10;
    if (data && tx_var == 2) {                  /* pole QoS (2 bajty) tuż przed treścią */
        h[0] |= 0x80;
        qb[0] = qb[1] = 0;
        memcpy(qb + 2, body, len);
        body = qb;
        len += 2;
    }

    if (!tx_free && !(tx_lay && tx_own))       /* 9.x z własnym buforem: i tak nowy bufor */
        return -10;
    if (tx_lay && tx_own && buf_used && (r = new_buf()))
        return r - 80;
    if (data && rx_mode == 'y' && (r = rid_set(HRID_WEPON, 0)))
        return r - 60;
    if (seek(txfid, 0)) {                       /* karta odmawia dostępu: nowy bufor */
        n_realloc++;
        if ((r = cmd(HCMD_ALLOC, 1600, 100000)))
            return r - 40;
        if (wait_reg(HR_EVSTAT, HEV_ALLOC, HEV_ALLOC, 100000))
            return -50;
        txfid = rd(HR_ALLOCFID);
        wr(HR_EVACK, HEV_ALLOC);
        if ((r = seek(txfid, 0)))
            return r - 20;
    }
    for (r = 0; r < HTX_CTRL; r += 2)
        wr(HR_DATA0, 0);
    ctl = HTXC_OK | HTXC_EXC | HTXC_80211 | (data && (rx_mode == 'x' || tx_nc) ? HTXC_NOCRYPT : 0);
    wr(HR_DATA0, tx_lay == 1 ? 0 : ctl);
    if (data && tx_late && h[1] & 0x40) {
        h[1] &= ~0x40;
        wr_bytes(h, 30);
        h[1] |= 0x40;
    } else
        wr_bytes(h, 30);
    wr(HR_DATA0, tx_lay ? ctl : (WORD)len);
    {
        BYTE e[14];
        memset(e, 0, sizeof e);
        memcpy(e, h + 4, 6);
        memcpy(e + 6, h + 10, 6);
        e[12] = (BYTE)(len >> 8);
        e[13] = (BYTE)len;
        wr_bytes(e, 14);
    }
    if ((r = seek(txfid, HRX_DATA)))
        return r - 30;
    wr_bytes(body, (len + 1) & ~1);
    tx_free = 0;
    r = cmd(tx_own ? HCMD_TX : HCMD_TX | HCMD_RECLAIM, txfid, 100000);
    buf_used = 1;
    if (!r && data && tx_own && (tx_var == 0 || tx_var == 3))
        guard_ra(txfid, h, use_port == 3 && !do_wpa2 && !quiet);
    if (data && rx_mode == 'y') {
        wait_reg2();
        int k = rid_set(HRID_WEPON, 1);
        if (!r && k)
            r = k - 70;
    }
    return r;
}

static int send_mgmt(WORD fc, const BYTE *body, int len)
{
    BYTE h[30];
    make_hdr(h, fc, bssid);
    return send_hdr(h, body, len);
}

/* Czeka na ramkę do nas od routera. Zwraca podtyp/typ (bajt 0 nagłówka), a w b początek
 * treści; dla danych tylko EAPOL. 0 = limit czasu. */
static DWORD n_bcn[2], n_tim_uni[2], n_tim_grp[2], n_tim_log;   /* [0] przed pytaniami, [1] po */
static int tim_phase;

static void tim(WORD fid, WORD len)     /* beacon własnego routera: co ma dla nas w buforze */
{
    static BYTE t[400];
    int i, k, n = len > 400 ? 400 : len & ~1, uni = 0;

    if (seek(fid, HRX_DATA))
        return;
    rd_bytes(t, n);
    for (i = 12; i + 2 <= n && i + 2 + t[i + 1] <= n; i += 2 + t[i + 1])
        if (t[i] == 5 && t[i + 1] >= 4) {
            n_bcn[tim_phase]++;
            for (k = 5; k < 2 + t[i + 1]; k++)
                uni |= t[i + k];
            n_tim_uni[tim_phase] += uni != 0;
            n_tim_grp[tim_phase] += t[i + 4] & 1;
            if ((uni || t[i + 4] & 1) && n_tim_log++ < 6) {
                out("  +%u ms ", us(now() - t_start) / 1000);
                hexs("TIM:", t + i + 2, t[i + 1]);
            }
            return;
        }
}

static int wait_frame(BYTE *b, int max, DWORD ms, BYTE want)
{
    LONGLONG t0 = now();

    while (us(now() - t0) / 1000 < ms) {
        WORD ev = rd(HR_EVSTAT);
        if (ev & HEV_ALLOC) {
            txfid = rd(HR_ALLOCFID);
            tx_free = 1;
            wr(HR_EVACK, HEV_ALLOC);
        }
        if (tx_own && ev & (HEV_TX | HEV_TXEXC)) {
            tx_free = 1;
        }
        if (ev & HEV_TX) {
            n_ack++;
            if (!any_data)
                out("  +%u ms nadano, jest ACK\r\n", us(now() - t_start) / 1000);
            wr(HR_EVACK, HEV_TX);
        }
        if (ev & HEV_TXEXC) {
            WORD f = rd(HR_TXFID);
            n_exc++;
            out("  +%u ms nadawanie nieudane, status %04x\r\n", us(now() - t_start) / 1000,
                seek(f, 0) ? 0xFFFF : rd(HR_DATA0));
            if (n_exc <= 2 && !seek(f, 0)) {
                BYTE q[60];
                rd_bytes(q, 60);
                hexs("  802.11:", q + 14, 32);
                out("  poprawek adresu: %u\r\n", n_fix);
            }
            wr(HR_EVACK, HEV_TXEXC);
        }
        if (ev & HEV_INFO)
            wr(HR_EVACK, HEV_INFO);
        if (ev & HEV_RX) {
            WORD fid = rd(HR_RXFID), st, len;
            BYTE h[30];
            int hit = 0;
            n_rx++;
            if (!seek(fid, 0)) {
                BYTE d[14];
                rd_bytes(d, 14);
                st = d[0] | d[1] << 8;
                {
                    rd_bytes(h, 30);
                    len = rd(HR_DATA0);
                    if (any_data && !(st & HRXS_BADCRC)) {
                        n_rts += h[0] == 0xB4 && !memcmp(h + 4, me, 6);
                        n_cts += h[0] == 0xC4 && !memcmp(h + 4, bssid, 6);
                        n_bss_data += (h[0] & 0x0C) == 8 && !memcmp(h + 10, bssid, 6);
                    }
                    if (any_data && h[0] == 0x80 && !(st & HRXS_BADCRC) && !memcmp(h + 10, bssid, 6))
                        tim(fid, len);
                    if (!(st & HRXS_BADCRC) && !memcmp(h + 10, bssid, 6) &&
                        (!memcmp(h + 4, me, 6) || (any_data && h[4] & 1 && (h[0] & 0x0C) == 8))) {
                        memcpy(g_h, h, 30);
                        g_len = len;
                        g_rate = d[8];
                        n_to_me++;
                        n_retry += h[1] >> 3 & 1;
                        if (n_log++ < 40)
                            out("  +%u ms od routera: fc=%02x%02x st=%04x %u kb/s len=%u seq=%u\r\n",
                                us(now() - t_start) / 1000, h[1], h[0], st, d[8] * 100, len,
                                (h[22] | h[23] << 8) >> 4);
                        if (!seek(fid, HRX_DATA)) {
                            memset(b, 0, max);
                            rd_bytes(b, len > max ? max : (len + 1) & ~1);
                            if (h[0] == 0x10)
                                out("  odpowiedz na asocjacje: status %u\r\n", b[2] | b[3] << 8);
                            if ((h[0] == 0xC0 || h[0] == 0xA0) && !(h[1] & 8))
                                out("  rozlaczenie, powod %u\r\n", b[0] | b[1] << 8);
                            hit = h[0] == want || h[0] == 0xC0 || h[0] == 0xA0;
                            if (want == 0x08 && (h[0] & 0x0C) == 0x08)
                                hit = any_data || (b[6] == 0x88 && b[7] == 0x8E);
                        }
                    }
                }
            }
            wr(HR_EVACK, HEV_RX);
            if (hit)
                return h[0];
        } else if (!ev)
            Sleep(0);
    }
    return 0;
}

static const BYTE rsn[22] = {
    48, 20, 1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 2, 0, 0
};

/* ---------- uzgodnienie kluczy i ruch zaszyfrowany ---------- */

static BYTE pmk[32];
static BYTE fr[2400], fb[2400];

static const BYTE llc_eapol[8] = { 0xAA, 0xAA, 3, 0, 0, 0, 0x88, 0x8E };

static BYTE *key_only;

/* Ramka EAPOL-Key (wiadomość 2 albo 4). k: od początku EAPOL. */
static int send_key(WORD info, const BYTE *replay, const BYTE *nonce, const BYTE *data, int dlen,
                    const BYTE *kck)
{
    BYTE b[8 + 99 + 32], *k = b + 8, h[30], mic[20];

    memset(b, 0, sizeof b);
    memcpy(b, llc_eapol, 8);
    k[0] = 1;
    k[1] = 3;
    k[3] = (BYTE)(95 + dlen);
    k[4] = 2;
    k[5] = (BYTE)(info >> 8);
    k[6] = (BYTE)info;
    memcpy(k + 9, replay, 8);
    if (nonce)
        memcpy(k + 17, nonce, 32);
    k[98] = (BYTE)dlen;
    if (dlen)
        memcpy(k + 99, data, dlen);
    hmac_sha1(kck, 16, k, 99 + dlen, mic);
    memcpy(k + 81, mic, 16);
    if (key_only) {                             /* samo zbudowanie treści */
        memcpy(key_only, b, 8 + 99 + dlen);
        return 8 + 99 + dlen;
    }
    make_hdr(h, m2_bit ? 0x4108 : 0x0108, bssid);
    return send_hdr(h, b, 8 + 99 + dlen);
}

static int send_enc(const AES *tk, BYTE pn[6], const BYTE *da, const BYTE *llc, int len)
{
    static BYTE e[700];
    BYTE h[30];
    int i;

    for (i = 0; i < 6 && !++pn[i]; i++)
        ;
    make_hdr(h, use_pm ? 0x5108 : 0x4108, da);
    return send_hdr(h, e, ccmp_seal(tk, h, pn, 0, llc, len, e));
}

static WORD ipsum(const BYTE *p, int n)
{
    DWORD s = 0;
    for (; n > 0; n -= 2, p += 2)
        s += p[0] << 8 | p[1];
    while (s >> 16)
        s = (s & 0xFFFF) + (s >> 16);
    return (WORD)~s;
}

static int dhcp_discover(BYTE *b, int bcast)    /* LLC + IP + UDP + DHCP */
{
    static const BYTE opt[] = { 99, 130, 83, 99, 53, 1, 1, 55, 3, 1, 3, 6, 255 };
    BYTE *ip = b + 8, *u = ip + 20, *d = u + 8;
    WORD c;

    memset(b, 0, 336);
    b[0] = b[1] = 0xAA; b[2] = 3; b[6] = 8;
    ip[0] = 0x45; ip[2] = 328 >> 8; ip[3] = 328 & 255; ip[8] = 64; ip[9] = 17;
    memset(ip + 16, 255, 4);
    c = ipsum(ip, 20);
    ip[10] = (BYTE)(c >> 8); ip[11] = (BYTE)c;
    u[1] = 68; u[3] = 67; u[4] = 308 >> 8; u[5] = 308 & 255;
    d[0] = 1; d[1] = 1; d[2] = 6; d[4] = 0x57; d[7] = (BYTE)(1 + bcast);
    d[10] = bcast ? 0x80 : 0;
    memcpy(d + 28, me, 6);
    memcpy(d + 236, opt, sizeof opt);
    return 336;
}

static int arp_probe(BYTE *b)                   /* kto ma 172.20.10.1? nadawca 0.0.0.0 */
{
    static const BYTE a[16] = { 0xAA, 0xAA, 3, 0, 0, 0, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1 };
    static const BYTE gw[4] = { 172, 20, 10, 1 };

    memset(b, 0, 36);
    memcpy(b, a, 16);
    memcpy(b + 16, me, 6);
    memcpy(b + 32, gw, 4);
    return 36;
}

/* ---------- IP przez Wi-Fi: DHCP, ARP bramy, DNS i ping (tryb wpa2 ... i) ----------
 * Wszystko idzie przez kartę Wi-Fi w ramkach CCMP; stos TCP/IP Windows (i Ethernet) nie
 * bierze w tym udziału. Odpowiedzią jest tylko ramka od routera z poprawnym MIC. */

static const AES *n_tk, *n_gk;
static BYTE *n_pn;
static BYTE my_ip[4], off_ip[4], srv_ip[4], gw_ip[4], dns_ip[4], gw_mac[6];
static WORD ip_id = 0x100;
static const BYTE all6[6] = { 255, 255, 255, 255, 255, 255 };

static DWORD sum16(DWORD s, const BYTE *p, int n)
{
    for (; n > 1; n -= 2, p += 2)
        s += p[0] << 8 | p[1];
    if (n > 0)
        s += p[0] << 8;
    return s;
}

static WORD fold(DWORD s)
{
    while (s >> 16)
        s = (s & 0xFFFF) + (s >> 16);
    return (WORD)~s;
}

static void put16(BYTE *p, WORD v)
{
    p[0] = (BYTE)(v >> 8);
    p[1] = (BYTE)v;
}

static void ip4(const char *name, const BYTE *a)
{
    out("%s %u.%u.%u.%u\r\n", name, a[0], a[1], a[2], a[3]);
}

/* LLC i nagłówek IPv4 przed treścią warstwy 4 (już w b + 28); długość całości */
static int ip_wrap(BYTE *b, BYTE proto, const BYTE *src, const BYTE *dst, int l4)
{
    static const BYTE llc[8] = { 0xAA, 0xAA, 3, 0, 0, 0, 8, 0 };
    BYTE *ip = b + 8;

    memcpy(b, llc, 8);
    memset(ip, 0, 20);
    ip[0] = 0x45;
    put16(ip + 2, (WORD)(20 + l4));
    put16(ip + 4, ip_id++);
    ip[8] = 128;
    ip[9] = proto;
    memcpy(ip + 12, src, 4);
    memcpy(ip + 16, dst, 4);
    put16(ip + 10, fold(sum16(0, ip, 20)));
    return 28 + l4;
}

/* UDP z treścią już w b + 36, suma kontrolna z pseudonagłówkiem */
static int udp_wrap(BYTE *b, const BYTE *src, const BYTE *dst, WORD sp, WORD dp, int n)
{
    BYTE *u = b + 28;
    WORD c;

    put16(u, sp);
    put16(u + 2, dp);
    put16(u + 4, (WORD)(8 + n));
    u[6] = u[7] = 0;
    c = fold(sum16(sum16(sum16(17 + 8 + n, src, 4), dst, 4), u, 8 + n));
    put16(u + 6, c ? c : 0xFFFF);
    return ip_wrap(b, 17, src, dst, 8 + n);
}

/* Treść warstwy 4 z odszyfrowanej ramki (LLC...), gdy to IPv4 z danym protokołem */
static BYTE *ip_in(BYTE *b, int n, BYTE proto, int *len)
{
    BYTE *ip = b + 8;
    int h, t;

    if (n < 28 || b[6] != 8 || b[7] || ip[0] >> 4 != 4 || ip[9] != proto)
        return NULL;
    h = (ip[0] & 15) * 4;
    t = ip[2] << 8 | ip[3];
    if (h < 20 || t < h || t > n - 8)
        return NULL;
    *len = t - h;
    return ip + h;
}

static int arp_send(WORD op, const BYTE *tha, const BYTE *tpa, const BYTE *da)
{
    static const BYTE a[14] = { 0xAA, 0xAA, 3, 0, 0, 0, 8, 6, 0, 1, 8, 0, 6, 4 };
    BYTE b[36];

    memcpy(b, a, 14);
    put16(b + 14, op);
    memcpy(b + 16, me, 6);
    memcpy(b + 22, my_ip, 4);
    memcpy(b + 26, tha, 6);
    memcpy(b + 32, tpa, 4);
    return send_enc(n_tk, n_pn, da, b, 36);
}

/* Następna odszyfrowana ramka danych (od LLC). Na pytania ARP o nasz adres odpowiada sam.
 * -1 = limit czasu, -2 = rozłączenie. */
static int net_recv(BYTE *b, DWORD ms)
{
    LONGLONG t0 = now();
    int got, g, n;

    while (us(now() - t0) / 1000 < ms) {
        got = wait_frame(fr, sizeof fr, 5, 0x08);
        if (got == 0xC0 || got == 0xA0)
            return -2;
        if ((got & 0x0C) != 0x08 || !(g_h[1] & 0x40) || g_len > (int)sizeof fr)
            continue;
        g = g_h[4] & 1;
        if (g && !n_gk)
            continue;
        n = ccmp_open(g ? n_gk : n_tk, g_h, fr, g_len, b);
        if (n < 8)
            continue;
        if (n >= 36 && b[6] == 8 && b[7] == 6 && b[14] == 0 && b[15] == 1 && my_ip[0] &&
            !memcmp(b + 32, my_ip, 4)) {
            out("  ARP: router pyta o nasz adres, odpowiedz: %d\r\n", arp_send(2, b + 16, b + 22, b + 16));
            continue;
        }
        return n;
    }
    return -1;
}

static int left(LONGLONG t, DWORD ms)    /* ile ms zostało z ms od chwili t (0 = koniec) */
{
    DWORD e = us(now() - t) / 1000;
    return e < ms ? (int)(ms - e) : 0;
}

static int dhcp_send(BYTE type, DWORD xid)
{
    static const BYTE zero[4];
    static BYTE b[36 + 300];
    BYTE *d = b + 36, *o = d + 240;

    memset(b, 0, sizeof b);
    d[0] = 1;
    d[1] = 1;
    d[2] = 6;
    d[4] = (BYTE)(xid >> 24);
    d[5] = (BYTE)(xid >> 16);
    d[6] = (BYTE)(xid >> 8);
    d[7] = (BYTE)xid;
    memcpy(d + 28, me, 6);
    d[236] = 99;
    d[237] = 130;
    d[238] = 83;
    d[239] = 99;
    *o++ = 53, *o++ = 1, *o++ = type;
    if (type == 3) {
        *o++ = 50, *o++ = 4, memcpy(o, off_ip, 4), o += 4;
        *o++ = 54, *o++ = 4, memcpy(o, srv_ip, 4), o += 4;
    }
    *o++ = 12, *o++ = 5, memcpy(o, "TECRA", 5), o += 5;
    *o++ = 55, *o++ = 3, *o++ = 1, *o++ = 3, *o++ = 6;
    *o = 255;
    return send_enc(n_tk, n_pn, all6, b, udp_wrap(b, zero, all6, 68, 67, 300));
}

static const BYTE *dhcp_opt(const BYTE *d, int n, BYTE code)
{
    int p = 240;

    while (p + 1 < n && d[p] != 255) {
        if (!d[p]) {
            p++;
            continue;
        }
        if (p + 2 + d[p + 1] > n)
            break;
        if (d[p] == code)
            return d + p;
        p += 2 + d[p + 1];
    }
    return NULL;
}

/* Odpowiedź DHCP z naszym xid: typ (2 oferta, 5 potwierdzenie, 6 odmowa), 0 brak, -2 rozłączenie */
static int dhcp_wait(BYTE *b, DWORD xid, DWORD ms, BYTE **dp, int *dn)
{
    LONGLONG t0 = now();
    const BYTE *t;
    BYTE *u, *d;
    int n, l, r;

    while ((r = left(t0, ms))) {
        if ((n = net_recv(b, (DWORD)r)) < 0)
            return n == -2 ? -2 : 0;
        if (!(u = ip_in(b, n, 17, &l)) || l < 8 + 240 || (u[2] << 8 | u[3]) != 68)
            continue;
        d = u + 8;
        l -= 8;
        if (d[0] != 2 || ((DWORD)d[4] << 24 | d[5] << 16 | d[6] << 8 | d[7]) != xid ||
            !(t = dhcp_opt(d, l, 53)) || t[1] != 1)
            continue;
        *dp = d;
        *dn = l;
        return t[2];
    }
    return 0;
}

static int dns_skip(const BYTE *m, int n, int p)
{
    while (p >= 0 && p < n) {
        if (!m[p])
            return p + 1;
        if ((m[p] & 0xC0) == 0xC0)
            return p + 2;
        p += 1 + m[p];
    }
    return -1;
}

/* Adres A dla google.pl od serwera DNS z DHCP; 0 = jest */
static int dns_google(BYTE *b, BYTE *q, BYTE ip[4])
{
    static const BYTE qn[15] = { 6, 'g', 'o', 'o', 'g', 'l', 'e', 2, 'p', 'l', 0, 0, 1, 0, 1 };
    WORD id = (WORD)(now() >> 4), sp = (WORD)(0xC000 | (now() & 0x3FFF));
    LONGLONG t;
    BYTE *u, *m;
    int k, n, l, r, i, p, an, qd;

    for (k = 0; k < 3; k++) {
        m = q + 36;
        memset(m, 0, 12);
        put16(m, id);
        m[2] = 1;                               /* rekurencja */
        put16(m + 4, 1);
        memcpy(m + 12, qn, sizeof qn);
        out("DNS: pytanie o google.pl: %d\r\n",
            send_enc(n_tk, n_pn, gw_mac, q, udp_wrap(q, my_ip, dns_ip, sp, 53, 12 + sizeof qn)));
        t = now();
        while ((r = left(t, 2000))) {
            if ((n = net_recv(b, (DWORD)r)) == -2)
                return 1;
            if (n < 0)
                break;
            if (!(u = ip_in(b, n, 17, &l)) || l < 8 + 12 || (u[0] << 8 | u[1]) != 53 ||
                (u[2] << 8 | u[3]) != sp)
                continue;
            m = u + 8;
            l -= 8;
            if ((m[0] << 8 | m[1]) != id || !(m[2] & 0x80))
                continue;
            if (m[3] & 15) {
                out("DNS: blad %u\r\n", m[3] & 15);
                return 1;
            }
            qd = m[4] << 8 | m[5];
            an = m[6] << 8 | m[7];
            for (p = 12, i = 0; i < qd && p > 0; i++)
                if ((p = dns_skip(m, l, p)) > 0)
                    p += 4;
            for (i = 0; i < an && p > 0; i++) {
                if ((p = dns_skip(m, l, p)) < 0 || p + 10 > l ||
                    p + 10 + (m[p + 8] << 8 | m[p + 9]) > l)
                    break;
                if ((m[p] << 8 | m[p + 1]) == 1 && (m[p + 8] << 8 | m[p + 9]) == 4) {
                    memcpy(ip, m + p + 10, 4);
                    return 0;
                }
                p += 10 + (m[p + 8] << 8 | m[p + 9]);
            }
            out("DNS: odpowiedz bez adresu A (odpowiedzi %d)\r\n", an);
            return 1;
        }
    }
    out("DNS: brak odpowiedzi\r\n");
    return 1;
}

/* Po uzgodnieniu kluczy: DHCP, ARP bramy, DNS i 4 pingi do google.pl jak w Windows.
 * 0 = jest odpowiedź na ping; 17 DHCP, 18 ARP, 19 DNS, 20 brak odpowiedzi na ping. */
static int net_ping(const AES *tk, const AES *gk, BYTE *pn)
{
    static const char pat[33] = "abcdefghijklmnopqrstuvwabcdefghi";
    static const BYTE z6[6];
    static BYTE b[2400], q[700];
    BYTE *d, *u, *c, target[4];
    const BYTE *o;
    DWORD xid, rt, rmin = ~0u, rmax = 0, rsum = 0;
    LONGLONG t = now();
    int k, n, l, r, got = 0, dn = 0, recv = 0, e;

    n_tk = tk;
    n_gk = gk;
    n_pn = pn;
    memset(my_ip, 0, 4);
    memset(srv_ip, 0, 4);
    memset(gw_ip, 0, 4);
    memset(dns_ip, 0, 4);
    xid = (DWORD)t ^ (DWORD)(t >> 32) ^ (DWORD)me[5] << 24;
    for (k = 0; k < 4 && got != 2; k++) {
        out("DHCPDISCOVER: %d\r\n", dhcp_send(1, xid));
        if ((got = dhcp_wait(b, xid, 1500, &d, &dn)) < 0)
            return 17;
    }
    if (got != 2) {
        out("DHCP: brak oferty\r\n");
        return 17;
    }
    memcpy(off_ip, d + 16, 4);
    if ((o = dhcp_opt(d, dn, 54)) && o[1] == 4)
        memcpy(srv_ip, o + 2, 4);
    ip4("DHCP: oferta", off_ip);
    for (k = 0, got = 0; k < 4 && got != 5 && got != 6; k++) {
        out("DHCPREQUEST: %d\r\n", dhcp_send(3, xid));
        if ((got = dhcp_wait(b, xid, 1500, &d, &dn)) < 0)
            return 17;
    }
    if (got != 5) {
        out("DHCP: bez potwierdzenia (%d)\r\n", got);
        return 17;
    }
    memcpy(my_ip, d + 16, 4);
    if ((o = dhcp_opt(d, dn, 3)) && o[1] >= 4)
        memcpy(gw_ip, o + 2, 4);
    if ((o = dhcp_opt(d, dn, 6)) && o[1] >= 4)
        memcpy(dns_ip, o + 2, 4);
    if (!dns_ip[0])
        memcpy(dns_ip, gw_ip, 4);
    ip4("adres Wi-Fi:", my_ip);
    ip4("brama:", gw_ip);
    ip4("DNS:", dns_ip);
    if (!gw_ip[0])
        return 17;

    for (k = 0, got = 0; k < 4 && !got; k++) {
        out("ARP: pytanie o brame: %d\r\n", arp_send(1, z6, gw_ip, all6));
        t = now();
        while (!got && (r = left(t, 1000))) {
            if ((n = net_recv(b, (DWORD)r)) == -2)
                return 18;
            if (n < 0)
                break;
            if (n >= 36 && b[6] == 8 && b[7] == 6 && b[15] == 2 && !memcmp(b + 22, gw_ip, 4)) {
                memcpy(gw_mac, b + 16, 6);
                got = 1;
            }
        }
    }
    out("ARP: brama %s\r\n", got ? "odpowiedziala" : "nie odpowiada");
    if (!got)
        return 18;

    if (dns_google(b, q, target))
        return 19;
    out("\r\nBadanie google.pl [%u.%u.%u.%u] z 32 bajtami danych (z %u.%u.%u.%u przez Wi-Fi, CCMP):\r\n",
        target[0], target[1], target[2], target[3], my_ip[0], my_ip[1], my_ip[2], my_ip[3]);
    for (k = 0; k < 4; k++) {
        c = q + 28;
        c[0] = 8;
        c[1] = c[2] = c[3] = 0;
        put16(c + 4, 1);
        put16(c + 6, (WORD)(k + 1));
        memcpy(c + 8, pat, 32);
        put16(c + 2, fold(sum16(0, c, 40)));
        n = ip_wrap(q, 1, my_ip, target, 40);
        t = now();
        e = send_enc(n_tk, n_pn, gw_mac, q, n);
        got = 0;
        while (!got && (r = left(t, 3000))) {
            if ((n = net_recv(b, (DWORD)r)) == -2)
                return 20;
            if (n < 0)
                break;
            if (!(u = ip_in(b, n, 1, &l)) || l < 8 || u[0] != 0 || (u[4] << 8 | u[5]) != 1 ||
                (u[6] << 8 | u[7]) != k + 1 || memcmp(b + 20, target, 4))
                continue;
            rt = us(now() - t);
            got = 1;
            recv++;
            rsum += rt;
            rmin = rt < rmin ? rt : rmin;
            rmax = rt > rmax ? rt : rmax;
            out("Odpowiedz z %u.%u.%u.%u: bajtow=%d czas=%u.%u ms TTL=%u (ramka CCMP od routera, %u kb/s)\r\n",
                target[0], target[1], target[2], target[3], l - 8, rt / 1000, rt / 100 % 10, b[16], g_rate * 100);
        }
        if (!got)
            out("Uplynal limit czasu zadania (nadanie: %d).\r\n", e);
        while ((r = left(t, 1000)))             /* jak ping w Windows: co sekundę */
            if (net_recv(b, (DWORD)r) == -2)
                return 20;
    }
    out("Pakiety: wyslane = 4, odebrane = %d, utracone = %d\r\n", recv, 4 - recv);
    if (recv)
        out("Czas: minimum = %u ms, maksimum = %u ms, srednia = %u ms\r\n", rmin / 1000, rmax / 1000,
            rsum / recv / 1000);
    return recv ? 0 : 20;
}

static int pick_rates(BYTE *o, const BYTE *e);

/* Próba bitu: każda powtórzona wiadomość 1 (czyli odrzucona 2) to następny sposób. Treść jawna,
 * więc jeśli Protected wychodzi w eter, iPhone nie ma prawa odpowiedzieć wiadomością 3. */
static int g_round;

/* Po wiadomości 2: czas do ACK i FC z bufora (0x0800 = wyszła dopiero w powtórce). */
static void m2_note(LONGLONG t)
{
    DWORD u;
    WORD ev;

    wait_reg2();
    u = us(now() - t);
    ev = rd(HR_EVSTAT);
    out("KRAWEDZ runda %d, bit %d, FC po %d us (wpis %u us): czas %u us, FC %04x, %s\r\n", g_round, m2_bit,
        fc_at, fc_us, u, seek(txfid, HRX_HDR) ? 0xFFFF : rd(HR_DATA0),
        ev & HEV_TXEXC ? "bez ACK" : ev & HEV_TX ? "ACK" : "zgubiona");
}

static void m2_how(int k)
{
    m2_bit = tx_late = tx_retry = k < 2;        /* dwa razy to samo, potem jawna jako kontrola */
    fc_at = -1;
    if (eap_test == 4) {                        /* krawędź okna: wpis FC tuż przed jego pobraniem */
        static const BYTE at[4] = { 64, 67, 70, 73 };
        tx_retry = 0;
        m2_bit = tx_late = k < 3;
        fc_at = k < 3 ? at[g_round & 3] : -1;
        return;
    }
    if (eap_test == 3) {                        /* sama powtórka, bez bitu: ma przejść od razu */
        m2_bit = tx_late = 0;
        out("  +%u ms KONTROLA: jawna, %s\r\n", us(now() - t_start) / 1000,
            tx_retry ? "wymuszona powtorka" : "zwykle nadanie");
        return;
    }
    out("  +%u ms PROBA BITU: %s\r\n", us(now() - t_start) / 1000,
        k < 2 ? "Protected w wymuszonej powtorce" : "jawna (kontrola)");
}

static int wpa2(BYTE *m1)
{
    BYTE ptk[48], snonce[32], anonce[32], replay[8], mic[20], save[16], seed[40], gtk[16], pn[6], pu[6], pg[6];
    static BYTE ft[2400];
    BYTE *k = m1 + 8;
    static const BYTE all[6] = { 255, 255, 255, 255, 255, 255 };
    AES tk, gk;
    LONGLONG t, t0;
    DWORD n_uni = 0, n_grp = 0, n_bad = 0, n_plain = 0, n_offer = 0, rx0, next_tx = 0;
    int listening = 0, eap_ph = -1, m2_k = 0;
    int i, n, kl, have_gtk = 0, gid = 0, sent = 0, got;

    memset(seed, 0, sizeof seed);               /* do testu wystarczy; sterownik: lepsze źródło */
    memcpy(seed, me, 6);
    for (i = 0; i < 4; i++) {
        unsigned long long c;
        __asm__ volatile("rdtsc" : "=A"(c));
        t = now();
        memcpy(seed + 8, &c, 8);
        memcpy(seed + 16, &t, 8);
        memcpy(seed + 24, snonce + 4 * i, 4);
        wpa_prf(pmk, 32, "Init Counter", seed, sizeof seed, snonce, 32);
    }
    memcpy(anonce, k + 17, 32);
    memcpy(replay, k + 9, 8);
    wpa_ptk(pmk, bssid, me, anonce, snonce, ptk);
    if (eap_test)
        m2_how(m2_k++);
    t = now();
    i = send_key(0x010A, replay, snonce, rsn, sizeof rsn, ptk);
    if (eap_test == 4)
        m2_note(t);
    out("wiadomosc 2 (wariant %d): %d\r\n", tx_var, i);

    t0 = now();
    for (;;) {                                  /* wiadomość 3 (ew. powtórzona 1) */
        if (us(now() - t0) > 2000000) {
            out("brak wiadomosci 3\r\n");
            return 15;
        }
        got = wait_frame(fr, sizeof fr, 300, 0x08);
        if (got == 0xC0 || got == 0xA0)
            return 15;
        if (got != 0x08 || memcmp(fr, llc_eapol, 8) || g_len < 8 + 99)
            continue;
        k = fr + 8;
        n = 4 + (k[2] << 8 | k[3]);
        kl = k[97] << 8 | k[98];
        if (n > g_len - 8 || 99 + kl > n)
            continue;
        if (!(k[5] & 1)) {                      /* bez MIC: powtórka wiadomości 1 */
            memcpy(replay, k + 9, 8);
            memcpy(anonce, k + 17, 32);
            wpa_ptk(pmk, bssid, me, anonce, snonce, ptk);
            t0 = now();
            if (eap_test)
                m2_how(m2_k++);
            t = now();
            i = send_key(0x010A, replay, snonce, rsn, sizeof rsn, ptk);
            if (eap_test == 4)
                m2_note(t);
            out("wiadomosc 2 ponownie (wariant %d): %d\r\n", tx_var, i);
            continue;
        }
        break;
    }
    if (eap_test) {
        out("  +%u ms jest wiadomosc 3\r\n", us(now() - t_start) / 1000);
        if (eap_test == 4)
            out("KRAWEDZ runda %d: PRZYJETA\r\n", g_round);
        m2_bit = tx_late = tx_retry = 0;        /* wiadomość 4 jawnie */
        fc_at = -1;
    }
    memcpy(save, k + 81, 16);
    memset(k + 81, 0, 16);
    hmac_sha1(ptk, 16, k, n, mic);
    i = !memcmp(mic, save, 16) && !memcmp(k + 17, anonce, 32);
    out("wiadomosc 3: key info %02x%02x, MIC %s\r\n", k[5], k[6], i ? "zgodny" : "ZLY");
    if (!i)
        return 15;
    if (kl < 24 || aes_unwrap(ptk + 16, k + 99, kl, fb)) {
        out("klucz grupowy: nie da sie odpakowac\r\n");
        return 15;
    }
    for (i = 0; i + 2 <= kl - 8 && fb[i + 1] && i + 2 + fb[i + 1] <= kl - 8; i += 2 + fb[i + 1])
        if (fb[i] == 0xDD && fb[i + 1] == 22 && !fb[i + 2] && fb[i + 3] == 0x0F &&
            fb[i + 4] == 0xAC && fb[i + 5] == 1) {
            gid = fb[i + 6] & 3;
            memcpy(gtk, fb + i + 8, 16);
            have_gtk = 1;
        }
    out("klucz grupowy: %s, numer %d\r\n", have_gtk ? "jest" : "BRAK", gid);
    memset(pu, 0, 6);
    memcpy(pg, k + 65, 6);                      /* licznik klucza grupowego */
    memcpy(replay, k + 9, 8);
    out("wiadomosc 4: %d\r\n", send_key(0x030A, replay, NULL, NULL, 0, ptk));
    if (rx_mode == 'z') {                       /* klucze uzgodnione jawnie, teraz odbiór przez WEP */
        static const BYTE wild[2] = { 0, 0 };
        LONGLONG w = now();
        BYTE pb[40];
        while (!tx_free && us(now() - w) < 100000)
            wait_frame(fr, sizeof fr, 2, 0xFF);
        use_wep = 1;
        i = port_on(own_chan);
        tx_free = 0;
        if (!i && !(i = cmd(HCMD_ALLOC, 1600, 100000)) &&
            !(i = wait_reg(HR_EVSTAT, HEV_ALLOC, HEV_ALLOC, 100000))) {
            txfid = rd(HR_ALLOCFID);
            wr(HR_EVACK, HEV_ALLOC);
            tx_free = 1;
        }
        memcpy(pb, wild, 2);
        n = 2 + pick_rates(pb + 2, rates1);
        /* pierwsza ramka po ENABLE musi być zarządzająca: probe request do routera */
        out("WEP wlaczony: %d, probe: %d\r\n", i, send_mgmt(0x40, pb, n));
        wait_frame(fr, sizeof fr, 30, 0xFF);
    }
    rx0 = n_rx;
    if (eap_test >= 3) {
        wait_frame(fr, sizeof fr, 100, 0xFF);
        return 0;
    }
    if (eap_test) {
        wait_frame(fr, sizeof fr, 30, 0xFF);
        tx_late = tx_retry = 1;                 /* ramki szyfrowane: bit i adres w powtórce */
        eap_test = eap_test == 1;
    }
    aes_init(&tk, ptk + 32);
    if (have_gtk)
        aes_init(&gk, gtk);
    memset(pn, 0, 6);
    any_data = 1;
    wait_frame(fr, sizeof fr, 100, 0xFF);
    if (rx_mode == 'i')
        return net_ping(&tk, have_gtk ? &gk : NULL, pn);

    t0 = now();
    if (rx_mode == 'm') {                       /* 400 ms samych beaconów jako tło */
        wait_frame(fr, sizeof fr, 5, 0xFF);
        cmd(HCMD_MONITOR, 0, 500000);
        listening = 1;
        next_tx = 400;
        t0 = now();
    }
    if (eap_test)
        n_log = 0;
    while ((t = us(now() - t0) / 1000) < (eap_test ? 9000 : 7000) && (n_offer < 2 || n_uni < 4)) {
        if (rx_mode == 'm' && listening && t >= next_tx) {
            if ((i = cmd(HCMD_MONSTOP, 0, 500000)))
                out("koniec nasluchu: %d\r\n", i);
            listening = 0;
        }
        if (tx_free && !listening && sent < 40 && t >= next_tx) {
            next_tx = (DWORD)t + (eap_test ? 250 : use_pm ? 230 : 150);
            tim_phase = 1;
            n = sent & 3 ? arp_probe(fb) : dhcp_discover(fb, sent >> 2 & 1);
            if (eap_test) {                     /* 10 próśb o klucz i 10 EAPOL-Start szyfrem, potem jawnie */
                static const char *const nm[4] = { "prosba o klucz, szyfr", "EAPOL-Start, szyfr",
                                                   "EAPOL-Start, jawnie", "prosba o klucz, jawnie" };
                static const BYTE start[12] = { 0xAA, 0xAA, 3, 0, 0, 0, 0x88, 0x8E, 1, 1, 0, 0 };
                BYTE rc[8] = { 0 }, h[30];
                i = sent < 10 ? 0 : sent < 20 ? 1 : sent < 25 ? 2 : 3;
                if (i != eap_ph) {
                    eap_ph = i;
                    out("  +%u ms FAZA %d: %s (ramek danych routera dotad %u)\r\n",
                        us(now() - t_start) / 1000, i, nm[i], n_bss_data);
                }
                rc[7] = (BYTE)(sent + 1);
                if (i == 0) {
                    key_only = fb;
                    n = send_key(0x0B0A, rc, NULL, NULL, 0, ptk);
                    key_only = NULL;
                    i = send_enc(&tk, pn, bssid, fb, n);
                } else if (i == 1)
                    i = send_enc(&tk, pn, bssid, start, 12);
                else if (i == 2) {
                    make_hdr(h, 0x0108, bssid);
                    i = send_hdr(h, start, 12);
                } else
                    i = send_key(0x0B0A, rc, NULL, NULL, 0, ptk);
            } else
                i = send_enc(&tk, pn, all, fb, n);
            if (rx_mode == 'm' && !i) {         /* nasłuch od razu po nadaniu, zanim przyjdzie odpowiedź */
                wait_reg2();
                i = cmd(HCMD_MONITOR, 0, 500000);
                listening = 1;
            }
            if (i)
                out("%s nr %d: blad %d\r\n", sent & 3 ? "ARP" : "DHCPDISCOVER", sent + 1, i);
            sent++;
        }
        got = wait_frame(fr, sizeof fr, 5, 0x08);
        if (got == 0xC0 || got == 0xA0)
            break;
        if ((got & 0x0C) != 0x08)
            continue;
        if (!(g_h[1] & 0x40)) {
            if (eap_test && fr[6] == 0x88 && fr[7] == 0x8E)
                out("  +%u ms JAWNY EAPOL w fazie %d: typ %u, key info %02x%02x\r\n",
                    us(now() - t_start) / 1000, eap_ph, fr[9], fr[13], fr[14]);
            n_plain++;
            continue;
        }
        i = g_h[4] & 1;
        if (g_len > (int)sizeof fr)
            n = -1;
        else if (use_wep) {
            BYTE wk[5];
            memset(wk, 0x11 * ((i ? gid : 0) + 1), 5);
            n = ccmp_open_wep(i ? &gk : &tk, g_h, wk, i ? pg : pu, fr, g_len, ft, fb);
        } else
            n = ccmp_open(i ? &gk : &tk, g_h, fr, g_len, fb);
        if (n < 0 || (i && !have_gtk)) {
            n_bad++;
            continue;
        }
        if (i) n_grp++; else n_uni++;
        if (eap_test)
            out("  +%u ms ODSZYFROWANO w fazie %d\r\n", us(now() - t_start) / 1000, eap_ph);
        if (n_uni + n_grp <= 12)
            out("  odszyfrowano (%s): %d B, typ %02x%02x\r\n", i ? "grupowa" : "do nas", n, fb[6], fb[7]);
        if (n >= 8 + 28 + 240 && fb[6] == 8 && !fb[7] && fb[17] == 17 && fb[31] == 68 && fb[40] == 0x57) {
            n_offer++;
            out("  DHCP od routera: proponowany adres %u.%u.%u.%u\r\n", fb[52], fb[53], fb[54], fb[55]);
        }
    }
    out("bledy dostepu do bufora: %u (nowych buforow %u), ramek odebranych od uzgodnienia: %u\r\n", n_seek_err,
        n_realloc, n_rx - rx0);
    out("pytan %d, nadan z ACK %u\r\n", sent, n_ack);
    out("beacony z TIM: przed pytaniami %u (do stacji %u, grupowe %u), po %u (do stacji %u,"
        " grupowe %u)\r\n", n_bcn[0], n_tim_uni[0], n_tim_grp[0], n_bcn[1], n_tim_uni[1],
        n_tim_grp[1]);
    out("RTS do nas %u, CTS routera %u, ramek danych routera %u\r\n", n_rts, n_cts, n_bss_data);
    out("razem: do nas %u, grupowych %u, zly MIC %u, jawnych %u, ofert DHCP %u, nadan nieudanych %u\r\n",
        n_uni, n_grp, n_bad, n_plain, n_offer, n_exc);
    return n_uni + n_grp ? 0 : 16;
}

/* Prędkości do asocjacji: tylko 802.11b (1, 2, 5,5, 11) i te, które punkt dostępu ogłasza jako
 * obowiązkowe (bit 7), bo bez nich odmawia. Pozostałych nie zgłaszamy: karta nie słyszy OFDM. */
static int ofdm_mask = 7;               /* które obowiązkowe OFDM zgłaszamy: 1 = 6, 2 = 12, 4 = 24 Mb/s */
static DWORD eapol_ms = 4000;

static int pick_rates(BYTE *o, const BYTE *e)
{
    int i, n = 0;
    for (i = 0; i < e[1]; i++) {
        BYTE v = e[2 + i] & 0x7F;
        if (v == 2 || v == 4 || v == 11 || v == 22 || (v == 12 && ofdm_mask & 1) ||
            (v == 24 && ofdm_mask & 2) || (v == 48 && ofdm_mask & 4))
            o[2 + n++] = e[2 + i];
    }
    if (!n)
        return 0;
    o[0] = e[0];
    o[1] = (BYTE)n;
    return n + 2;
}

static int associate(void)
{
    static const BYTE auth[6] = { 0, 0, 1, 0, 0, 0 };
    static const BYTE bye[2] = { 3, 0 };
    static BYTE b[600];
    BYTE req[96];
    int i, n, got = 0, ret = 0;

    if (cmd(HCMD_ACCESS, HRID_OWNMAC, 100000) || seek(HRID_OWNMAC, 4))
        return 7;
    rd_bytes(me, 6);
    if (tx_lay)
        tx_own = 1;                             /* 9.x: bufor raz użyty odmawia (127), więc zawsze nowy */
    if (port_on(own_chan))
        return 7;
    if (blind && !cmd(HCMD_ACCESS, HRID_CURBSSID, 100000) && !seek(HRID_CURBSSID, 4)) {
        rd_bytes(b, 6);
        hexs("BSSID firmware:", b, 6);
    }
    if (cmd(HCMD_ALLOC, 1600, 100000))
        return 10;
    for (i = 0; i < 20 && !tx_free; i++)
        wait_frame(b, sizeof b, 10, 0xFF);
    if (!tx_free)
        return 10;

    t_start = now();
    buf_used = 0;
    if (tx_lay) {                               /* 9.x: pierwsza ramka po ENABLE czeka na następną */
        out("auth na rozruch: %d\r\n", send_mgmt(0xB0, auth, 6));
        tx_free = 1;
    }
    for (i = 0; i < (blind ? 1 : 3) && got != 0xB0; i++) {
        out("auth, proba %d: %d\r\n", i + 1, send_mgmt(0xB0, auth, 6));
        got = wait_frame(b, sizeof b, blind ? 60 : 300, 0xB0);
    }
    if (got != 0xB0 && !blind)
        return 11;
    if (got == 0xB0)
        out("auth: algorytm %u, krok %u, status %u\r\n", b[0], b[2], b[4] | b[5] << 8);
    if (got == 0xB0 && (b[4] | b[5]))
        return 13;

    memset(req, 0, sizeof req);
    req[0] = 0x11;                              /* ESS + Privacy */
    req[2] = 10;                                /* okres nasłuchu */
    n = 4;
    memcpy(req + n, ssid, 2 + ssid[1]);
    n += 2 + ssid[1];
    n += pick_rates(req + n, rates1);
    n += pick_rates(req + n, rates2);
    memcpy(req + n, rsn, sizeof rsn);
    n += sizeof rsn;
    if (blind) {
        LONGLONG t0;
        out("asocjacja z RSN w ciemno: %d\r\n", send_mgmt(0x00, req, n));
        wait_frame(b, sizeof b, 15, 0xFF);
        if (blind == 3)
            cmd(HCMD_DISABLE, 0, 500000);
        if (blind > 1)
            out("nasluch: %d\r\n", cmd(HCMD_MONITOR, 0, 500000));
        if (blind == 3)
            out("enable: %d\r\n", cmd(HCMD_ENABLE, 0, 500000));
        out("  +%u ms, dotad odebranych %u\r\n", us(now() - t_start) / 1000, n_rx);
        t0 = now();
        got = wait_frame(b, sizeof b, eapol_ms, 0x08);
        if (hold && (got & 0x0C) == 0x08)
            return 0;                           /* bez pożegnania: pomiar w tym połączeniu */
        out("po %u ms: ", us(now() - t0) / 1000);
        if ((got & 0x0C) == 0x08) {
            out("EAPOL: typ %u, key info %02x%02x\r\n", b[9], b[13], b[14]);
            if (do_wpa2)
                ret = wpa2(b);
        } else {
            out("brak EAPOL (%02x)\r\n", got);
            ret = 14;
        }
        if (rx_mode != 'm') {                   /* w nasłuchu nie nadajemy */
            out("pozegnanie: %d\r\n", send_mgmt(0xC0, bye, 2));
            wait_frame(b, sizeof b, 50, 0xFF);
        }
        return ret;
    }
    for (i = 0, got = 0; i < 3 && got != 0x10; i++) {
        out("asocjacja z RSN, proba %d: %d\r\n", i + 1, send_mgmt(0x00, req, n));
        got = wait_frame(b, sizeof b, 300, 0x10);
    }
    if (got != 0x10)
        ret = 12;
    else {
        out("asocjacja: status %u, AID %u\r\n", b[2] | b[3] << 8, (b[4] | b[5] << 8) & 0x3FFF);
        if (b[2] | b[3])
            ret = 13;
        else if ((wait_frame(b, sizeof b, 3000, 0x08) & 0x0C) == 0x08)
            out("EAPOL: typ %u, key info %02x%02x\r\n", b[9], b[13], b[14]);
        else
            ret = 14;
    }
    out("pozegnanie: %d\r\n", send_mgmt(0xC0, bye, 2));
    wait_frame(b, sizeof b, 50, 0xFF);
    return ret;
}

/* Które zestawy prędkości punkt dostępu przyjmuje: sam znak życia po asocjacji (EAPOL). */
static void rate_sets(void)
{
    static const BYTE sets[10] = { 0, 1, 2, 4, 3, 7, 0, 1, 2, 4 };
    int i, r;

    use_port = 3;
    use_mon = use_prom = 0;
    blind = 1;
    eapol_ms = 2200;
    for (i = 0; i < 10; i++) {
        ofdm_mask = sets[i];
        tx_free = 0;
        n_log = 0;
        if (cmd(HCMD_INIT, 0, 2000000)) {
            out("karta nie odpowiada na INIT\r\n");
            return;
        }
        wr(HR_INTEN, 0);
        wr(HR_EVACK, 0xFFFF);
        r = associate();
        out("ZESTAW 802.11b%s%s%s: %s (%d)\r\n", ofdm_mask & 1 ? " +6" : "", ofdm_mask & 2 ? " +12" : "",
            ofdm_mask & 4 ? " +24" : "", r ? "BRAK EAPOL" : "przyjety", r);
    }
}

static void rx_matrix(void)
{
    static const BYTE tab[2][3] = { { 1, 1, 0 }, { 0, 1, 1 } };
    int i, ch = own_chan;

    for (i = 0; i < 2; i++) {
        use_port = 3;
        use_mon = tab[i][0];
        use_prom = tab[i][1];
        use_wep = tab[i][2];
        if (cmd(HCMD_INIT, 0, 2000000))
            return;
        wr(HR_INTEN, 0);
        wr(HR_EVACK, 0xFFFF);
        out("nasluch %d, wszystkie %d, WEP %d\r\n", use_mon, use_prom, use_wep);
        listen(ch, 6000, 4);
        counts("  kanal", ch);
    }
    use_wep = 0;
}

/* Odbiera i porzuca zaległe zdarzenia. */
static void drain(void)
{
    WORD ev = rd(HR_EVSTAT) & (HEV_RX | HEV_TX | HEV_TXEXC | HEV_INFO);

    if (ev & HEV_RX)
        rd(HR_RXFID);
    if (ev & HEV_INFO)
        rd(HR_INFOFID);
    if (ev & (HEV_TX | HEV_TXEXC))
        rd(HR_TXFID);
    if (ev)
        wr(HR_EVACK, ev);
}

static int tx_join(void)                /* karta od zera i asocjacja; 0 = iPhone nas przyjął */
{
    int r;

    tx_free = 0;
    n_log = 1000;
    if ((r = cmd(HCMD_INIT, 0, 2000000)))
        return r - 100;
    wr(HR_INTEN, 0);
    wr(HR_EVACK, 0xFFFF);
    r = associate();
    drain();
    return r;
}

/* Czas ramki nadanej przez wymuszoną powtórkę: 0 jawna, 1 Protected od razu (na pewno z WEP),
 * 2 Protected dopisany. Warianty idą na zmianę ramka po ramce, bo losowe odczekanie przed
 * powtórką jest dużo większe niż szukane 64 us (8 bajtów WEP); liczy je work/wep.py. */
static void tx_time(void)
{
    static BYTE body[100];
    static WORD d[3][1700];
    static const char *const nm[3] = { "jawna", "Protected od razu", "Protected dopisany" };
    int n[3] = { 0, 0, 0 }, e_exc[3] = { 0, 0, 0 };
    BYTE h[30];
    int round, k, v, r = 0, e_send = 0, e_lost = 0;
    LONGLONG t, last = 0;
    WORD ev;

    memcpy(body, llc_eapol, 8);
    body[8] = body[9] = 1;                      /* EAPOL-Start, reszta zera */
    tx_own = tx_retry = 1;
    tx_var = 0;
    blind = 1;
    use_port = 3;
    use_mon = use_prom = use_wep = 0;
    use_rate = 1;
    quiet = hold = 1;
    eapol_ms = 2200;
    for (round = 0; round < 10 && e_lost < 6; round++) {
        if ((r = tx_join())) {
            out("runda %d: asocjacja %d\r\n", round, r);
            if (r < 0)
                break;
            continue;
        }
        for (k = 0; k < 480 && e_lost < 6; k++) {
            v = k / 3 & 1 ? 2 - k % 3 : k % 3;
            while (us(now() - last) < 6000)
                ;
            tx_late = v == 2;
            make_hdr(h, v ? 0x4108 : 0x0108, bssid);
            tx_free = 1;
            drain();
            t = last = now();
            if (send_hdr(h, body, sizeof body)) {
                e_send++;
                if (tx_join())
                    break;
                continue;
            }
            while (!((ev = rd(HR_EVSTAT)) & (HEV_TX | HEV_TXEXC)) && us(now() - t) < 60000)
                ;
            t = now() - t;
            if (!(ev & (HEV_TX | HEV_TXEXC))) {
                e_lost++;
                continue;
            }
            if (ev & HEV_TXEXC)
                e_exc[v]++;
            else if (n[v] < 1700)
                d[v][n[v]++] = (WORD)us(t);
            rd(HR_TXFID);
            wr(HR_EVACK, ev & ~HEV_CMD);
        }
    }
    for (v = 0; v < 3; v++) {
        out("surowe %d %s, bez ACK %d:", v, nm[v], e_exc[v]);
        for (k = 0; k < n[v]; k++)
            out(" %u", d[v][k]);
        out("\r\n");
    }
    out("bledy zlecenia %d, zgubione %d, stan %d\r\n", e_send, e_lost, r);
    tx_late = tx_retry = 0;
    cmd(HCMD_DISABLE, 0, 500000);
}

/* Czy jest chwila, w której firmware już zdecydował o WEP, a pola FC jeszcze nie pobrał?
 * Po zleceniu jawnej ramki wpisujemy w FC w chwili t:
 *   C: to samo FC (kontrola, czy sam dostęp do bufora nie przeszkadza),
 *   V: zła wersja protokołu, poprawiana razem z adresem: brak ACK w pierwszej próbie = FC pobrane po t,
 *   P: Protected: ramka dłuższa o 8 bajtów = decyzja o WEP po t. */
static void fc_window(void)
{
    static const BYTE at[14] = { 0, 10, 20, 25, 30, 35, 40, 45, 50, 55, 60, 65, 70, 80 };
    static const WORD early[3] = { 0x0108, 0x0109, 0x4108 };
    static WORD c[14][3][5];                    /* krótka, długa, powtórka, bez ACK, inne */
    static DWORD w[14], nw[14], fx[14], nfx[14];
    static BYTE body[100];
    BYTE h[30];
    int round, k, v, i, r, e_send = 0, e_lost = 0;
    LONGLONG t, last = 0;
    DWORD u;
    WORD ev, fc;

    memcpy(body, llc_eapol, 8);
    body[8] = body[9] = 1;
    tx_own = tx_late = 1;
    tx_var = tx_retry = 0;
    blind = 1;
    use_port = 3;
    use_mon = use_prom = use_wep = 0;
    use_rate = 1;
    quiet = hold = 1;
    eapol_ms = 2200;
    for (round = 0; round < 4 && e_lost < 8; round++) {
        if ((r = tx_join())) {
            out("runda %d: asocjacja %d\r\n", round, r);
            if (r < 0)
                break;
            continue;
        }
        for (k = 0; k < 14 * 3 * 8 && e_lost < 8; k++) {
            i = k / 3 % 14;
            v = (k + k / 42) % 3;
            while (us(now() - last) < 8000)
                ;
            fc_at = at[i];
            fc_early = early[v];
            make_hdr(h, v == 2 ? 0x4108 : 0x0108, bssid);
            tx_free = 1;
            drain();
            fix_us = fc_us = 0;
            t = last = now();
            if (send_hdr(h, body, sizeof body)) {
                e_send++;
                if (tx_join())
                    break;
                continue;
            }
            while (!((ev = rd(HR_EVSTAT)) & (HEV_TX | HEV_TXEXC)) && us(now() - t) < 60000)
                ;
            u = us(now() - t);
            if (!(ev & (HEV_TX | HEV_TXEXC))) {
                e_lost++;
                if (tx_join())
                    break;
                continue;
            }
            if (fc_us) {
                w[i] += fc_us;
                nw[i]++;
            }
            if (fix_us) {
                fx[i] += fix_us;
                nfx[i]++;
            }
            fc = seek(txfid, HRX_HDR) ? 0xFFFF : rd(HR_DATA0);
            c[i][v][ev & HEV_TXEXC ? 3 : fc == 0xFFFF ? 4 : fc & 0x0800 || u > 2400 ? 2 : u > 1932 ? 1 : 0]++;
            rd(HR_TXFID);
            wr(HR_EVACK, ev & ~HEV_CMD);
        }
    }
    out("OKNO: krotka / dluga / powtorka / bez ACK / inne\r\n");
    for (i = 0; i < 14; i++) {
        out("OKNO t=%u, wpis FC %u us, adresu %u us (%u z %u):", at[i], nw[i] ? w[i] / nw[i] : 0,
            nfx[i] ? fx[i] / nfx[i] : 0, nfx[i], nw[i]);
        for (v = 0; v < 3; v++)
            out("  %s %u/%u/%u/%u/%u", v == 0 ? "C" : v == 1 ? "V" : "P", c[i][v][0], c[i][v][1],
                c[i][v][2], c[i][v][3], c[i][v][4]);
        out("\r\n");
    }
    out("OKNO bledy zlecenia %d, zgubione %d\r\n", e_send, e_lost);
    tx_late = 0;
    fc_at = -1;
    fc_early = 0;
    cmd(HCMD_DISABLE, 0, 500000);
}

/* Czy karta dokłada WEP w każdym trybie pracy? Jeden tryb na uruchomienie (zawieszenie nie psuje
 * reszty). Pierwsza próba nie ma losowego odczekania, więc 8 bajtów widać w każdej ramce z osobna. */
static void tx_modes(int cfg)
{
    static const BYTE conf[4][2] = { { 3, 0 }, { 3, 1 }, { 3, 2 }, { 1, 0 } };     /* port, nasłuch */
    /* tryby 4-9: zwykły port 3 i inna wartość rekordu szyfrowania. W Prism bit 0x10 oznacza
     * szyfrowanie po stronie hosta, 0x80 odszyfrowanie; w Agere opisane są tylko 0, 1 i 2. */
    static const WORD enc[6][2] = { { HRID_WEPON, 0x02 }, { HRID_WEPON, 0x10 }, { HRID_WEPON, 0x11 },
                                    { HRID_WEPON, 0x90 }, { HRID_WEPON, 0x80 }, { 0xFC28, 0x10 } };
    WORD back = 0xFFFF;
    static const WORD kfc[4] = { 0x0108, 0x4108, 0x4108, 0x0109 };
    static const char *const nm[4] = { "jawna", "Protected", "Protected+NOCRYPT", "zla wersja" };
    static WORD d[4][40], c[4][4];              /* krótka, długa, powtórka, bez ACK */
    static BYTE body[100];
    BYTE h[30];
    int k, v, q, j, n[4] = { 0 }, r, e_send = 0, e_lost = 0;
    LONGLONG t, last = 0;
    DWORD u;
    WORD ev, fc, x;

    memcpy(body, llc_eapol, 8);
    body[8] = body[9] = 1;
    tx_own = 1;
    tx_var = tx_late = tx_retry = 0;
    blind = 1;
    use_port = cfg < 4 ? conf[cfg][0] : 3;
    use_mon = cfg < 4 ? conf[cfg][1] : 0;
    if (cfg >= 4) {
        enc_rid = enc[cfg - 4][0];
        enc_val = enc[cfg - 4][1];
    }
    use_prom = use_wep = 0;
    use_rate = 1;
    quiet = hold = 1;
    eapol_ms = 1500;
    r = tx_join();
    out("TRYB %d: port %d, nasluch %d, asocjacja %d\r\n", cfg, use_port, use_mon, r);
    if (enc_rid) {
        rid_word(enc_rid, &back);
        out("TRYB %d: rekord %04x ustawiony na %04x, odczyt %04x\r\n", cfg, enc_rid, enc_val, back);
    }
    if (r >= 0 && r != 7 && r != 10)
        for (k = 0; k < 120 && e_lost < 5 && e_send < 5; k++) {
            v = k & 3;
            while (us(now() - last) < 8000)
                ;
            tx_nc = v == 2;
            make_hdr(h, kfc[v], bssid);
            tx_free = 1;
            drain();
            if (tx_lay && new_buf())
                break;
            t = last = now();
            if ((q = send_hdr(h, body, sizeof body))) {
                if (!e_send++)
                    out("TRYB pierwszy blad zlecenia: %d (%s)\r\n", q, nm[v]);
                continue;
            }
            while (!((ev = rd(HR_EVSTAT)) & (HEV_TX | HEV_TXEXC)) && us(now() - t) < 100000)
                ;
            u = us(now() - t);
            if (!(ev & (HEV_TX | HEV_TXEXC))) {
                if (!e_lost++)
                    out("TRYB pierwsze zgubione nadanie: ramka %d (%s)\r\n", k + 1, nm[v]);
                continue;
            }
            fc = seek(txfid, HRX_HDR) ? 0xFFFF : rd(HR_DATA0);
            q = ev & HEV_TXEXC ? 3 : fc & 0x0800 || u > 2400 ? 2 : u > 1932 ? 1 : 0;
            c[v][q]++;
            if (q < 2 && n[v] < 40)
                d[v][n[v]++] = (WORD)u;
            rd(HR_TXFID);
            wr(HR_EVACK, ev & ~HEV_CMD);
        }
    for (v = 0; v < 4; v++) {
        for (k = 1; k < n[v]; k++) {
            x = d[v][k];
            for (j = k; j > 0 && d[v][j - 1] > x; j--)
                d[v][j] = d[v][j - 1];
            d[v][j] = x;
        }
        out("TRYB %d %s: krotkich %u, dlugich %u, powtorka %u, bez ACK %u; min %u, mediana %u us\r\n", cfg,
            nm[v], c[v][0], c[v][1], c[v][2], c[v][3], n[v] ? d[v][0] : 0, n[v] ? d[v][n[v] / 2] : 0);
    }
    out("TRYB bledy zlecenia %d, zgubione %d\r\n", e_send, e_lost);
    tx_nc = 0;
    cmd(HCMD_DISABLE, 0, 500000);
}

/* Jak firmware chce dostawać ramki do nadania: typ portu, TX z oddaniem bufora albo bez, układ
 * ramki; osobno zarządzająca (auth) i dane (EAPOL-Start). Po jednej ramce do własnego routera. */
static void tx_scan(void)
{
    static const BYTE auth[6] = { 0, 0, 1, 0, 0, 0 };
    static const BYTE start[12] = { 0xAA, 0xAA, 3, 0, 0, 0, 0x88, 0x8E, 1, 1, 0, 0 };
    static const BYTE ports[3] = { 1, 3, 6 };
    BYTE h[30];
    int k, r, e, data;
    WORD ev, st;
    LONGLONG t;

    if (cmd(HCMD_ACCESS, HRID_OWNMAC, 100000) || seek(HRID_OWNMAC, 4))
        return;
    rd_bytes(me, 6);
    blind = 1;
    use_mon = use_prom = use_wep = 0;
    tx_var = 4;                                 /* bez poprawiania adresu: tu liczy się samo przyjęcie */
    for (k = 0; k < 36; k++) {
        use_port = ports[k / 12];
        tx_own = k / 6 & 1;
        tx_lay = k / 2 % 3;
        data = k & 1;
        if (cmd(HCMD_INIT, 0, 2000000)) {
            out("SKAN %d: INIT nie dziala\r\n", k);
            return;
        }
        wr(HR_INTEN, 0);
        wr(HR_EVACK, 0xFFFF);
        if ((r = port_on(own_chan)) || (r = cmd(HCMD_ALLOC, 1600, 100000)) ||
            (r = wait_reg(HR_EVSTAT, HEV_ALLOC, HEV_ALLOC, 100000))) {
            out("SKAN port %d: wlaczenie albo bufor %d\r\n", use_port, r);
            k |= 11;                            /* ten typ portu odpada */
            continue;
        }
        txfid = rd(HR_ALLOCFID);
        wr(HR_EVACK, HEV_ALLOC);
        tx_free = 1;
        make_hdr(h, data ? 0x0108 : 0x00B0, bssid);
        t = now();
        e = send_hdr(h, data ? start : auth, data ? 12 : 6);
        ev = 0;
        st = 0xFFFF;
        while (!e && !((ev = rd(HR_EVSTAT)) & (HEV_TX | HEV_TXEXC)) && us(now() - t) < 60000)
            ;
        if (ev & (HEV_TX | HEV_TXEXC)) {
            WORD f = rd(HR_TXFID);
            st = seek(f, 0) ? 0xFFFE : rd(HR_DATA0);
        }
        out("SKAN port %d, %s, uklad %d, %s: zlecenie %d, %s, status %04x, %u us\r\n", use_port,
            tx_own ? "bez oddania" : "z oddaniem ", tx_lay, data ? "dane" : "auth", e,
            ev & HEV_TX ? "ACK" : ev & HEV_TXEXC ? "bez ACK" : "bez zdarzenia", st, us(now() - t));
    }
    cmd(HCMD_DISABLE, 0, 500000);
}

/* Kilka ramek w jednym włączeniu: co się dzieje z buforem, adresem 1 i czasem. how: bit 0 =
 * TX z oddaniem bufora, bit 1 = poprawianie adresu 1 (tylko bez oddania). */
static void tx_chain(int how)
{
    static const BYTE auth[6] = { 0, 0, 1, 0, 0, 0 };
    static const WORD fcs[10] = { 0x00B0, 0x00B0, 0x0108, 0x4108, 0x0108, 0x4108, 0x0108, 0x4108, 0x0108, 0x4108 };
    static BYTE body[100];
    BYTE h[30], z[26];
    int k, e, e2, r, data;
    WORD ev, st, all, f;
    LONGLONG t;
    DWORD u;

    memcpy(body, llc_eapol, 8);
    body[8] = body[9] = 1;
    if (cmd(HCMD_ACCESS, HRID_OWNMAC, 100000) || seek(HRID_OWNMAC, 4))
        return;
    rd_bytes(me, 6);
    blind = 1;
    quiet = 1;
    use_port = 3;
    use_rate = 1;
    use_mon = use_prom = use_wep = 0;
    tx_own = !(how & 1);
    tx_var = how & 2 ? 0 : 4;
    if ((r = cmd(HCMD_INIT, 0, 2000000)) || (r = port_on(own_chan)) || (r = new_buf())) {
        out("CIAG wlaczenie: %d\r\n", r);
        return;
    }
    for (k = 0; k < 10; k++) {
        data = (fcs[k] & 0x0C) == 8;
        make_hdr(h, fcs[k], bssid);
        e2 = 0;
        t = now();
        e = send_hdr(h, data ? body : auth, data ? (int)sizeof body : 6);
        if (e) {                                /* odmowa: to samo z nowym buforem */
            if ((r = new_buf())) {
                out("CIAG %d: zlecenie %d, nowy bufor %d\r\n", k + 1, e, r);
                break;
            }
            t = now();
            e2 = send_hdr(h, data ? body : auth, data ? (int)sizeof body : 6);
        }
        all = 0;
        u = 0;
        st = f = 0xFFFF;
        memset(z, 0, sizeof z);
        while (us(now() - t) < 60000 && (!(all & (HEV_TX | HEV_TXEXC)) || (!tx_own && !(all & HEV_ALLOC)))) {
            ev = rd(HR_EVSTAT) & (HEV_RX | HEV_TX | HEV_TXEXC | HEV_ALLOC | HEV_INFO);
            if (!ev)
                continue;
            if (ev & (HEV_TX | HEV_TXEXC)) {
                u = us(now() - t);
                f = rd(HR_TXFID);
                if (!seek(f, 0)) {
                    rd_bytes(z, 26);
                    st = z[0] | z[1] << 8;
                }
            }
            if (ev & HEV_ALLOC)
                txfid = rd(HR_ALLOCFID);
            if (ev & HEV_RX)
                rd(HR_RXFID);
            if (ev & HEV_INFO)
                rd(HR_INFOFID);
            wr(HR_EVACK, ev);
            all |= ev;
        }
        tx_free = 1;
        out("CIAG %d fc=%04x: zlecenie %d, po nowym buforze %d, %s%s, %u us, bufor %04x, TXFID %04x, status %04x,"
            " fc po %02x%02x, adres 1 %s\r\n", k + 1, fcs[k], e, e2,
            all & HEV_TX ? "ACK" : all & HEV_TXEXC ? "bez ACK" : "bez zdarzenia", all & HEV_ALLOC ? " +ALLOC" : "", u,
            txfid, f, st, z[15], z[14], memcmp(z + 18, bssid, 6) ? "zmieniony" : "dobry");
        if (e2 < 0 || (!all && e <= 0))
            break;
    }
    cmd(HCMD_DISABLE, 0, 500000);
}

/* Ślad nadawania dla firmware 9.x, które trzyma ramkę do następnego zlecenia. Bufor czekającej
 * ramki jest nietykalny: każda ramka dostaje nowy bufor, a zdarzenie
 * przypisujemy po TXFID. fix = 1: poprawianie adresu 1 zaraz po zleceniu. */
static void tx_trace(int fix)
{
    static const BYTE auth[6] = { 0, 0, 1, 0, 0, 0 };
    static struct { WORD fid, fc; LONGLONG t; BYTE done; } q[24];
    static BYTE body[100];
    BYTE h[30], z[26];
    int k, i, e, r, data;
    WORD ev, f;
    LONGLONG t, te;

    memcpy(body, llc_eapol, 8);
    body[8] = body[9] = 1;
    if (cmd(HCMD_ACCESS, HRID_OWNMAC, 100000) || seek(HRID_OWNMAC, 4))
        return;
    rd_bytes(me, 6);
    blind = quiet = 1;
    use_port = 3;
    use_rate = 1;
    use_mon = use_prom = use_wep = 0;
    tx_own = 1;
    tx_var = fix ? 0 : 4;
    if ((r = cmd(HCMD_INIT, 0, 2000000)) || (r = port_on(own_chan))) {
        out("SLAD wlaczenie: %d\r\n", r);
        return;
    }
    for (k = 0; k < 24; k++) {
        q[k].fc = k < 2 || k == 23 ? 0x00B0 : k & 1 ? 0x4108 : 0x0108;
        data = (q[k].fc & 0x0C) == 8;
        if ((r = new_buf())) {
            out("SLAD %d: brak bufora %d\r\n", k + 1, r);
            break;
        }
        tx_free = 1;
        make_hdr(h, q[k].fc, bssid);
        n_fix = fix_us = 0;
        q[k].fid = txfid;
        q[k].t = t = now();
        e = send_hdr(h, data ? body : auth, data ? (int)sizeof body : 6);
        while (us(now() - t) < 3000)
            ;
        memset(z, 0, sizeof z);
        if (!seek(txfid, 0))
            rd_bytes(z, 26);
        out("SLAD %d zlecona fc=%04x bufor %04x: %d, po 3 ms fc %02x%02x adres 1 %s, poprawek %u (%u us)\r\n",
            k + 1, q[k].fc, txfid, e, z[15], z[14], memcmp(z + 18, bssid, 6) ? "ZLY" : "dobry", n_fix, fix_us);
        if (e)
            break;
        while (us(now() - t) < 40000) {
            ev = rd(HR_EVSTAT) & (HEV_RX | HEV_TX | HEV_TXEXC | HEV_ALLOC | HEV_INFO);
            te = now();
            if (ev & (HEV_TX | HEV_TXEXC)) {
                f = rd(HR_TXFID);
                for (i = k; i >= 0 && (q[i].fid != f || q[i].done); i--)
                    ;
                memset(z, 0, sizeof z);
                if (!seek(f, 0))
                    rd_bytes(z, 26);
                out("SLAD   koniec ramki %d (fc=%04x) bufor %04x: %s, %u us od zlecenia, %u us od ostatniego,"
                    " status %02x%02x, fc %02x%02x, adres 1 %s\r\n", i + 1, i < 0 ? 0 : q[i].fc, f,
                    ev & HEV_TX ? "ACK" : "bez ACK", i < 0 ? 0 : us(te - q[i].t), us(te - t), z[1], z[0],
                    z[15], z[14], memcmp(z + 18, bssid, 6) ? "ZLY" : "dobry");
                if (i >= 0)
                    q[i].done = 1;
            }
            if (ev & HEV_RX)
                rd(HR_RXFID);
            if (ev & HEV_INFO)
                rd(HR_INFOFID);
            if (ev)
                wr(HR_EVACK, ev);
        }
    }
    cmd(HCMD_DISABLE, 0, 500000);
}

/* Kto dokłada WEP: ramki jawne i Protected na zmianę przy różnych ustawieniach szyfrowania.
 * Liczą się tylko ramki, które wyszły z dobrym adresem 1; zdarzenie dopasowane po TXFID. */
static void tx_enc(int cfg)
{
    static const struct { signed char enc, keys; } c[5] = { { 0, 0 }, { 1, 1 }, { 2, 0 }, { 0, 1 }, { 2, 1 } };
    static const BYTE auth[6] = { 0, 0, 1, 0, 0, 0 };
    static BYTE body[100];
    static WORD d[2][30];
    int n[2][5] = { { 0 } };                    /* ACK od razu, po powtórce, bez ACK, zły adres, zgubione */
    BYTE h[30], z[26];
    int k, e, r, v, q, j;
    WORD ev, f, x;
    LONGLONG t = 0;
    DWORD u;

    memcpy(body, llc_eapol, 8);
    body[8] = body[9] = 1;
    if (cmd(HCMD_ACCESS, HRID_OWNMAC, 100000) || seek(HRID_OWNMAC, 4))
        return;
    rd_bytes(me, 6);
    blind = quiet = 1;
    use_port = 3;
    use_rate = 1;
    use_mon = use_prom = use_wep = 0;
    use_keys = c[cfg].keys;
    enc_rid = HRID_WEPON;
    enc_val = (WORD)c[cfg].enc;
    tx_own = 1;
    tx_var = 4;
    if ((r = cmd(HCMD_INIT, 0, 2000000)) || (r = port_on(own_chan))) {
        out("SZYFR %d wlaczenie: %d\r\n", cfg, r);
        return;
    }
    for (k = -2; k < 60; k++) {                 /* dwie ramki auth na rozruch */
        v = k & 1;
        if ((r = new_buf())) {
            out("SZYFR brak bufora przy %d: %d\r\n", k, r);
            break;
        }
        tx_var = k < 0 ? 4 : 0;
        make_hdr(h, k < 0 ? 0x00B0 : v ? 0x4108 : 0x0108, bssid);
        f = txfid;
        t = now();
        if ((e = send_hdr(h, k < 0 ? auth : body, k < 0 ? 6 : (int)sizeof body))) {
            out("SZYFR zlecenie %d: %d\r\n", k, e);
            break;
        }
        for (u = 0; us(now() - t) < 80000;) {
            ev = rd(HR_EVSTAT) & (HEV_RX | HEV_TX | HEV_TXEXC | HEV_INFO);
            if (ev & (HEV_TX | HEV_TXEXC)) {
                x = rd(HR_TXFID);
                if (x == f && !u)
                    u = us(now() - t);
            }
            if (ev & HEV_RX)
                rd(HR_RXFID);
            if (ev & HEV_INFO)
                rd(HR_INFOFID);
            if (ev)
                wr(HR_EVACK, ev);
            if (u)
                break;
        }
        if (k < 0)
            continue;
        memset(z, 0, sizeof z);
        if (!seek(f, 0))
            rd_bytes(z, 26);
        q = !u ? 4 : memcmp(z + 18, bssid, 6) ? 3 : ev & HEV_TXEXC ? 2 : z[15] & 8 ? 1 : 0;
        if (!q && n[v][0] < 30)
            d[v][n[v][0]] = (WORD)u;
        n[v][q]++;
    }
    for (v = 0; v < 2; v++) {
        q = n[v][0] > 30 ? 30 : n[v][0];
        for (k = 1; k < q; k++) {
            x = d[v][k];
            for (j = k; j > 0 && d[v][j - 1] > x; j--)
                d[v][j] = d[v][j - 1];
            d[v][j] = x;
        }
        out("SZYFR %d (FC20=%d, klucze %d) %s: ACK od razu %d (min %u, mediana %u us), po powtorce %d, bez ACK %d,"
            " zly adres %d, zgubione %d\r\n", cfg, c[cfg].enc, c[cfg].keys, v ? "Protected" : "jawna    ", n[v][0],
            q ? d[v][0] : 0, q ? d[v][q / 2] : 0, n[v][1], n[v][2], n[v][3], n[v][4]);
    }
    use_keys = 0;
    enc_rid = 0;
    cmd(HCMD_DISABLE, 0, 500000);
}

static void matrix(void)
{
    static const BYTE start[12] = { 0xAA, 0xAA, 3, 0, 0, 0, 0x88, 0x8E, 1, 1, 0, 0 };
    static const struct { WORD fc; BYTE own, var; } tab[] = {
        { 0x0008, 0, 4 }, { 0x0008, 1, 4 }, { 0x0108, 1, 4 }, { 0x0108, 1, 0 }, { 0x4108, 1, 0 },
        { 0x0108, 1, 0 }, { 0x4108, 1, 0 }
    };
    BYTE h[30], z[26];
    unsigned i;
    int r;

    use_port = 3;
    use_mon = use_prom = 0;
    blind = 1;
    cmd(HCMD_INIT, 0, 2000000);
    wr(HR_INTEN, 0);
    wr(HR_EVACK, 0xFFFF);
    if (cmd(HCMD_ACCESS, HRID_OWNMAC, 100000) || seek(HRID_OWNMAC, 4))
        return;
    rd_bytes(me, 6);
    if (port_on(own_chan) || cmd(HCMD_ALLOC, 1600, 100000) ||
        wait_reg(HR_EVSTAT, HEV_ALLOC, HEV_ALLOC, 100000))
        return;
    txfid = rd(HR_ALLOCFID);
    wr(HR_EVACK, HEV_ALLOC);
    for (i = 0; i < sizeof tab / sizeof tab[0]; i++) {
        LONGLONG t = now();
        WORD seen = 0;

        tx_own = tab[i].own;
        tx_var = tab[i].var;
        make_hdr(h, tab[i].fc, bssid);
        tx_free = 1;
        r = send_hdr(h, start, 12);
        out("ramka %u: fc=%04x wlasny bufor %d, pilnowanie %d, bufor %04x: %d\r\n", i + 1,
            tab[i].fc, tx_own, tx_var == 0, txfid, r);
        if (r)
            return;
        while (us(now() - t) < 100000 &&
               !(seen & (HEV_TX | HEV_TXEXC) && (tx_own || seen & HEV_ALLOC))) {
            WORD ev = rd(HR_EVSTAT) & (HEV_RX | HEV_TX | HEV_TXEXC | HEV_ALLOC | HEV_INFO);
            if (ev & (HEV_TX | HEV_TXEXC)) {
                WORD f = rd(HR_TXFID);
                memset(z, 0, sizeof z);
                if (!seek(f, 0))
                    rd_bytes(z, 26);
                out("    +%u us %s TXFID=%04x st=%02x%02x fc=%02x%02x a1 %s, poprawek %u\r\n",
                    us(now() - t), ev & HEV_TX ? "ACK" : "BLAD", f, z[1], z[0], z[15], z[14],
                    memcmp(z + 18, bssid, 6) ? "zly" : "dobry", n_fix);
            }
            if (ev & HEV_ALLOC)
                txfid = rd(HR_ALLOCFID);
            if (ev & HEV_RX)
                rd(HR_RXFID);
            if (ev)
                wr(HR_EVACK, ev);
            seen |= ev;
        }
    }
    cmd(HCMD_DISABLE, 0, 500000);
}

static int monitor(int assoc)
{
    static const BYTE order[14] = { 6, 1, 11, 2, 3, 4, 5, 7, 8, 9, 10, 12, 13, 14 };
    WORD mask = 0;
    int k, ch, r;

    if (rid_word(HRID_CHANNELS, &mask) || !mask)
        return 7;
    for (k = 0; k < 14; k++) {
        ch = order[k];
        if (!(mask >> (ch - 1) & 1))
            continue;
        r = listen(ch, 1500, 0);
        if (r)
            return 7;
        counts("kanal", ch);
        if (own_chan)
            break;
    }
    if (!own_chan || !(mask >> (own_chan - 1) & 1))
        return 8;
    if (assoc) {
        if (!ssid[1] && assoc != 3000)
            return 8;
        if (assoc == 3000) {
            rx_matrix();
            return 0;
        }
        if (assoc == 5000) {
            rate_sets();
            return 0;
        }
        if (assoc >= 8300) {
            tx_enc(assoc - 8300);
            return 0;
        }
        if (assoc >= 8200) {
            tx_trace(assoc - 8200);
            return 0;
        }
        if (assoc >= 8100) {
            tx_chain(assoc - 8100);
            return 0;
        }
        if (assoc == 8000) {
            tx_scan();
            return 0;
        }
        if (assoc >= 7000) {
            tx_modes(assoc - 7000);
            return 0;
        }
        if (assoc == 6000) {
            fc_window();
            return 0;
        }
        if (assoc == 4000) {
            tx_time();
            return 0;
        }
        if (assoc == 2000) {
            matrix();
            return 0;
        }
        blind = assoc >= 1000 ? assoc / 10 % 10 + 1 : 0;
        if (blind)
            assoc = rx_mode == 'p' || rx_mode == 'w' ? 301 : 300;
        use_wep = rx_mode == 'w' || rx_mode == 'x' || rx_mode == 'y';
        use_port = assoc / 100;
        use_mon = assoc / 10 % 10;
        use_prom = assoc % 10;
        r = cmd(HCMD_INIT, 0, 2000000);         /* tryb nasłuchu z szukania ma zniknąć */
        wr(HR_INTEN, 0);
        wr(HR_EVACK, 0xFFFF);
        if (r)
            return 6;
        if (eap_test == 4) {
            LONGLONG w = now();
            for (r = 0; g_round < 24 && us(now() - w) < 40000000 && r >= 0; g_round++)
                r = tx_join();
        } else
            r = associate();
        out("wariant %d/%d: odebranych %u, do nas %u, w tym powtorek %u\r\n", assoc, blind, n_rx,
            n_to_me, n_retry);
        return r;
    }
    r = listen(own_chan, 60000, 12);
    counts("zbior, kanal", own_chan);
    return r ? 7 : 0;
}

static void dump_rid(WORD rid)
{
    WORD d[128], len, id, n, i;
    char line[128], *o;
    int r = cmd(HCMD_ACCESS, rid, 100000);

    if (r) {
        if (r < 0)
            out("%04x polecenie: %d\r\n", rid, r);
        return;
    }
    r = seek(rid, 0);
    if (r) {
        if (r == -1)
            out("%04x okno: %d\r\n", rid, r);
        return;
    }
    len = rd(HR_DATA0);                 /* długość w słowach, razem z numerem rekordu */
    id = rd(HR_DATA0);
    if (id != rid || len < 2)
        return;
    n = len - 1 > 128 ? 128 : len - 1;
    for (i = 0; i < n; i++)
        d[i] = rd(HR_DATA0);
    out("%04x dl=%u:", rid, (len - 1) * 2);
    for (i = 0; i < n; i += 8) {
        WORD k;
        o = line;
        for (k = i; k < n && k < i + 8; k++)
            o += wsprintfA(o, " %04x", d[k]);
        out("%s", line);
    }
    out("\r\n");
}

void WinMainCRTStartup(void)
{
    char *p = bench_args(), *dst = next_arg(&p), *port = next_arg(&p), *mode = next_arg(&p), *mac = next_arg(&p), *kf = next_arg(&p), *rate = next_arg(&p), *rxm = next_arg(&p);
    DWORD v = 0;
    LONGLONG t0;
    int r, i, variant = 0;

    if (mode && lstrlenA(mode) == 8 && mode[0] == 'a' && mode[5] >= '1' && mode[5] <= '6' &&
        mode[6] >= '0' && mode[6] <= '2' && (mode[7] | 1) == '1')
        variant = (mode[5] - '0') * 100 + (mode[6] - '0') * 10 + mode[7] - '0';
    if (mode && !lstrcmpA(mode, "blind000"))
        variant = 1000;
    if (mode && !lstrcmpA(mode, "blind010"))
        variant = 1010;
    if (mode && !lstrcmpA(mode, "blind020"))
        variant = 1020;
    if (mode && !lstrcmpA(mode, "odbior"))
        variant = 3000;
    if (mode && !lstrcmpA(mode, "predk"))
        variant = 5000;
    if (mode && lstrlenA(mode) == 5 && !memcmp(mode, "tryb", 4) && mode[4] >= '0' && mode[4] <= '9')
        variant = 7000 + mode[4] - '0';
    if (mode && lstrlenA(mode) == 5 && !memcmp(mode, "ciag", 4) && mode[4] >= '0' && mode[4] <= '3')
        variant = 8100 + mode[4] - '0';
    if (mode && lstrlenA(mode) == 5 && !memcmp(mode, "slad", 4) && (mode[4] | 1) == '1')
        variant = 8200 + mode[4] - '0';
    if (mode && lstrlenA(mode) == 6 && !memcmp(mode, "szyfr", 5) && mode[5] >= '0' && mode[5] <= '4')
        variant = 8300 + mode[5] - '0';
    if (mode && !lstrcmpA(mode, "skan"))
        variant = 8000;
    if (mode && !lstrcmpA(mode, "okno"))
        variant = 6000;
    if (mode && !lstrcmpA(mode, "czas"))
        variant = 4000;
    if (mode && !lstrcmpA(mode, "matrix"))
        variant = 2000;
    if (mode && kf && !lstrcmpA(mode, "wpa2")) {
        HANDLE f = CreateFileA(kf, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        DWORD got = 0;
        if (f == INVALID_HANDLE_VALUE)
            ExitProcess(2);
        ReadFile(f, pmk, 32, &got, NULL);
        CloseHandle(f);
        DeleteFileA(kf);
        if (got != 32)
            ExitProcess(2);
        do_wpa2 = 1;
        tx_own = 1;
        use_rate = rate && *rate == '1';
        rx_mode = rxm ? *rxm | 0x20 : 'n';
        if (rx_mode == 'e' || rx_mode == 'r' || rx_mode == 'f' || rx_mode == 'g') {
            eap_test = rx_mode == 'e' ? 1 : rx_mode == 'r' ? 2 : rx_mode == 'f' ? 3 : 4;
            rx_mode = 'm';
        }
        if (rx_mode == 't') {
            rx_mode = 'm';
            use_pm = 1;
        }
        tx_late = rxm && !(*rxm & 0x20);        /* wielka litera: bit Protected dopisywany */
        variant = 1000;
    }
    if (!dst || !port || !mode ||
        (lstrcmpA(mode, "id") && ((lstrcmpA(mode, "mon") && !variant) || !mac ||
          (*mac == 's' ? lstrlenA(mac) < 3 || lstrlenA(mac) > 65 || !(lstrlenA(mac) & 1)
                       : lstrlenA(mac) != 12))))
        ExitProcess(2);
    if (mac) {
        BYTE *to = *mac == 's' ? want_ssid + 2 : own;
        const char *h = mac + (*mac == 's');
        for (i = 0; h[i]; i++) {
            char c = h[i] | 0x20;
            to[i / 2] = to[i / 2] * 16 + (c >= 'a' ? c - 'a' + 10 : c - '0');
        }
        if (*mac == 's')
            want_ssid[1] = (BYTE)(i / 2);
    }
    for (; *port; port++) {
        char c = *port | 0x20;
        v = v * 16 + (c >= 'a' ? c - 'a' + 10 : c - '0');
    }
    if (v < 0x100 || v > 0xFFC0 || (v & 0x3F))
        ExitProcess(2);
    io = (WORD)v;
    if (bench_open(dst))
        ExitProcess(4);

    out("port %04x, rejestry przed:", io);
    for (i = 0; i < 0x40; i += 2)
        if (i != HR_DATA0 && i != 0x38 && i < 0x3A)
            out(" %02x=%04x", i, rd(i));
    out("\r\n");
    wr(HR_SW0, 0x5AA5);
    v = rd(HR_SW0);
    wr(HR_SW0, 0xA55A);
    if (v != 0x5AA5 || rd(HR_SW0) != 0xA55A) {
        out("brak karty: SW0 nie pamieta wartosci (%04x)\r\n", v);
        bench_close();
        ExitProcess(5);
    }
    wr(HR_INTEN, 0);
    wr(HR_EVACK, 0xFFFF);
    t0 = now();
    r = cmd(HCMD_INIT, 0, 2000000);
    out("INIT: %d, %u us, resp %04x %04x %04x\r\n", r, us(now() - t0),
        rd(HR_RESP0), rd(HR_RESP1), rd(HR_RESP2));
    wr(HR_INTEN, 0);
    wr(HR_EVACK, 0xFFFF);
    if (r) {
        bench_close();
        ExitProcess(6);
    }
    {                                           /* na czym mierzymy: wersja i układ ramki */
        WORD w[4] = { 0 };
        if (!cmd(HCMD_ACCESS, 0xFD20, 100000) && !seek(0xFD20, 4))
            for (i = 0; i < 4; i++)
                w[i] = rd(HR_DATA0);
        tx_lay = w[2] >= 9;
        if (variant >= 4000 && kf && *kf >= '0' && *kf <= '2')
            tx_lay = *kf - '0';
        out("FIRMWARE %u.%02u, uklad ramki TX %d\r\n", w[2], w[3], tx_lay);
    }
    if (mac) {
        r = monitor(variant);
        cmd(HCMD_INIT, 0, 2000000);     /* wraca konfiguracja domyślna, port wyłączony */
        wr(HR_INTEN, 0);
        wr(HR_EVACK, 0xFFFF);
    } else {
        for (i = 0xFC00; i <= 0xFDFF; i++)
            dump_rid((WORD)i);
    }
    out("koniec: %d\r\n", r);
    bench_close();
    ExitProcess(r);
}
