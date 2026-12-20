/* Testy lib/wpa2.c na Macu: make -C tests */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../lib/wpa2.h"

static int bad;

static int hex(const char *s, u8 *o)
{
    int n = 0;
    unsigned v;
    for (; *s; s += 2, n++) {
        sscanf(s, "%2x", &v);
        o[n] = (u8)v;
    }
    return n;
}

static void is(const char *name, const u8 *got, const char *want)
{
    u8 w[256];
    int n = hex(want, w), ok = !memcmp(got, w, n);
    printf("%s %s\n", ok ? "ok  " : "BLAD", name);
    bad |= !ok;
}

int main(void)
{
    u8 k[64], d[256], o[256], p[256], h[24], pn[6];
    AES a;
    int n, i;

    bad |= wpa_pmk((const u8 *)"password", 8, (const u8 *)"IEEE", 4, o);
    is("PMK IEEE 802.11i", o, "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e");
    bad |= !wpa_pmk(k, 7, d, 4, o) || !wpa_pmk(k, 64, d, 4, o) || !wpa_pmk(k, 8, d, 33, o);

    memset(k, 0x0b, 20);
    hmac_sha1(k, 20, (const u8 *)"Hi There", 8, o);
    is("HMAC-SHA1 RFC 2202 nr 1", o, "b617318655057264e28bc0b6fb378c8ef146be00");
    memset(d, 0xaa, 80);
    hmac_sha1(d, 80, (const u8 *)"Test Using Larger Than Block-Size Key - Hash Key First", 54, o);
    is("HMAC-SHA1 RFC 2202 nr 6", o, "aa4ae5e15272d00e95705637ce8a3b55ed402112");
    wpa_prf(k, 20, "prefix", (const u8 *)"Hi There", 8, o, 64);
    is("PRF-512 802.11i", o, "bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee"
       "75df78c3d31e0f889f012120c0862beb67753e7439ae242edb8373698356cf5a");

    hex("000102030405060708090a0b0c0d0e0f", k);
    hex("00112233445566778899aabbccddeeff", d);
    aes_init(&a, k);
    aes_enc(&a, d, o);
    is("AES-128 FIPS 197", o, "69c4e0d86a7b0430d8cdb78070b4c55a");
    aes_dec(&a, o, o);
    is("AES-128 odwrotnie", o, "00112233445566778899aabbccddeeff");
    n = hex("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5", d);
    i = aes_unwrap(k, d, n, o);
    is("Key Unwrap RFC 3394", o, "00112233445566778899aabbccddeeff");
    bad |= i != 0;
    d[3] ^= 1;
    if (!aes_unwrap(k, d, n, o)) { puts("BLAD unwrap przyjal uszkodzone dane"); bad = 1; }

    hex("c97c1f67ce371185514a8a19f2bdd52f", k);
    hex("0848c32c0fd2e128a57c5030f1844408abaea5b8fcba8033", h);
    hex("0ce7769703b5", pn);                            /* PN = B5039776E70C */
    n = hex("f8ba1a55d02f85ae967bb62fb6cda8eb7e78a050", d);
    aes_init(&a, k);
    n = ccmp_seal(&a, h, pn, 0, d, n, o);
    is("CCMP 802.11i", o, "0ce70020769703b5"
       "f3d0a2fe9a3dbf2342a643e43246e80c3c04d0197845ce0b16f97623");
    h[1] ^= 0x08;                                       /* Retry i numer ramki nie wchodzą do MIC */
    h[23] ^= 0x55;
    i = ccmp_open(&a, h, o, n, p);
    if (i != 20 || memcmp(p, d, 20)) { puts("BLAD CCMP otwarcie"); bad = 1; }
    for (i = 0; i < n; i++) {                           /* każde przekłamanie ma być wykryte */
        if (i == 2 || i == 3) continue;                 /* bajt zarezerwowany, numer klucza */
        o[i] ^= 4;
        if (ccmp_open(&a, h, o, n, p) >= 0) { printf("BLAD CCMP bajt %d\n", i); bad = 1; }
        o[i] ^= 4;
    }
    rc4((const u8 *)"Key", 3, (const u8 *)"Plaintext", 9, o);
    is("RC4", o, "bbf316e8d940af0ad3");
    {                                                   /* naśladujemy kartę */
        static const u8 wk[5] = { 0x22, 0x22, 0x22, 0x22, 0x22 };
        u8 last[6] = { 0xF0, 0xFF, 0x01, 0, 0, 0 }, cur[6] = { 0x05, 0x00, 0x02, 0, 0, 0 };
        u8 iv[8], m[256], t[256];
        n = ccmp_seal(&a, h, cur, 1, d, 20, o);         /* licznik przeskoczył przez 16 bitów */
        memcpy(iv, o, 3);
        memcpy(iv + 3, wk, 5);
        rc4(iv, 8, o + 4, n - 8, m);
        i = ccmp_open_wep(&a, h, wk, last, m, n - 8, t, p);
        if (i != 20 || memcmp(p, d, 20) || memcmp(last, cur, 6)) { puts("BLAD cofanie WEP"); bad = 1; }
        else puts("ok   cofanie WEP, licznik przez granice 16 bitow");
        if (ccmp_open_wep(&a, h, wk, last, m, n - 8, t, p) >= 0) { puts("BLAD powtorka przyjeta"); bad = 1; }
        last[0] = 0;
        m[10] ^= 1;
        if (ccmp_open_wep(&a, h, wk, last, m, n - 8, t, p) >= 0) { puts("BLAD uszkodzona przyjeta"); bad = 1; }
    }
    puts(bad ? "SA BLEDY" : "wszystko OK");
    return bad;
}
