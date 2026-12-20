/* Kryptografia WPA2-PSK/CCMP napisana od zera z norm: FIPS 180 (SHA-1), RFC 2104 (HMAC),
 * FIPS 197 (AES-128), RFC 3394 (Key Wrap), IEEE 802.11i (PRF, CCMP). Bez CRT i bez systemu:
 * ten sam plik w programach testowych, w sterowniku i w testach na Macu (tests/). */
#ifndef WPA2_H
#define WPA2_H

typedef unsigned char u8;
typedef unsigned int u32;

typedef struct { u32 rk[44]; } AES;

void hmac_sha1(const u8 *key, int klen, const u8 *msg, int len, u8 out[20]);
int wpa_pmk(const u8 *pass, int plen, const u8 *ssid, int slen, u8 out[32]);
void wpa_prf(const u8 *key, int klen, const char *label, const u8 *data, int dlen, u8 *out, int n);
void wpa_ptk(const u8 pmk[32], const u8 *aa, const u8 *spa, const u8 *anonce, const u8 *snonce,
             u8 ptk[48]);                       /* KCK, KEK, TK po 16 bajtów */
void aes_init(AES *a, const u8 key[16]);
void aes_enc(const AES *a, const u8 in[16], u8 out[16]);
void aes_dec(const AES *a, const u8 in[16], u8 out[16]);
int aes_unwrap(const u8 kek[16], const u8 *in, int len, u8 *out);   /* out: len-8; 0 = OK */

/* hdr: 24-bajtowy nagłówek 802.11 (bez QoS i adresu 4). pn: 6 bajtów, pn[0] najmłodszy.
 * seal: out = nagłówek CCMP (8) + szyfrogram + MIC (8), zwraca długość.
 * open: in = to samo; zwraca długość danych albo -1 (zły MIC). */
int ccmp_seal(const AES *a, const u8 *hdr, const u8 pn[6], int keyid, const u8 *in, int len, u8 *out);
int ccmp_open(const AES *a, const u8 *hdr, const u8 *in, int len, u8 *out);

/* RC4 (WEP): out = in ^ strumień. */
void rc4(const u8 *key, int klen, const u8 *in, int len, u8 *out);

/* Ramka CCMP, którą karta Hermes (firmware 6.14, WEP włączony) „odszyfrowała” jako WEP:
 * obcięła 4 pierwsze bajty (PN0, PN1, 0, numer klucza) i 4 ostatnie (pół MIC), a resztę
 * przepuściła przez RC4 z kluczem 3 bajty IV | wepkey. Odtwarza ramkę i sprawdza pozostałe
 * 4 bajty MIC. pn: ostatni przyjęty licznik, po powodzeniu nowy (zawsze większy).
 * tmp: len + 8 bajtów. Zwraca długość danych albo -1. */
int ccmp_open_wep(const AES *a, const u8 *hdr, const u8 wepkey[5], u8 pn[6],
                  const u8 *in, int len, u8 *tmp, u8 *out);

#endif
