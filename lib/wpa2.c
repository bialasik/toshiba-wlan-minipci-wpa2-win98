/* Opis: wpa2.h. Kod własny. */
#include "wpa2.h"

void *memcpy(void *, const void *, __SIZE_TYPE__);
void *memset(void *, int, __SIZE_TYPE__);
int memcmp(const void *, const void *, __SIZE_TYPE__);

/* ---------- SHA-1, HMAC, PRF ---------- */

typedef struct { u32 h[5], n; u8 b[64]; } SHA;

static u32 rol(u32 x, int n) { return x << n | x >> (32 - n); }

static void sha_block(SHA *s)
{
    u32 w[80], a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4], f, k, t;
    int i;

    for (i = 0; i < 16; i++)
        w[i] = (u32)s->b[i * 4] << 24 | s->b[i * 4 + 1] << 16 | s->b[i * 4 + 2] << 8 | s->b[i * 4 + 3];
    for (; i < 80; i++)
        w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    for (i = 0; i < 80; i++) {
        if (i < 20)      { f = (b & c) | (~b & d);          k = 0x5A827999; }
        else if (i < 40) { f = b ^ c ^ d;                   k = 0x6ED9EBA1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
        else             { f = b ^ c ^ d;                   k = 0xCA62C1D6; }
        t = rol(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rol(b, 30); b = a; a = t;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d; s->h[4] += e;
}

static void sha_init(SHA *s)
{
    s->h[0] = 0x67452301; s->h[1] = 0xEFCDAB89; s->h[2] = 0x98BADCFE;
    s->h[3] = 0x10325476; s->h[4] = 0xC3D2E1F0; s->n = 0;
}

static void sha_add(SHA *s, const u8 *p, int len)
{
    while (len-- > 0) {
        s->b[s->n++ & 63] = *p++;
        if (!(s->n & 63))
            sha_block(s);
    }
}

static void sha_end(SHA *s, u8 out[20])
{
    u32 bits = s->n * 8;
    u8 c = 0x80, z = 0, l[8] = { 0 };
    int i;

    sha_add(s, &c, 1);
    while ((s->n & 63) != 56)
        sha_add(s, &z, 1);
    for (i = 0; i < 4; i++)
        l[4 + i] = (u8)(bits >> (24 - 8 * i));
    sha_add(s, l, 8);
    for (i = 0; i < 20; i++)
        out[i] = (u8)(s->h[i / 4] >> (24 - 8 * (i & 3)));
}

static void hmac_start(SHA *s, const u8 *key, int klen, u8 pad[64])
{
    u8 x[64];
    int i;

    memset(pad, 0, 64);
    if (klen > 64) {
        sha_init(s);
        sha_add(s, key, klen);
        sha_end(s, pad);
    } else
        memcpy(pad, key, klen);
    for (i = 0; i < 64; i++)
        x[i] = pad[i] ^ 0x36;
    sha_init(s);
    sha_add(s, x, 64);
}

static void hmac_stop(SHA *s, u8 pad[64], u8 out[20])
{
    int i;

    sha_end(s, out);
    for (i = 0; i < 64; i++)
        pad[i] ^= 0x5C;
    sha_init(s);
    sha_add(s, pad, 64);
    sha_add(s, out, 20);
    sha_end(s, out);
}

void hmac_sha1(const u8 *key, int klen, const u8 *msg, int len, u8 out[20])
{
    SHA s;
    u8 pad[64];

    hmac_start(&s, key, klen, pad);
    sha_add(&s, msg, len);
    hmac_stop(&s, pad, out);
}

void wpa_prf(const u8 *key, int klen, const char *label, const u8 *data, int dlen, u8 *out, int n)
{
    SHA s;
    u8 pad[64], d[20], i = 0;
    int k, ll = 0;

    while (label[ll])
        ll++;
    for (; n > 0; n -= 20, out += 20, i++) {
        hmac_start(&s, key, klen, pad);
        sha_add(&s, (const u8 *)label, ll + 1);         /* etykieta razem z zerem */
        sha_add(&s, data, dlen);
        sha_add(&s, &i, 1);
        hmac_stop(&s, pad, d);
        for (k = 0; k < 20 && k < n; k++)
            out[k] = d[k];
    }
}

void wpa_ptk(const u8 pmk[32], const u8 *aa, const u8 *spa, const u8 *anonce, const u8 *snonce,
             u8 ptk[48])
{
    u8 d[76];
    int x = memcmp(aa, spa, 6) < 0, y = memcmp(anonce, snonce, 32) < 0;

    memcpy(d, x ? aa : spa, 6);
    memcpy(d + 6, x ? spa : aa, 6);
    memcpy(d + 12, y ? anonce : snonce, 32);
    memcpy(d + 44, y ? snonce : anonce, 32);
    wpa_prf(pmk, 32, "Pairwise key expansion", d, 76, ptk, 48);
}

/* ---------- AES-128 (tablice S liczone przy pierwszym użyciu) ---------- */

static u8 sb[256], si[256];
/* Tablice rundy szyfrowania (FIPS 197, sekcja 5.2.1 połączona z 5.1.1): te[0][x] = kolumna
 * (2·S[x], S[x], S[x], 3·S[x]), te[1..3] to jej obroty. 4 KB, liczone raz przy aes_init. */
static u32 te[4][256];

static u8 x2(u8 a) { return (u8)(a << 1 ^ (a & 0x80 ? 0x1B : 0)); }

static u8 mul(u8 a, u8 b)
{
    u8 r = 0;
    for (; b; b >>= 1, a = x2(a))
        if (b & 1)
            r ^= a;
    return r;
}

static void tables(void)
{
    u8 p = 1, q = 1;                                    /* q = odwrotność p w GF(256) */

    do {
        u8 t;
        p ^= x2(p);                                     /* p *= 3 */
        q ^= q << 1; q ^= q << 2; q ^= q << 4;          /* q /= 3 */
        if (q & 0x80)
            q ^= 0x09;
        t = q ^ (u8)(q << 1 | q >> 7) ^ (u8)(q << 2 | q >> 6) ^ (u8)(q << 3 | q >> 5)
            ^ (u8)(q << 4 | q >> 4) ^ 0x63;
        sb[p] = t;
        si[t] = p;
    } while (p != 1);
    sb[0] = 0x63;
    si[0x63] = 0;
    {
        int x;
        for (x = 0; x < 256; x++) {
            u8 v = sb[x], v2 = x2(v);
            u32 w = (u32)v2 << 24 | (u32)v << 16 | (u32)v << 8 | (u8)(v2 ^ v);
            te[0][x] = w;
            te[1][x] = w >> 8 | w << 24;
            te[2][x] = w >> 16 | w << 16;
            te[3][x] = w >> 24 | w << 8;
        }
    }
}

static u32 subw(u32 w)
{
    return (u32)sb[w >> 24] << 24 | sb[w >> 16 & 255] << 16 | sb[w >> 8 & 255] << 8 | sb[w & 255];
}

void aes_init(AES *a, const u8 key[16])
{
    u8 rc = 1;
    int i;

    if (!sb[0])
        tables();
    for (i = 0; i < 4; i++)
        a->rk[i] = (u32)key[i * 4] << 24 | key[i * 4 + 1] << 16 | key[i * 4 + 2] << 8 | key[i * 4 + 3];
    for (; i < 44; i++) {
        u32 t = a->rk[i - 1];
        if (!(i & 3)) {
            t = subw(rol(t, 8)) ^ (u32)rc << 24;
            rc = x2(rc);
        }
        a->rk[i] = a->rk[i - 4] ^ t;
    }
}

static void addkey(u8 *s, const u32 *k)
{
    int i;
    for (i = 0; i < 16; i++)
        s[i] ^= (u8)(k[i / 4] >> (24 - 8 * (i & 3)));
}

static u32 ld32(const u8 *p) { return (u32)p[0] << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3]; }
static void st32(u8 *p, u32 v) { p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v; }

/* Stan jako 4 kolumny (słowa big-endian, jak klucze rundy). Runda: podstawienie, przesunięcie
 * wierszy i mieszanie kolumn naraz przez te[], potem klucz rundy. Ostatnia runda bez mieszania. */
void aes_enc(const AES *a, const u8 in[16], u8 out[16])
{
    const u32 *k = a->rk;
    u32 s0 = ld32(in) ^ k[0], s1 = ld32(in + 4) ^ k[1], s2 = ld32(in + 8) ^ k[2], s3 = ld32(in + 12) ^ k[3];
    u32 t0, t1, t2, t3;
    int r;

    for (r = 1; r < 10; r++) {
        k += 4;
        t0 = te[0][s0 >> 24] ^ te[1][s1 >> 16 & 255] ^ te[2][s2 >> 8 & 255] ^ te[3][s3 & 255] ^ k[0];
        t1 = te[0][s1 >> 24] ^ te[1][s2 >> 16 & 255] ^ te[2][s3 >> 8 & 255] ^ te[3][s0 & 255] ^ k[1];
        t2 = te[0][s2 >> 24] ^ te[1][s3 >> 16 & 255] ^ te[2][s0 >> 8 & 255] ^ te[3][s1 & 255] ^ k[2];
        t3 = te[0][s3 >> 24] ^ te[1][s0 >> 16 & 255] ^ te[2][s1 >> 8 & 255] ^ te[3][s2 & 255] ^ k[3];
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    k += 4;
#define LAST(a, b, c, d) ((u32)sb[(a) >> 24] << 24 | (u32)sb[(b) >> 16 & 255] << 16 | \
                          (u32)sb[(c) >> 8 & 255] << 8 | sb[(d) & 255])
    st32(out, LAST(s0, s1, s2, s3) ^ k[0]);
    st32(out + 4, LAST(s1, s2, s3, s0) ^ k[1]);
    st32(out + 8, LAST(s2, s3, s0, s1) ^ k[2]);
    st32(out + 12, LAST(s3, s0, s1, s2) ^ k[3]);
#undef LAST
}

void aes_dec(const AES *a, const u8 in[16], u8 out[16])
{
    u8 s[16], t[16];
    int r, i;

    memcpy(s, in, 16);
    addkey(s, a->rk + 40);
    for (r = 9; r >= 0; r--) {
        for (i = 0; i < 16; i++)
            t[(i + 4 * (i & 3)) & 15] = si[s[i]];
        addkey(t, a->rk + 4 * r);
        for (i = 0; i < 16; i += 4) {
            u8 *c = t + i;
            int k;
            for (k = 0; k < 4; k++)
                s[i + k] = r ? mul(c[k], 14) ^ mul(c[(k + 1) & 3], 11) ^ mul(c[(k + 2) & 3], 13)
                               ^ mul(c[(k + 3) & 3], 9) : c[k];
        }
    }
    memcpy(out, s, 16);
}

int aes_unwrap(const u8 kek[16], const u8 *in, int len, u8 *out)
{
    AES a;
    u8 b[16];
    int n = len / 8 - 1, i, j;

    if (len < 24 || len & 7)
        return -1;
    aes_init(&a, kek);
    memcpy(b, in, 8);
    for (i = 0; i < n * 8; i++)
        out[i] = in[8 + i];
    for (j = 5; j >= 0; j--)
        for (i = n; i >= 1; i--) {
            u32 t = (u32)(n * j + i);
            b[7] ^= (u8)t;
            b[6] ^= (u8)(t >> 8);
            memcpy(b + 8, out + 8 * (i - 1), 8);
            aes_dec(&a, b, b);
            memcpy(out + 8 * (i - 1), b + 8, 8);
        }
    for (i = 0, j = 0; i < 8; i++)
        j |= b[i] ^ 0xA6;
    return j ? -1 : 0;
}

/* ---------- CCMP: CCM z M = 8, L = 2, nonce = 0 | adres 2 | PN ---------- */

static void ccm(const AES *a, const u8 *hdr, const u8 pn[6], const u8 *in, int len, u8 *out,
                int open, u8 mic[8])
{
    u8 x[16], c[16], s[16], b[32];
    int i, k, n;

    memset(b, 0, 32);                                   /* B0, potem AAD (2 bloki) */
    b[0] = 0x59;
    memcpy(b + 2, hdr + 10, 6);
    for (i = 0; i < 6; i++)
        b[8 + i] = pn[5 - i];
    b[14] = (u8)(len >> 8);
    b[15] = (u8)len;
    memcpy(c, b, 16);
    c[0] = 0x01;
    aes_enc(a, b, x);
    memset(b, 0, 32);
    b[1] = 22;
    b[2] = hdr[0] & 0x8F;                               /* bez bitów zmienianych po drodze */
    b[3] = (hdr[1] & 0xC7) | 0x40;
    memcpy(b + 4, hdr + 4, 18);
    b[22] = hdr[22] & 0x0F;
    for (k = 0; k < 32; k += 16) {
        for (i = 0; i < 16; i++)
            x[i] ^= b[k + i];
        aes_enc(a, x, x);
    }
    for (k = 0; k < len; k += 16) {
        n = len - k < 16 ? len - k : 16;
        c[14] = (u8)((k / 16 + 1) >> 8);
        c[15] = (u8)(k / 16 + 1);
        aes_enc(a, c, s);
        for (i = 0; i < n; i++) {
            u8 y = in[k + i] ^ s[i];
            x[i] ^= open ? y : in[k + i];
            out[k + i] = y;
        }
        aes_enc(a, x, x);
    }
    c[14] = c[15] = 0;
    aes_enc(a, c, s);
    for (i = 0; i < 8; i++)
        mic[i] = x[i] ^ s[i];
}

int ccmp_seal(const AES *a, const u8 *hdr, const u8 pn[6], int keyid, const u8 *in, int len, u8 *out)
{
    out[0] = pn[0];
    out[1] = pn[1];
    out[2] = 0;
    out[3] = (u8)(0x20 | keyid << 6);
    memcpy(out + 4, pn + 2, 4);
    ccm(a, hdr, pn, in, len, out + 8, 0, out + 8 + len);
    return len + 16;
}

int ccmp_open(const AES *a, const u8 *hdr, const u8 *in, int len, u8 *out)
{
    u8 pn[6], mic[8];
    int i, d = 0;

    if (len < 16 || !(in[3] & 0x20))
        return -1;
    pn[0] = in[0];
    pn[1] = in[1];
    memcpy(pn + 2, in + 4, 4);
    ccm(a, hdr, pn, in + 8, len - 16, out, 1, mic);
    for (i = 0; i < 8; i++)
        d |= mic[i] ^ in[len - 8 + i];
    return d ? -1 : len - 16;
}

/* ---------- ramki przepuszczone przez WEP w karcie ---------- */

void rc4(const u8 *key, int klen, const u8 *in, int len, u8 *out)
{
    u8 s[256], i = 0, j = 0, t;
    int k;

    for (k = 0; k < 256; k++)
        s[k] = (u8)k;
    for (k = 0; k < 256; k++) {
        j = (u8)(j + s[k] + key[k % klen]);
        t = s[k]; s[k] = s[j]; s[j] = t;
    }
    for (k = 0, j = 0; k < len; k++) {
        i++;
        j = (u8)(j + s[i]);
        t = s[i]; s[i] = s[j]; s[j] = t;
        out[k] = in[k] ^ s[(u8)(s[i] + s[j])];
    }
}

int ccmp_open_wep(const AES *a, const u8 *hdr, const u8 wepkey[5], u8 pn[6],
                  const u8 *in, int len, u8 *tmp, u8 *out)
{
    u8 c[6], key[8], mic[8];
    int d, i, n = len - 8;                              /* 4 bajty PN2-5 i 4 bajty MIC */

    if (n < 0)
        return -1;
    memcpy(c, pn, 6);
    memcpy(key + 3, wepkey, 5);
    key[2] = 0;
    for (d = 0; d < 65536; d++) {
        for (i = 0; i < 6 && !++c[i]; i++)
            ;
        key[0] = c[0];
        key[1] = c[1];
        rc4(key, 8, in, 4, tmp);
        if (memcmp(tmp, c + 2, 4))
            continue;
        rc4(key, 8, in, len, tmp);
        ccm(a, hdr, c, tmp + 4, n, out, 1, mic);
        if (!memcmp(mic, tmp + 4 + n, 4)) {
            memcpy(pn, c, 6);
            return n;
        }
    }
    return -1;
}

/* PBKDF2-HMAC-SHA1 dla WPA2. Drugi blok dostarcza ostatnie 12 bajtów. */
int wpa_pmk(const u8 *pass, int plen, const u8 *ssid, int slen, u8 out[32])
{
    u8 salt[36] = {0}, u[20];
    int i, j, block, n;
    if (plen < 8 || plen > 63 || slen < 1 || slen > 32)
        return -1;
    for (i = 0; i < slen; i++)
        salt[i] = ssid[i];
    for (block = 1; block <= 2; block++) {
        salt[slen + 3] = block;
        n = block == 1 ? 20 : 12;
        hmac_sha1(pass, plen, salt, slen + 4, u);
        for (i = 0; i < n; i++)
            out[i] = u[i];
        for (j = 1; j < 4096; j++) {
            hmac_sha1(pass, plen, u, 20, u);
            for (i = 0; i < n; i++)
                out[i] ^= u[i];
        }
        out += n;
    }
    return 0;
}
