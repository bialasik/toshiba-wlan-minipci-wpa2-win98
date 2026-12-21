#include "hw.h"

HWPA_STATUS st;
HWPA_LIST nets;
static UINT now, since, heard, scanned, seen[HWPA_MAX_BSS];
static int channel, selected;
static UINT auth_retries;
/* Zapamiętana sieć: ostatnie polecenie połączenia albo wpis z rejestru przy starcie. */
static HWPA_CONNECT saved;
static int autojoin;
static UINT next_try, used_scan, inquired, nonces;
static const BYTE auth[]={0,0,1,0,0,0};
static BYTE rates[HWPA_MAX_BSS][16], nrates[HWPA_MAX_BSS];
static const BYTE rsn[]={48,20,1,0,0,15,172,4,1,0,0,15,172,4,1,0,0,15,172,2,0,0};
static const BYTE eap[]={170,170,3,0,0,0,136,142};
static struct {
    BYTE pmk[32], sn[32], an[32], ptk[48], replay[8], tx[6], rx[2][6];
    AES key[2];
    int pending, gid;
} keys;

static int le(const BYTE *p) { return p[0]+256*p[1]; }
static int be(const BYTE *p) { return p[1]+256*p[0]; }


/* Diagnostyka: krótki opis ramki w dzienniku (pierwsze 40 po połączeniu, bez treści). */
static UINT traced, dropped;
/* Numer sekwencji i TSF ostatniego beaconu AP: skok numeru większy niż 1 między beaconami
 * oznacza, że AP nadał w tym czasie inne ramki (do nas albo grupowe), także te niesłyszane. */
static int bseq=-1;
static UINT btsf;
/* Podtrzymanie ARP (keep_arp niżej): kopia ostatniego zapytania Windows i jego licznik. */
static BYTE arp_keep[42];
static UINT arp_sent, arp_count;
static int arp_have;
static int send_frame(const BYTE *frame,int n);
static UINT rx_all, rx_bss, rx_uni;     /* ramki z karty w RUN: wszystkie, od AP, dane do nas */
static char *hx(char *o,UINT v,int digits)
{
    while (digits--) *o++="0123456789abcdef"[v>>(digits*4)&15];
    return o;
}
static void note(const char *why,const BYTE *h,int n)
{
    char line[80], *o=line;
    if (why[0]=='r' || why[2]=='a') {
        if (traced>=40) return;
        traced++;
    } else {
        if (dropped>=300) return;
        dropped++;
    }
    while (*why) *o++=*why++;
    *o++=' '; o=hx(o,h[1]<<8|h[0],4);
    *o++=' '; o=hx(o,h[4],2); *o++=':'; o=hx(o,h[9],2);
    *o++=' '; o=hx(o,h[10],2); *o++=':'; o=hx(o,h[15],2);
    *o++=' '; o=hx(o,(UINT)n,4);
    *o=0;
    trace(line);
}

/* Każda odrzucona ramka danych (do 300 na połączenie): numer sekwencji, bit retry, PN. */
static void lost(const char *why,const BYTE *h,const BYTE *pn,int n)
{
    char line[80], *o=line;
    if (dropped>=300) return;
    dropped++;
    while (*why) *o++=*why++;
    *o++=' '; *o++='s'; o=hx(o,(UINT)le(h+22)>>4,3);
    *o++=(h[1]&8) ? 'R' : '-';
    *o++=' '; o=hx(o,pn[3]<<24|pn[2]<<16|pn[1]<<8|pn[0],8);
    *o++=' '; o=hx(o,(UINT)n,4);
    *o=0;
    trace(line);
}

/* Ramka zarządzająca w RUN (bez beaconów i odpowiedzi na sondy): typ, adresy, 2 bajty treści
 * (dla deauth/disassoc to kod powodu). Limit wspólny z odrzuconymi ramkami. */
static void mgmt(const BYTE *h,const BYTE *p,int n)
{
    char line[80], *o=line;
    const char *t="mgmt ";
    if (dropped>=300) return;
    dropped++;
    while (*t) *o++=*t++;
    o=hx(o,h[1]<<8|h[0],4);
    *o++=' '; o=hx(o,h[4],2); *o++=':'; o=hx(o,h[9],2);
    *o++=' '; o=hx(o,h[10],2); *o++=':'; o=hx(o,h[15],2);
    *o++=' '; o=hx(o,(UINT)n,4);
    *o++=' '; o=hx(o,n>=2 ? (UINT)le(p) : 0,4);
    *o=0;
    trace(line);
}

/* Wiadomość EAPOL: key info, długość danych klucza, ostatni bajt licznika powtórzeń, wynik. */
static void eapol(const char *why,int info,int len,const BYTE *k)
{
    char line[80], *o=line;
    const char *t="eapol ";
    while (*t) *o++=*t++;
    o=hx(o,(UINT)info,4); *o++=' '; o=hx(o,(UINT)len,3);
    *o++=' '; o=hx(o,k[16],2); *o++=' ';
    while (*why) *o++=*why++;
    *o=0;
    trace(line);
}

/* TIM w beaconie AP: czy AP trzyma dla nas ramki (uważa, że śpimy). Wpis przy każdej zmianie. */
static int tim_seen=-1;
static void tim(const BYTE *p,int n)
{
    int bit=0, ctl=-1;
    for (p+=12,n-=12;n>=2;) {
        int id=p[0], len=p[1];
        if (len+2>n) return;
        if (id==5 && len>=4) {
            int first=p[4]&0xfe, idx=st.aid>>3;
            ctl=p[4];
            if (idx>=first && idx<first+len-3) bit=p[5+idx-first]>>(st.aid&7)&1;
            break;
        }
        p+=len+2; n-=len+2;
    }
    if (ctl<0) bit=2;
    if (bit!=tim_seen) {
        char line[40], *o=line;
        const char *t="tim aid ";
        while (*t) *o++=*t++;
        o=hx(o,st.aid,3); *o++=' '; *o++='b'; *o++='i'; *o++='t'; *o++=' ';
        *o++="012"[bit]; *o++=' '; o=hx(o,(UINT)(ctl&255),2);
        *o=0;
        trace(line);
        tim_seen=bit;
    }
}

/* Każda ramka od AP poza beaconem (do 400 na połączenie): typ i flagi, adres 1, długość,
 * prędkość (100 kb/s), sygnał, numer sekwencji z bitem retry, słowo stanu deskryptora. */
static UINT from_ap_logged;
static void from_ap(const BYTE *d,int n)
{
    const BYTE *h=d+14;
    char line[80], *o=line;
    if (from_ap_logged>=400) return;
    from_ap_logged++;
    *o++='a'; *o++='p'; *o++=' ';
    o=hx(o,h[1]<<8|h[0],4); *o++=' '; o=hx(o,h[4],2);
    *o++=' '; o=hx(o,(UINT)n,4);
    *o++=' '; *o++='r'; o=hx(o,d[8],2);
    *o++=' '; *o++='s'; o=hx(o,d[7],2);
    *o++=' '; *o++='q'; o=hx(o,(UINT)le(h+22)>>4,3); *o++=(h[1]&8) ? 'R' : '-';
    *o++=' '; *o++='d'; o=hx(o,(UINT)le(d),4);
    *o=0;
    trace(line);
}

/* Beacon AP w RUN: wpis tylko przy skoku numeru sekwencji innym niż 1 (z różnicą TSF w ms). */
static void beacon_seq(const BYTE *h,const BYTE *p,int n)
{
    int q=le(h+22)>>4;
    UINT tsf=n>=8 ? (UINT)(p[0]|p[1]<<8|p[2]<<16|(UINT)p[3]<<24) : 0;
    if (bseq>=0) {
        int delta=(q-bseq)&4095;
        if (delta!=1 && from_ap_logged<400) {
            char line[48], *o=line;
            from_ap_logged++;
            *o++='b'; *o++='s'; *o++=' ';
            o=hx(o,(UINT)delta,3); *o++=' '; *o++='t';
            o=hx(o,(tsf-btsf)/1000,4); *o++=' '; *o++='q'; o=hx(o,(UINT)q,3);
            *o=0;
            trace(line);
        }
    }
    bseq=q;
    btsf=tsf;
}

/* Co 10 s w RUN: liczniki, żeby było widać, kiedy staje odbiór. */
static void counters(void)
{
    char line[80], *o=line;
    const char *t="lic rx ";
    while (*t) *o++=*t++;
    o=hx(o,st.rx_ok,5); *o++=' '; *o++='t'; *o++='x'; *o++=' ';
    o=hx(o,st.tx_ok,5); *o++='/'; o=hx(o,st.tx_err,3); *o++=' '; *o++='p'; *o++=' ';
    o=hx(o,st.rx_replay,3); *o++=' '; *o++='m'; *o++=' ';
    o=hx(o,st.rx_mic,3); *o++=' '; *o++='e'; *o++=' ';
    o=hx(o,st.rx_err,3);
    *o++=' '; *o++='k'; *o++=' ';
    o=hx(o,rx_all,5); *o++='/'; o=hx(o,rx_bss,5); *o++='/'; o=hx(o,rx_uni,5);
    *o++=' '; *o++='a'; *o++=' '; o=hx(o,arp_count,4);
    *o=0;
    trace(line);
}

static void state(UINT s)
{
    if (s==HWPA_ST_RUN) { traced=dropped=rx_all=rx_bss=rx_uni=from_ap_logged=0; tim_seen=-1; bseq=-1; }
    static const char *names[]={"NOFW","IDLE","SCAN","AUTH","ASSOC","KEYS","RUN"};
    st.state=s;
    since=now;
    trace(names[s]);
    if (s==HWPA_ST_RUN) {
        st.joins++;
        heard=now;
    }
}

static void stop(UINT reason, UINT code)
{
    arp_have=0;
    if (autojoin && reason) next_try=now+3000;
    memset(&keys,0,sizeof keys);
    nets.scanning=0;
    st.connected_s=st.aid=st.rx_rate=0;
    st.reason=reason;
    st.reason_code=code;
    if (card_reset()) {
        st.fw_error=6;
        state(HWPA_ST_NOFW);
    } else state(HWPA_ST_IDLE);
}

/* Lista par szyfrów i metod uwierzytelnienia z elementu RSN. */
static int suites(const BYTE **p,int *n,BYTE type)
{
    BYTE suite[]={0,15,172,type};
    if (*n<2) return 0;
    int count=le(*p), found=0;
    *p+=2; *n-=2;
    if (count>*n/4) return 0;
    for (;count;count--,*p+=4,*n-=4)
        if (!memcmp(*p,suite,4)) found=1;
    return found;
}

static int security(const BYTE *p,int n)
{
    if (n<6 || le(p)!=1) return HWPA_SEC_OTHER;
    if (!memcmp(p+2,"\0\17\254\2",4)) return HWPA_SEC_WPA2_TKIP;
    if (memcmp(p+2,rsn+4,4)) return HWPA_SEC_OTHER;
    p+=6; n-=6;
    if (!suites(&p,&n,4) || !suites(&p,&n,2) || n==1 || (n>=2 && (*p&64)))
        return HWPA_SEC_OTHER;
    return HWPA_SEC_WPA2;
}

static void beacon(const BYTE *d,const BYTE *p,int n)
{
    HWPA_BSS b={0};
    BYTE r[16];
    int nr=0, i, has_rsn=0;
    if (n<12 || !(p[10]&1) || (d[24]&1)) return;
    memcpy(b.bssid,d+24,6);
    b.signal=d[7]-149; b.noise=d[6]-149;
    b.channel=channel;
    b.capab=le(p+10);
    b.security=b.capab&16 ? HWPA_SEC_WEP : HWPA_SEC_OPEN;
    for (p+=12,n-=12;n>=2;) {
        int id=p[0], len=p[1];
        p+=2; n-=2;
        if (len>n) return;
        if (!id && len<=32) {
            b.ssid_len=len;
            memcpy(b.ssid,p,len);
        } else if (id==3 && len==1) b.channel=*p;
        else if (id==48) { b.security=security(p,len); has_rsn=1; }
        else if (id==221 && len>=4 && !has_rsn && !memcmp(p,"\0\120\362\1",4))
            b.security=HWPA_SEC_WPA;
        else if (id==1 || id==50) {
            for (i=0;i<len && nr<16;i++) {
                int v=p[i]&127;
                if (v==2 || v==4 || v==11 || v==22) {
                    if (v>b.max_rate) b.max_rate=v;
                } else if (!(p[i]&128)) continue;
                r[nr++]=p[i];
            }
        }
        p+=len; n-=len;
    }
    if (n || !b.ssid_len || !b.max_rate || b.channel!=channel) return;
    for (i=0;i<(int)nets.count;i++)
        if (!memcmp(nets.bss[i].bssid,b.bssid,6)) break;
    if (i==HWPA_MAX_BSS) return;
    if (i==(int)nets.count) nets.count++;
    b.beacons=nets.bss[i].beacons+1;
    nets.bss[i]=b;
    memcpy(rates[i],r,nr);
    nrates[i]=nr;
    seen[i]=now;
}

static void next_channel(void)
{
    while (++channel<=14 && !(channels & (1u<<(channel-1)))) {}
    if (channel>14) {
        scanned=now;
        stop(0,0);
    } else if (tune(channel,NULL)) stop(HWPA_R_CARD,0);
    else since=now;
}

static void connect_ap(const HWPA_CONNECT *c)
{
    auth_retries=0;
    int best=-1, reason=HWPA_R_NOTFOUND;
    for (UINT i=0;i<nets.count;i++) {
        HWPA_BSS *b=&nets.bss[i];
        if (b->ssid_len!=c->ssid_len || memcmp(b->ssid,c->ssid,b->ssid_len) ||
            ((c->flags&HWPA_CF_BSSID) && memcmp(b->bssid,c->bssid,6))) continue;
        if (b->security!=((c->flags&HWPA_CF_OPEN) ? HWPA_SEC_OPEN : HWPA_SEC_WPA2)) {
            reason=HWPA_R_UNSUPP;
            continue;
        }
        if (best<0 || b->signal>nets.bss[best].signal) best=i;
    }
    if (best<0) { st.reason=reason; return; }
    selected=best;
    HWPA_BSS *b=&nets.bss[best];
    memcpy(st.bssid,b->bssid,6);
    memcpy(st.ssid,b->ssid,32);
    st.ssid_len=b->ssid_len; st.security=b->security; st.channel=b->channel;
    memcpy(keys.pmk,c->pmk,32);
    memcpy(keys.sn,c->snonce,32);
    state(HWPA_ST_AUTH);
    if (tune(b->channel,b->bssid) || transmit(176,b->bssid,auth,6) ||
        transmit(176,b->bssid,auth,6)) stop(HWPA_R_CARD,0);
}



static void start_scan(void)
{
    memset(&nets,0,sizeof nets);
    nets.scanning=1;
    channel=0;
    state(HWPA_ST_SCAN);
    next_channel();
}

void wlan_remember(const HWPA_CONNECT *c)
{
    saved=*c;
    autojoin=1;
    next_try=now;
    st.autoconnect=1;
}

/* SNonce bez CryptoAPI (łączenie bez programu): PRF z 802.11i nad PMK, adresem karty,
 * licznikiem cykli, czasem i licznikiem prób, jak zaleca norma (8.5.7). */
static void make_snonce(BYTE *out)
{
    BYTE seed[24];
    unsigned long long tsc=0;
#if defined(__i386__)
    __asm__ volatile("rdtsc" : "=A"(tsc));
#endif
    nonces++;
    memcpy(seed,st.mac,6);
    memcpy(seed+6,&tsc,8);
    memcpy(seed+14,&now,4);
    memcpy(seed+18,&nonces,4);
    seed[22]=seed[23]=0;
    wpa_prf(saved.pmk,32,"Init Counter",seed,sizeof seed,out,32);
}

void tick(UINT ms, UINT request, const HWPA_CONNECT *join)
{
    now=ms;
    if (!st.state) return;
    if (request) {
        stop(request==HWPA_IOC_DISCONNECT ? HWPA_R_USER : 0,0);
        if (!st.state) return;
        if (request==HWPA_IOC_DISCONNECT) { autojoin=0; st.autoconnect=0; }
        if (request==HWPA_IOC_SCAN) start_scan();
        else if (request==HWPA_IOC_CONNECT) {
            HWPA_CONNECT c=*join;
            wlan_remember(&c);
            used_scan=scanned;
            connect_ap(join);
        }
    }
    if (st.state>=HWPA_ST_SCAN) drain();
    UINT elapsed=now-since;
    switch (st.state) {
    case HWPA_ST_SCAN: if (elapsed>=220) next_channel(); break;
    case HWPA_ST_AUTH:
        if (elapsed>=1500) stop(HWPA_R_AUTH,0);
        else if (auth_retries<2 && elapsed>=300*(auth_retries+1)) {
            auth_retries++;
            if (transmit(176,st.bssid,auth,6)) stop(HWPA_R_CARD,0);
        }
        break;
    case HWPA_ST_ASSOC: if (elapsed>=2000) stop(HWPA_R_ASSOC,0); break;
    case HWPA_ST_KEYS: if (elapsed>=6000) stop(HWPA_R_KEYS,0); break;
    case HWPA_ST_IDLE:
        if (autojoin && (int)(now-next_try)>=0) {
            if (nets.count && scanned && now-scanned<3000 && scanned!=used_scan) {
                used_scan=scanned;
                if (!(saved.flags&HWPA_CF_OPEN)) make_snonce(saved.snonce);
                trace("autojoin");
                connect_ap(&saved);
                if (st.state==HWPA_ST_IDLE) next_try=now+10000;
            } else start_scan();
        }
        break;
    case HWPA_ST_RUN:
        st.connected_s=elapsed/1000;
        if (now-inquired>=10000) { inquired=now; card_inquire(); counters(); }
        if (arp_have && now-arp_sent>=2000) { arp_sent=now; arp_count++; send_frame(arp_keep,42); }
        if (now-heard>15000) stop(HWPA_R_LOST,0);
    }
    nets.scan_ms=now-scanned;
    for (UINT i=0;i<nets.count;i++) nets.bss[i].age_ms=now-seen[i];
}

static void associate(void)
{
    /* Pełna lista prędkości z beaconu. Hotspot iPhone'a ma 6, 12 i 24 Mb/s (OFDM) jako
     * podstawowe i odrzuca kartę zgłaszającą tylko 1–11 Mb/s kodem 18 (pewne na sprzęcie),
     * mimo że Hermes (802.11b) odbiera wyłącznie DSSS/CCK. */
    BYTE b[96]={1,0,10,0,0};
    int n=6+st.ssid_len, count=nrates[selected];
    b[5]=st.ssid_len;
    memcpy(b+6,st.ssid,st.ssid_len);
    for (int i=0;i<count;i+=8) {
        int m=count-i>8 ? 8 : count-i;
        b[n++]=i ? 50 : 1; b[n++]=m;
        memcpy(b+n,rates[selected]+i,m); n+=m;
    }
    if (st.security) {
        b[0]|=16;
        memcpy(b+n,rsn,sizeof rsn); n+=sizeof rsn;
    }
    state(HWPA_ST_ASSOC);
    if (transmit(0,st.bssid,b,n)) stop(HWPA_R_CARD,0);
}

static int encrypted(const BYTE *da,const BYTE *p,int n)
{
    static BYTE out[1540];
    BYTE h[24]={8,65};
    memcpy(h+4,st.bssid,6);
    memcpy(h+10,st.mac,6);
    memcpy(h+16,da,6);
    for (int i=0;i<6;i++) {
        if (++keys.tx[i]) return transmit(0x4108,da,out,ccmp_seal(keys.key,h,keys.tx,0,p,n,out));
    }
    memset(keys.tx,255,6);
    return -1;
}

static int send_frame(const BYTE *frame,int n)
{
    static BYTE llc[1508]={170,170,3};
    memcpy(llc+6,frame+12,n-12);
    return st.security ? encrypted(frame,llc,n-6) : transmit(0x108,frame,llc,n-6);
}

/* Podtrzymanie wpisu ARP w punkcie dostępu. Karta 802.11b nie odbiera ramek grupowych
 * hotspotu iPhone'a (najpewniej nadawanych w OFDM), więc nie słyszy jego zapytań ARP o nas.
 * Gdy wpis Tecry w iPhonie wygaśnie, ten przestaje wysyłać do nas dane (pewne na sprzęcie,
 * docs/05-sterownik.md). Dlatego ostatnie zapytanie ARP Windows (prawdziwe: z naszego MAC,
 * z niezerowym IP nadawcy, o inny adres) wysyłamy ponownie co 2 s, dopóki trwa połączenie. */
static void keep_arp(const BYTE *f)
{
    const BYTE *a=f+14;
    if (be(f+12)!=0x0806 || be(a)!=1 || be(a+2)!=0x0800 || a[4]!=6 || a[5]!=4 || be(a+6)!=1 ||
        memcmp(a+8,st.mac,6) || !memcmp(a+14,"\0\0\0\0",4) || !memcmp(a+14,a+24,4)) return;
    if (!arp_have || memcmp(arp_keep+28,a+14,4) || memcmp(arp_keep+38,a+24,4)) {
        char line[40], *o=line;
        const char *t="arp: podtrzymanie ";
        while (*t) *o++=*t++;
        o=hx(o,(UINT)a[14]<<24|a[15]<<16|a[16]<<8|a[17],8); *o++='>';
        o=hx(o,(UINT)a[24]<<24|a[25]<<16|a[26]<<8|a[27],8);
        *o=0;
        trace(line);
    }
    memcpy(arp_keep,f,42);
    arp_have=1;
    arp_sent=now;
}

int send_eth(const BYTE *frame,int n)
{
    if (traced<40) { traced++; trace(st.state!=HWPA_ST_RUN ? "tx: nie RUN" : be(frame+12)<1536 ? "tx: 802.3 len" : "tx: dane"); }
    if (st.state!=HWPA_ST_RUN || n<14 || n>1514 || be(frame+12)<1536) return -1;
    if (n>=42) keep_arp(frame);
    return send_frame(frame,n);
}

static int reply(int info,const BYTE *counter)
{
    BYTE b[129]={0}, *k=b+8, mic[20];
    int len=info==0x10a ? 22 : 0;
    memcpy(b,eap,8);
    k[0]=1; k[1]=3; k[3]=95+len; k[4]=2; k[5]=info>>8; k[6]=info;
    memcpy(k+9,counter,8);
    if (len) {
        memcpy(k+17,keys.sn,32);
        k[98]=len;
        memcpy(k+99,rsn,len);
    }
    hmac_sha1(keys.ptk,16,k,99+len,mic);
    memcpy(k+81,mic,16);
    return info==0x302 ? encrypted(st.bssid,b,107) : transmit(0x108,st.bssid,b,107+len);
}

static void handshake(BYTE *k,int n)
{
    static BYTE plain[1024];
    BYTE mic[20], saved[16];
    if (n<99 || k[1]!=3 || k[4]!=2) { trace("eapol: zly naglowek"); return; }
    int len=be(k+97), info=be(k+5), running=st.state==HWPA_ST_RUN;
    if (len+99>n || be(k+2)!=95+len) { eapol("zla dlugosc",info,len,k); return; }
    eapol(running ? "w RUN" : "przed RUN",info,len,k);
    if (info==0x8a && !running) {
        if (keys.pending && memcmp(k+9,keys.replay,8)<0) return;
        memcpy(keys.replay,k+9,8);
        memcpy(keys.an,k+17,32);
        wpa_ptk(keys.pmk,st.bssid,st.mac,keys.an,keys.sn,keys.ptk);
        keys.pending=1;
        reply(0x10a,k+9);
        return;
    }
    int group=info==0x1382;
    if ((!group && info!=0x13ca) || (group && !running) || !keys.pending ||
        (!group && memcmp(keys.an,k+17,32)) || len<24 || len>1024 || len%8) {
        eapol("odrzucona (typ/stan)",info,len,k);
        return;
    }
    int cmp=memcmp(k+9,keys.replay,8);
    if (cmp<0 || (!running && !cmp)) { st.rx_replay++; eapol("powtorka licznika",info,len,k); return; }
    memcpy(saved,k+81,16);
    memset(k+81,0,16);
    hmac_sha1(keys.ptk,16,k,99+len,mic);
    if (memcmp(saved,mic,16) || aes_unwrap(keys.ptk+16,k+99,len,plain)) {
        st.rx_mic++;
        eapol("zly MIC albo unwrap",info,len,k);
        return;
    }
    /* Powtórzenie M3 nie może zerować liczników CCMP. */
    if (running && (!group || !cmp)) {
        eapol(reply(group ? 0x302 : 0x30a,k+9) ? "ponowna odpowiedz: blad" : "ponowna odpowiedz",info,len,k);
        return;
    }
    int valid=group;
    BYTE *gtk=NULL;
    for (int i=0;i+2<=len-8;) {
        int size=plain[i+1];
        if (i+2+size>len-8) return;
        if (plain[i]==48) valid=security(plain+i+2,size)==HWPA_SEC_WPA2;
        if (plain[i]==221 && size==22 && !memcmp(plain+i+2,"\0\17\254\1",4)) gtk=plain+i+6;
        i+=size+2;
    }
    if (!valid || !gtk || !(*gtk&3)) { eapol(!valid ? "zly RSN IE" : "brak GTK",info,len,k); return; }
    AES next;
    aes_init(&next,gtk+2);
    if (reply(group ? 0x302 : 0x30a,k+9)) { eapol("blad nadania odpowiedzi",info,len,k); return; }
    eapol(group ? "nowy GTK, odpowiedz wyslana" : "M3 ok, M4 wyslana",info,*gtk&3,k);
    memcpy(keys.replay,k+9,8);
    if (memcmp(&next,&keys.key[1],sizeof next)) {
        keys.key[1]=next;
        keys.gid=*gtk&3;
        memcpy(keys.rx[1],k+65,6);
    }
    if (group) st.rekeys++;
    else {
        aes_init(keys.key,keys.ptk+32);
        state(HWPA_ST_RUN);
    }
}

void receive(const BYTE *d,BYTE *p,int n)
{
    static BYTE frame[2320];
    const BYTE *h=d+14;
    int group=h[4]&1, prot=h[1]&64;
    if (st.state==HWPA_ST_SCAN) {
        if (h[0]==128 || h[0]==80) beacon(d,p,n);
        return;
    }
    if (st.state>=HWPA_ST_RUN) {
        rx_all++;
        if (!memcmp(h+10,st.bssid,6)) {
            rx_bss++;
            if ((h[0]&12)==8 && !group) rx_uni++;
            if (h[0]==128) beacon_seq(h,p,n);
            else from_ap(d,n);
            if ((h[0]&12)==0 && h[0]!=128 && h[0]!=80) mgmt(h,p,n);
        } else if ((h[0]&12)==0 && !memcmp(h+4,st.mac,6)) mgmt(h,p,n);
    }
    if (st.state>=HWPA_ST_RUN && h[0]!=128 && (h[0]&12)==8) note("rx",h,n);
    if (st.state<HWPA_ST_AUTH || memcmp(h+10,st.bssid,6) ||
        (!group && memcmp(h+4,st.mac,6))) { if (st.state>=HWPA_ST_RUN && (h[0]&12)==8) note(" -adres",h,n); return; }
    st.signal=d[7]-149; st.noise=d[6]-149;
    if (h[0]==128) { st.beacons++; heard=now; if (st.state==HWPA_ST_RUN) tim(p,n); return; }
    if ((h[0]==192 || h[0]==160) && n>=2) { stop(HWPA_R_DEAUTH,le(p)); return; }
    if (group && h[0]!=8) return;
    if (h[0]==176 && st.state==HWPA_ST_AUTH && n>=6 && !le(p) && le(p+2)==2) {
        if (le(p+4)) stop(HWPA_R_REFUSED,le(p+4));
        else associate();
    } else if (h[0]==16 && st.state==HWPA_ST_ASSOC && n>=6) {
        if (le(p+2)) stop(HWPA_R_REFUSED,le(p+2));
        else {
            st.aid=le(p+4)&16383;
            {
                char line[24], *o=line;
                *o++='a'; *o++='i'; *o++='d'; *o++=' ';
                o=hx(o,st.aid,4); *o=0;
                trace(line);
            }
            state(st.security ? HWPA_ST_KEYS : HWPA_ST_RUN);
        }
    }
    if (h[0]!=8 || (h[1]&7)!=2 || (h[22]&15) || st.state<HWPA_ST_KEYS) {
        if (st.state>=HWPA_ST_RUN && (h[0]&12)==8) note(" -typ",h,n);
        return;
    }
    if (prot) {
        if (st.state!=HWPA_ST_RUN || !st.security || n<24 ||
            (p[3]>>6)!=(group ? keys.gid : 0) || !(p[3]&32)) { note(" -klucz",h,n); return; }
        BYTE pn[]={p[0],p[1],p[4],p[5],p[6],p[7]};
        int i=5;
        while (i>=0 && pn[i]==keys.rx[group][i]) i--;
        if (i<0 || pn[i]<keys.rx[group][i]) { st.rx_replay++; lost(" -powt",h,pn,n); return; }
        n=ccmp_open(&keys.key[group],h,p,n,frame+6);
        if (n<0) { st.rx_mic++; lost(" -mic",h,pn,n); return; }
        memcpy(keys.rx[group],pn,6);
        p=frame+6;
    }
    if (n<8 || n>1508 || memcmp(p,eap,6)) { note(" -llc",h,n); return; }
    if (be(p+6)==0x888e) {
        if (st.security && !group) handshake(p+8,n-8);
        else trace("eapol: grupowa albo bez WPA2, pominieta");
        return;
    }
    if (st.state!=HWPA_ST_RUN || (!!prot != !!st.security)) { note(" -jawna",h,n); return; }
    heard=now;
    st.rx_rate=d[8];
    if (!prot) memcpy(frame+12,p+6,n-6);
    memcpy(frame,h+4,6);
    memcpy(frame+6,h+16,6);
    ethernet(frame,n+6);
}
