#include "hw.h"
#include "../tools/tecra/bench/hermes.h"

static WORD io;
WORD channels;
static int can_tx, enabled;
static WORD spare;                      /* bufor nadawczy przydzielony z wyprzedzeniem; 0 = brak */
static int alloc_pending;               /* ALLOC zlecony, EV_ALLOC jeszcze nie odebrany */
#define IRQ_MASK (HEV_RX|HEV_TX|HEV_TXEXC|HEV_INFO)   /* bez ALLOC: ten odbiera transmit() */
#define HR_CONTROL    0x14
#define HR_AUXPAGE    0x3A      /* adres w pamięci karty: strona po 128 bajtów */
#define HR_AUXOFF     0x3C
#define HR_AUXDATA    0x3E      /* adres rośnie sam */
#define AUX_OPEN      0x8000
#define AUX_CLOSE     0x4000
#define AUX_STATE     0xC000    /* odczyt: 0xC000 otwarty, 0 zamknięty */
#define HCMD_RAMLOAD  0x0122    /* początek zapisu do RAM; P0, P1 = adres startu */
#define HCMD_RAMRUN   0x0022    /* koniec zapisu i start */
#define HCMD_INIT2    0x0100

#define PDA_ADDR      0x390000
#define PDA_WORDS     500
#define RAM_LO        0x1EF000
#define RAM_HI        0x1FEC00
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

static int wait_reg(int r, WORD mask, WORD val, DWORD us)
{
    while (us) {
        WORD w = rd(r);
        if (w == 0xffff) return -1;
        if ((w & mask) == val) return 0;
        KeStallExecutionProcessor(5);
        us -= 5;
    }
    return -1;
}
static int cmd(WORD c, WORD p0, WORD p1)
{
    WORD st;

    if (wait_reg(HR_CMD, HC_BUSY, 0, 20000))
        return -1;
    wr(HR_EVACK, HEV_CMD);
    wr(HR_P2, 0);
    wr(HR_P1, p1);
    wr(HR_P0, p0);
    wr(HR_CMD, c);
    if (wait_reg(HR_CMD, HC_BUSY, 0, c == HCMD_INIT || c == HCMD_RAMRUN ? 250000 : 20000))
        return -1;
    if (wait_reg(HR_EVSTAT, HEV_CMD, HEV_CMD, c == HCMD_INIT || c == HCMD_RAMRUN ? 250000 : 20000))
        return -2;
    st = rd(HR_STATUS);
    wr(HR_EVACK, HEV_CMD);
    return (st & HS_RESULT) >> 8;
}

static int aux(int open)
{
    if ((rd(HR_CONTROL) & AUX_STATE) == (open ? AUX_STATE : 0))
        return 0;
    wr(HR_P0, 0xFE01);
    wr(HR_P1, 0xDC23);
    wr(HR_P2, 0xBA45);
    wr(HR_CONTROL, open ? AUX_OPEN : AUX_CLOSE);
    return wait_reg(HR_CONTROL, AUX_STATE, open ? AUX_STATE : 0, 20000);
}

static void aux_addr(DWORD a)
{
    wr(HR_AUXPAGE, (WORD)(a >> 7));
    wr(HR_AUXOFF, (WORD)(a & 0x7F));
}

/* Rekord tylko do odczytu: do n słów; zwraca ich liczbę albo <0. */
static int rec(WORD rid, WORD *d, int n)
{
    int i, len;

    if (cmd(HCMD_ACCESS, rid, 0))
        return -1;
    if (wait_reg(HR_OFFSET0, HO_BUSY, 0, 20000))
        return -2;
    wr(HR_SELECT0, rid);
    wr(HR_OFFSET0, 0);
    if (wait_reg(HR_OFFSET0, HO_BUSY, 0, 20000) || rd(HR_OFFSET0) & HO_ERR)
        return -2;
    len = rd(HR_DATA0) - 1;
    if (rd(HR_DATA0) != rid || len < 1)
        return -3;
    for (i = 0; i < len && i < n; i++)
        d[i] = rd(HR_DATA0);
    return i;
}

int card_reset(void)
{
    can_tx = 0;
    spare = 0;
    alloc_pending = 0;
    wr(HR_INTEN, 0);
    wr(HR_EVACK, 0xffff);
    if (enabled) {
        cmd(HCMD_DISABLE,0,0);
        enabled=0;
    }
    int rc=cmd(HCMD_INIT,0,0);
    wr(HR_INTEN,0);
    wr(HR_EVACK,0xffff);
    return rc;
}

static DWORD le32(const BYTE *p)
{
    return p[0] | p[1]<<8 | p[2]<<16 | (DWORD)p[3]<<24;
}

/* Obraz 9.48g. Najpierw pełna walidacja zakresów, potem zapis i odczyt RAM. */
static int load(const BYTE *img, UINT len)
{
    UINT off, a, n, k, pass, blocks = 0;
    WORD mac[3], mask, version[4];
    if (len != 64540 || memcmp(img,"HRAM",4) || le32(img+4) != 0xf8000)
        return 3;
    for (off=12; off<len; off+=8+n) {
        if (len-off < 8) return 3;
        a=le32(img+off);
        n=le32(img+off+4);
        if (!n || n>len-off-8 || a<RAM_LO || a>RAM_HI-n || ((a|n)&1)) return 3;
        blocks++;
    }
    if (blocks != le32(img+8)) return 3;
    if (cmd(HCMD_INIT2,0,0) || card_reset()) return 6;
    if (aux(1)) return 7;
    if (cmd(HCMD_RAMLOAD,0x8000,15)) { aux(0); return 8; }
    for (pass=0; pass<2; pass++) {
        for (off=12; off<len; off+=8+n) {
            aux_addr(le32(img+off));
            n=le32(img+off+4);
            for (k=0; k<n; k+=2) {
                const BYTE *p=img+off+8+k;
                WORD w=p[0] | p[1]<<8;
                if (!pass) wr(HR_AUXDATA,w);
                else if (rd(HR_AUXDATA)!=w) { aux(0); return 9; }
            }
        }
    }
    cmd(HCMD_RAMRUN,0,0);
    aux(0);
    if (card_reset() || rec(0xfd20,version,4)!=4 || version[2]!=9 || version[3]!=48)
        return 10;
    if (rec(HRID_CHANNELS,&mask,1)!=1 || mask!=channels ||
        rec(HRID_OWNMAC,mac,3)!=3 || memcmp(mac,st.mac,6)) return 11;
    st.fw_version=9*256+48;
    return 0;
}

int card_start(WORD base)
{
    static NDIS_STRING names[]={NDIS_STR(L"HWPAFW.IMG"),NDIS_STR(L"C:\\WINDOWS\\SYSTEM\\HWPAFW.IMG")};
    NDIS_HANDLE file;
    NDIS_STATUS s;
    UINT len, i;
    WORD mac[3];
    PVOID data;
    int err;
    io=base;
    enabled=can_tx=0;
    trace("HWPA build 16");
    wr(HR_SW0,0x5aa5);
    if (rd(HR_SW0)!=0x5aa5 || card_reset() || rec(HRID_OWNMAC,mac,3)!=3 ||
        rec(HRID_CHANNELS,&channels,1)!=1 || !channels) return 5;
    memcpy(st.mac,mac,6);
    trace("init: karta odpowiada (INIT, MAC, kanaly)");
    for (i=0;i<2;i++) {
        NdisOpenFile(&s,&file,&len,&names[i],~0u,~0u);
        if (s) continue;
        trace(i ? "firmware SYSTEM" : "firmware name");
        NdisMapFile(&s,&data,file);
        trace("init: plik zmapowany, ladowanie do RAM karty");
        err=s ? 2 : load(data,len);
        if (!s) NdisUnmapFile(file);
        NdisCloseFile(file);
        return err;
    }
    return 1;
}

static int seek_at(WORD id,WORD offset)
{
    for (int i=0;i<3;i++) {
        if (wait_reg(HR_OFFSET0,HO_BUSY,0,1000)) break;
        wr(HR_SELECT0,id);
        wr(HR_OFFSET0,offset);
        if (!wait_reg(HR_OFFSET0,HO_BUSY,0,1000) && !(rd(HR_OFFSET0)&HO_ERR)) return 0;
    }
    return -1;
}

static void write_bytes(const BYTE *p,int n)
{
    for (;n>0;n-=2,p+=2) wr(HR_DATA0,p[0] | (n>1 ? p[1]<<8 : 0));
}

static int set(WORD rid,WORD value,const BYTE *mac)
{
    if (seek_at(rid,0)) return -1;
    wr(HR_DATA0,mac ? 4 : 2);
    wr(HR_DATA0,rid);
    if (mac) write_bytes(mac,6);
    else wr(HR_DATA0,value);
    return cmd(HCMD_ACCESS|HCMD_WRITE,rid,0);
}

UINT rx_mode;

int tune(int ch,const BYTE *ap)
{
    can_tx=0;
    spare=0;
    alloc_pending=0;
    if (ch<1 || ch>14 || !(channels & (1u<<(ch-1)))) return -1;
    cmd(HCMD_DISABLE,0,0);
    wr(HR_EVACK,0xffff);
    if (set(HRID_PORTTYPE,3,NULL) || set(HRID_OWNCHAN,ch,NULL) ||
        set(HRID_PROMISC,!ap || (rx_mode&1),NULL) ||
        (ap ? ((rx_mode&2) ? 0 : set(HRID_WDSADDR,0,ap)) : cmd(HCMD_MONITOR,0,0)) ||
        cmd(HCMD_ENABLE,0,0)) return -1;
    enabled=1;
    can_tx=!!ap;
    return 0;
}

/* Bufor nadawczy: firmware 9.x zwalnia bufor po nadaniu, więc każda ramka potrzebuje nowego.
 * Następny zamawiamy zaraz po nadaniu, żeby przy kolejnej ramce zwykle już czekał. */
static int take_buffer(WORD *id)
{
    if (spare) { *id=spare; spare=0; return 0; }
    if (!alloc_pending && cmd(HCMD_ALLOC,1600,0)) return -1;
    alloc_pending=0;
    if (wait_reg(HR_EVSTAT,HEV_ALLOC,HEV_ALLOC,3000)) return -1;
    *id=rd(HR_ALLOCFID);
    wr(HR_EVACK,HEV_ALLOC);
    return 0;
}

static void prefetch(void)
{
    if (spare) return;
    if (alloc_pending) {
        if (!(rd(HR_EVSTAT)&HEV_ALLOC)) return;
        spare=rd(HR_ALLOCFID);
        wr(HR_EVACK,HEV_ALLOC);
        alloc_pending=0;
        return;
    }
    if (!cmd(HCMD_ALLOC,1600,0)) alloc_pending=1;
}

int transmit(WORD fc,const BYTE *da,const BYTE *body,int n)
{
    static WORD seq;                    /* numer sekwencji 802.11 (wcześniej zawsze 0) */
    BYTE b[60]={0};
    WORD id;
    if (!can_tx || n<0 || n>1540 || take_buffer(&id)) return -1;
    if (seek_at(id,0)) return -1;
    b[14]=fc; b[15]=fc>>8; b[16]=0x3a; b[17]=1;
    memcpy(b+18,st.bssid,6);
    memcpy(b+24,st.mac,6);
    memcpy(b+30,da,6);
    b[36]=(BYTE)(seq<<4); b[37]=(BYTE)(seq>>4);
    seq=(seq+1)&4095;
    b[44]=HTXC_OK|HTXC_EXC|HTXC_80211;
    memcpy(b+46,b+18,12);
    b[58]=n>>8; b[59]=n;
    write_bytes(b,60);
    if (seek_at(id,HRX_DATA)) return -1;
    write_bytes(body,n);
    int rc=cmd(HCMD_TX,id,0);
    if (can_tx) prefetch();
    if (fc==176) trace(rc ? "AUTH TX refused" : "AUTH TX queued");
    return rc;
}

/* Odczyt z okna danych jedną instrukcją (n zaokrąglone w górę do parzystego; bufor ma zapas). */
static void read_bytes(BYTE *p,int n)
{
    UINT words=(UINT)(n+1)/2;
    WORD port=(WORD)(io+HR_DATA0);
    __asm__ volatile("cld\n\trep insw" : "+D"(p), "+c"(words) : "d"(port) : "memory");
}

/* Liczniki karty (rekord informacyjny 0xF100) w dzienniku: tylko diagnostyka. */
#define HCMD_INQUIRE 0x0011
static UINT tallies_logged;
void card_inquire(void)
{
    if (enabled) cmd(HCMD_INQUIRE,0xF100,0);
}

static void info_frame(void)
{
    static const char hexd[]="0123456789abcdef";
    WORD w[26];
    char line[26*5+8], *o=line;
    int i;
    if (tallies_logged>=200 || seek_at(rd(HR_INFOFID),0)) return;
    read_bytes((BYTE*)w,sizeof w);
    tallies_logged++;
    /* Tally (F100) w całości, każdy inny rekord informacyjny: typ i do 8 słów. */
    if (w[1]!=0xF100 && w[0]>9) w[0]=9;
    *o++=w[1]==0xF100 ? 't' : 'i'; *o++=w[1]==0xF100 ? 'a' : 'n'; *o++=w[1]==0xF100 ? 'l' : 'f';
    for (i=0;i<26 && i<w[0]+1;i++) {
        *o++=' ';
        for (int k=12;k>=0;k-=4) *o++=hexd[w[i]>>k&15];
    }
    *o=0;
    trace(line);
}

/* Najpierw zdejmujemy z karty wszystkie czekające ramki (EVACK zwalnia jej bufor odbiorczy),
 * dopiero potem odszyfrowanie i przekazanie do TCP/IP. Karta ma tylko kilka buforów, a przy
 * pobieraniu ramki przychodzą co ok. 1,3 ms. */
#define RX_RING 8
static struct { BYTE desc[60]; BYTE body[2312]; int n; } ring[RX_RING];

void drain(void)
{
    for (int round=0;round<8;round++) {
        int got=0, events=0;
        while (got<RX_RING && events<32) {
            WORD ev=rd(HR_EVSTAT);
            if (ev==0xffff) break;
            ev &= HEV_RX|HEV_TX|HEV_TXEXC|HEV_INFO;
            if (!ev) break;
            events++;
            if (st.state==HWPA_ST_AUTH && (ev&(HEV_TX|HEV_TXEXC)))
                trace(ev&HEV_TX ? "AUTH ACK" : "AUTH TX exception");
            if (ev&HEV_TX) st.tx_ok++;
            if (ev&HEV_TXEXC) st.tx_err++;
            if (ev&HEV_INFO) info_frame();
            if (ev&HEV_RX) {
                int n=-1;
                if (!seek_at(rd(HR_RXFID),0)) {
                    read_bytes(ring[got].desc,60);
                    n=ring[got].desc[44]+256*ring[got].desc[45];
                    if (n>2304 || (ring[got].desc[0]&HRXS_BADCRC)) n=-1;
                    else read_bytes(ring[got].body,n);
                }
                if (n>=0) ring[got++].n=n;
                else if (st.rx_err++<100) trace("rx: zla ramka (CRC albo odczyt)");
            }
            wr(HR_EVACK,ev);
        }
        for (int i=0;i<got;i++) receive(ring[i].desc,ring[i].body,ring[i].n);
        if (got<RX_RING) break;
    }
}

/* Przerwanie: tylko z ISR. Karta zgłasza przerwanie, gdy EVSTAT & INTEN != 0. Maskujemy je
 * (INTEN = 0), resztę robi card_dpc. Niczego poza INTEN i EVSTAT nie dotyka, więc nie psuje
 * okna danych, jeśli przerwało timer w połowie operacji na karcie. */
int card_isr(void)
{
    WORD en, ev;
    if (!io) return 0;
    en=rd(HR_INTEN);
    if (!en || en==0xffff) return 0;
    ev=rd(HR_EVSTAT);
    if (ev==0xffff || !(ev&en)) return 0;
    wr(HR_INTEN,0);
    return 1;
}

void card_mask(void)
{
    if (io) wr(HR_INTEN,0);
}

/* Po obsłudze zdarzeń: przerwania tylko z włączonym portem (szukanie albo połączenie). */
void card_unmask(int allowed)
{
    if (!io) return;
    if (allowed && enabled && st.state>=HWPA_ST_SCAN) {
        if (can_tx) prefetch();
        wr(HR_INTEN,IRQ_MASK);
    } else {
        wr(HR_INTEN,0);
        if (st.state<HWPA_ST_SCAN) wr(HR_EVACK,IRQ_MASK);
    }
}
