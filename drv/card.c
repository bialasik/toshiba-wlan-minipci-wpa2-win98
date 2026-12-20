#include "hw.h"
#include "../tools/tecra/bench/hermes.h"

static WORD io;
WORD channels;
static int can_tx, enabled;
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
    trace("HWPA build 3");
    wr(HR_SW0,0x5aa5);
    if (rd(HR_SW0)!=0x5aa5 || card_reset() || rec(HRID_OWNMAC,mac,3)!=3 ||
        rec(HRID_CHANNELS,&channels,1)!=1 || !channels) return 5;
    memcpy(st.mac,mac,6);
    for (i=0;i<2;i++) {
        NdisOpenFile(&s,&file,&len,&names[i],~0u,~0u);
        if (s) continue;
        trace(i ? "firmware SYSTEM" : "firmware name");
        NdisMapFile(&s,&data,file);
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

int tune(int ch,const BYTE *ap)
{
    can_tx=0;
    if (ch<1 || ch>14 || !(channels & (1u<<(ch-1)))) return -1;
    cmd(HCMD_DISABLE,0,0);
    wr(HR_EVACK,0xffff);
    if (set(HRID_PORTTYPE,3,NULL) || set(HRID_OWNCHAN,ch,NULL) ||
        set(HRID_PROMISC,!ap,NULL) ||
        (ap ? set(HRID_WDSADDR,0,ap) : cmd(HCMD_MONITOR,0,0)) ||
        cmd(HCMD_ENABLE,0,0)) return -1;
    enabled=1;
    can_tx=!!ap;
    return 0;
}

int transmit(WORD fc,const BYTE *da,const BYTE *body,int n)
{
    BYTE b[60]={0};
    WORD id;
    if (!can_tx || n<0 || n>1540 || cmd(HCMD_ALLOC,1600,0) ||
        wait_reg(HR_EVSTAT,HEV_ALLOC,HEV_ALLOC,3000)) return -1;
    id=rd(HR_ALLOCFID);
    wr(HR_EVACK,HEV_ALLOC);
    if (seek_at(id,0)) return -1;
    b[14]=fc; b[15]=fc>>8; b[16]=0x3a; b[17]=1;
    memcpy(b+18,st.bssid,6);
    memcpy(b+24,st.mac,6);
    memcpy(b+30,da,6);
    b[44]=HTXC_OK|HTXC_EXC|HTXC_80211;
    memcpy(b+46,b+18,12);
    b[58]=n>>8; b[59]=n;
    write_bytes(b,60);
    if (seek_at(id,HRX_DATA)) return -1;
    write_bytes(body,n);
    int rc=cmd(HCMD_TX,id,0);
    if (fc==176) trace(rc ? "AUTH TX refused" : "AUTH TX queued");
    return rc;
}

static void read_bytes(BYTE *p,int n)
{
    for (int i=0;i<n;i+=2) {
        WORD v=rd(HR_DATA0);
        p[i]=v; p[i+1]=v>>8;
    }
}

void drain(void)
{
    static BYTE desc[60], body[2304];
    for (int i=0;i<32;i++) {
        WORD ev=rd(HR_EVSTAT);
        if (ev==0xffff) break;
        ev &= HEV_RX|HEV_TX|HEV_TXEXC|HEV_INFO;
        if (!ev) break;
        if (st.state==HWPA_ST_AUTH && (ev&(HEV_TX|HEV_TXEXC)))
            trace(ev&HEV_TX ? "AUTH ACK" : "AUTH TX exception");
        if (ev&HEV_TX) st.tx_ok++;
        if (ev&HEV_TXEXC) st.tx_err++;
        int n=-1;
        if ((ev&HEV_RX) && !seek_at(rd(HR_RXFID),0)) {
            read_bytes(desc,60);
            n=desc[44]+256*desc[45];
            if (n>2304 || (desc[0]&HRXS_BADCRC)) n=-1;
            else read_bytes(body,n);
        }
        wr(HR_EVACK,ev);
        if (n>=0) receive(desc,body,n);
        else if (ev&HEV_RX) st.rx_err++;
    }
}
