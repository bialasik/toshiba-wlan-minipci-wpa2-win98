#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../drv/hw.h"

WORD channels=5;
static int channel,tx,rx;
static BYTE last[1600];
static WORD fc;
int card_reset(void) { channel=0; return 0; }
int tune(int ch,const BYTE *ap) { (void)ap; channel=ch; return 0; }
void trace(const char *msg) { (void)msg; }
void drain(void) {}
void card_inquire(void) {}
int transmit(WORD type,const BYTE *da,const BYTE *p,int n)
{
    (void)da;
    fc=type;
    memcpy(last,p,n);
    tx++;
    return 0;
}
void ethernet(BYTE *frame,int n)
{
    assert(n==15 && frame[12]==8 && frame[14]==42);
    rx++;
}

/* Punkt dostępowy w teście opakowuje 6 bloków danych RSN i GTK. */
static void wrap(const BYTE *key,BYTE *out)
{
    AES a;
    BYTE block[16];
    aes_init(&a,key);
    memset(out,0xa6,8);
    for (int j=0;j<6;j++) {
        for (int i=1;i<=6;i++) {
            memcpy(block,out,8);
            memcpy(block+8,out+i*8,8);
            aes_enc(&a,block,block);
            block[7]^=6*j+i;
            memcpy(out,block,8);
            memcpy(out+i*8,block+8,8);
        }
    }
}

int main(void)
{
    static BYTE b[64]={ [10]=1, [12]=0,4,'T','e','s','t',1,4,2,4,11,22,3,1,1,
        48,20,1,0,0,15,172,4,1,0,0,15,172,4,1,0,0,15,172,2,0,0 };
    BYTE d[60]={ [7]=85,[14]=128,[24]=2 }, ok[6]={0,0,2,0}, data[]={170,170,3,0,0,0,8,0,42};
    HWPA_CONNECT c={.flags=HWPA_CF_OPEN,.ssid_len=4,.ssid="Test"};
    st.state=HWPA_ST_IDLE;
    tick(0,HWPA_IOC_SCAN,NULL);
    assert(channel==1);
    receive(d,b,27);
    d[24]=4; b[10]=17;
    receive(d,b,49);
    assert(nets.count==2 && nets.bss[1].security==HWPA_SEC_WPA2);
    tick(250,0,NULL);
    assert(channel==3 && !tx);
    tick(500,0,NULL);
    assert(!nets.scanning && !channel);
    tick(600,HWPA_IOC_CONNECT,&c);
    assert(tx==2 && fc==176 && st.bssid[0]==2);
    d[24]=2; d[14]=176;
    receive(d,ok,6);
    assert(!fc && st.state==HWPA_ST_ASSOC);
    d[14]=16; ok[2]=0;
    receive(d,ok,6);
    assert(st.state==HWPA_ST_RUN);
    d[14]=8; d[15]=2;
    receive(d,data,sizeof data);
    assert(rx==1);
    tick(700,HWPA_IOC_DISCONNECT,NULL);
    assert(send_eth(data,sizeof data));
    c.flags=0;
    tick(800,HWPA_IOC_CONNECT,&c);
    assert(st.bssid[0]==4);
    d[24]=4; d[14]=176; d[15]=0; ok[2]=2;
    receive(d,ok,6);
    d[14]=16; ok[2]=0;
    receive(d,ok,6);
    assert(st.state==HWPA_ST_KEYS);
    BYTE msg[107]={170,170,3,0,0,0,136,142,1,3,0,95,2,0,138};
    d[14]=8; d[15]=2;
    receive(d,msg,sizeof msg);
    assert(fc==0x108 && last[13]==1 && last[14]==10);
    receive(d,data,sizeof data);
    assert(rx==1);
    tick(7000,0,NULL);
    assert(st.state==HWPA_ST_IDLE && st.reason==HWPA_R_KEYS);
    tick(7100,HWPA_IOC_CONNECT,&c);
    d[14]=176; d[15]=0; ok[2]=2;
    receive(d,ok,6);
    d[14]=16; ok[2]=0;
    receive(d,ok,6);
    d[14]=8; d[15]=2;
    receive(d,msg,sizeof msg);
    BYTE m3[163]={0}, ptk[48], mic[20], pn[6]={1}, cipher[32];
    BYTE *k=m3+8;
    memcpy(m3,msg,sizeof msg);
    k[3]=151; k[5]=19; k[6]=202; k[16]=1; k[98]=56;
    wpa_ptk(c.pmk,st.bssid,st.mac,k+17,c.snonce,ptk);
    memcpy(k+107,b+27,22);
    BYTE kde[24]={221,22,0,15,172,1,1};
    memcpy(k+129,kde,sizeof kde);
    k[153]=221;
    wrap(ptk+16,k+99);
    hmac_sha1(ptk,16,k,155,mic);
    memcpy(k+81,mic,16);
    receive(d,m3,sizeof m3);
    assert(st.state==HWPA_ST_RUN && last[13]==3 && last[14]==10);
    AES tk;
    aes_init(&tk,ptk+32);
    d[15]=66;
    int len=ccmp_seal(&tk,d+14,pn,0,data,sizeof data,cipher);
    receive(d,cipher,len);
    assert(rx==2);
    d[15]=2;
    memcpy(k+81,mic,16);
    receive(d,m3,sizeof m3);
    d[15]=66;
    receive(d,cipher,len);
    assert(rx==2 && st.rx_replay==1);
    pn[0]++;
    ccmp_seal(&tk,d+14,pn,0,data,sizeof data,cipher);
    cipher[len-1]^=1;
    receive(d,cipher,len);
    assert(rx==2 && st.rx_mic==1);
    /* Podtrzymanie ARP: zapytanie Windows wraca co 2 s; sonda ARP (IP nadawcy 0) i ARP
     * gratuitous (pytanie o własny adres) go nie zastępują, rozłączenie je kończy. */
    BYTE arp[42]={255,255,255,255,255,255};
    BYTE *a=arp+14;
    memcpy(arp+6,st.mac,6); arp[12]=8; arp[13]=6;
    a[1]=1; a[2]=8; a[4]=6; a[5]=4; a[7]=1;
    memcpy(a+8,st.mac,6);
    a[14]=172; a[15]=20; a[16]=10; a[17]=2;
    a[24]=172; a[25]=20; a[26]=10; a[27]=1;
    int before=tx;
    assert(!send_eth(arp,sizeof arp) && tx==before+1);
    BYTE probe[42], self[42];
    memcpy(probe,arp,42); memset(probe+28,0,4);
    memcpy(self,arp,42); memcpy(self+38,self+28,4);
    assert(!send_eth(probe,42) && !send_eth(self,42) && tx==before+3);
    tick(8000,0,NULL);
    assert(tx==before+3);
    tick(9200,0,NULL);
    assert(tx==before+4 && fc==0x4108);
    tick(9300,0,NULL);
    assert(tx==before+4);
    tick(11300,0,NULL);
    assert(tx==before+5);
    tick(11400,HWPA_IOC_DISCONNECT,NULL);
    tick(14000,0,NULL);
    assert(st.state==HWPA_ST_IDLE && tx==before+5);
    puts("ok   skan, sieć otwarta, timeout, WPA2 M1-M4, CCMP, powtórzenie M3, PN i MIC, podtrzymanie ARP");
    return 0;
}
