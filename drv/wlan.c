#include "hw.h"

HWPA_STATUS st;
HWPA_LIST nets;
static UINT now, since, heard, scanned, seen[HWPA_MAX_BSS];
static int channel, selected;
static UINT auth_retries;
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

static void state(UINT s)
{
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

void tick(UINT ms, UINT request, const HWPA_CONNECT *join)
{
    now=ms;
    if (!st.state) return;
    if (request) {
        stop(request==HWPA_IOC_DISCONNECT ? HWPA_R_USER : 0,0);
        if (!st.state) return;
        if (request==HWPA_IOC_SCAN) {
            memset(&nets,0,sizeof nets);
            nets.scanning=1;
            channel=0;
            state(HWPA_ST_SCAN);
            next_channel();
        } else if (request==HWPA_IOC_CONNECT) connect_ap(join);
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
    case HWPA_ST_RUN:
        st.connected_s=elapsed/1000;
        if (now-heard>15000) stop(HWPA_R_LOST,0);
    }
    nets.scan_ms=now-scanned;
    for (UINT i=0;i<nets.count;i++) nets.bss[i].age_ms=now-seen[i];
}

static void associate(void)
{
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

int send_eth(const BYTE *frame,int n)
{
    static BYTE llc[1508]={170,170,3};
    if (st.state!=HWPA_ST_RUN || n<14 || n>1514 || be(frame+12)<1536) return -1;
    memcpy(llc+6,frame+12,n-12);
    return st.security ? encrypted(frame,llc,n-6) : transmit(0x108,frame,llc,n-6);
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
    if (n<99 || k[1]!=3 || k[4]!=2) return;
    int len=be(k+97), info=be(k+5), running=st.state==HWPA_ST_RUN;
    if (len+99>n || be(k+2)!=95+len) return;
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
        (!group && memcmp(keys.an,k+17,32)) || len<24 || len>1024 || len%8) return;
    int cmp=memcmp(k+9,keys.replay,8);
    if (cmp<0 || (!running && !cmp)) { st.rx_replay++; return; }
    memcpy(saved,k+81,16);
    memset(k+81,0,16);
    hmac_sha1(keys.ptk,16,k,99+len,mic);
    if (memcmp(saved,mic,16) || aes_unwrap(keys.ptk+16,k+99,len,plain)) { st.rx_mic++; return; }
    /* Powtórzenie M3 nie może zerować liczników CCMP. */
    if (running && (!group || !cmp)) {
        reply(group ? 0x302 : 0x30a,k+9);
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
    if (!valid || !gtk || !(*gtk&3)) return;
    AES next;
    aes_init(&next,gtk+2);
    if (reply(group ? 0x302 : 0x30a,k+9)) return;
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
    if (st.state<HWPA_ST_AUTH || memcmp(h+10,st.bssid,6) ||
        (!group && memcmp(h+4,st.mac,6))) return;
    st.signal=d[7]-149; st.noise=d[6]-149;
    if (h[0]==128) { st.beacons++; heard=now; return; }
    if ((h[0]==192 || h[0]==160) && n>=2) { stop(HWPA_R_DEAUTH,le(p)); return; }
    if (group && h[0]!=8) return;
    if (h[0]==176 && st.state==HWPA_ST_AUTH && n>=6 && !le(p) && le(p+2)==2) {
        if (le(p+4)) stop(HWPA_R_REFUSED,le(p+4));
        else associate();
    } else if (h[0]==16 && st.state==HWPA_ST_ASSOC && n>=6) {
        if (le(p+2)) stop(HWPA_R_REFUSED,le(p+2));
        else {
            st.aid=le(p+4)&16383;
            state(st.security ? HWPA_ST_KEYS : HWPA_ST_RUN);
        }
    }
    if (h[0]!=8 || (h[1]&7)!=2 || (h[22]&15) || st.state<HWPA_ST_KEYS) return;
    if (prot) {
        if (st.state!=HWPA_ST_RUN || !st.security || n<24 ||
            (p[3]>>6)!=(group ? keys.gid : 0) || !(p[3]&32)) return;
        BYTE pn[]={p[0],p[1],p[4],p[5],p[6],p[7]};
        int i=5;
        while (i>=0 && pn[i]==keys.rx[group][i]) i--;
        if (i<0 || pn[i]<keys.rx[group][i]) { st.rx_replay++; return; }
        n=ccmp_open(&keys.key[group],h,p,n,frame+6);
        if (n<0) { st.rx_mic++; return; }
        memcpy(keys.rx[group],pn,6);
        p=frame+6;
    }
    if (n<8 || n>1508 || memcmp(p,eap,6)) return;
    if (be(p+6)==0x888e) {
        if (st.security && !group) handshake(p+8,n-8);
        return;
    }
    if (st.state!=HWPA_ST_RUN || (!!prot != !!st.security)) return;
    heard=now;
    st.rx_rate=d[8];
    if (!prot) memcpy(frame+12,p+6,n-6);
    memcpy(frame,h+4,6);
    memcpy(frame+6,h+16,6);
    ethernet(frame,n+6);
}
