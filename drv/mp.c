#include "hw.h"

_Static_assert(sizeof(NDIS50_MINIPORT_CHARACTERISTICS)==0x60,"NDIS 5 ABI");
_Static_assert(__builtin_offsetof(NDIS_PACKET,Private.NdisPacketOobOffset)==0x1e,"NDIS_PACKET ABI");
_Static_assert(sizeof(HWPA_BSS)==52 && sizeof(HWPA_CONNECT)==108,"HWPA ABI");

static NDIS_HANDLE wrapper, adapter, device, packets, buffers;
static NDIS_MINIPORT_TIMER timer;
static NDIS_MINIPORT_INTERRUPT intr;
static UINT irq_vector, irq_level, irq_latched, irq_shared, irq_found, irq_ok, media_up;
static NDIS_PACKET *packet;
static NDIS_BUFFER *buffer;
static BYTE rx[1514], tx[1514], multicast[32*6];
static UINT filter, lookahead, multi_len, port, options;
static PVOID ports;
static volatile UINT ready, pending;
static HWPA_CONNECT join;
static HWPA_STATUS snapshot;
static HWPA_LIST results;
static char logbuf[32768];
static UINT end;

/* Wpis dziennika z czasem w ms od startu systemu: "[12345] tekst". */
void trace(const char *msg)
{
    char t[12];
    ULONG ms;
    int k=0;
    NdisGetSystemUpTime(&ms);
    do t[k++]=(char)('0'+ms%10); while ((ms/=10) && k<10);
    logbuf[end++%sizeof logbuf]='[';
    while (k) logbuf[end++%sizeof logbuf]=t[--k];
    logbuf[end++%sizeof logbuf]=']';
    logbuf[end++%sizeof logbuf]=' ';
    while (*msg) logbuf[end++%sizeof logbuf]=*msg++;
    logbuf[end++%sizeof logbuf]='\r';
    logbuf[end++%sizeof logbuf]='\n';
}

static NTSTATUS NTAPI dispatch(PVOID dev, IRP *irp)
{
    BYTE *s=IRP_STACK(irp), *b=IRP_SYSBUF(irp);
    NTSTATUS result=STATUS_SUCCESS;
    UINT n=0;
    (void)dev;
    if (IOS_MAJOR(s)==IRP_MJ_DEVICE_CONTROL) {
        UINT code=IOS_CODE(s), in=IOS_INLEN(s), out=IOS_OUTLEN(s);
        if (!ready) result=STATUS_DEVICE_BUSY;
        else if (code==HWPA_IOC_STATUS || code==HWPA_IOC_LIST) {
            UINT len=code==HWPA_IOC_STATUS ? sizeof snapshot : sizeof results;
            if (out<len) result=STATUS_BUFFER_TOO_SMALL;
            else {
                memcpy(b,code==HWPA_IOC_STATUS ? (PVOID)&snapshot : (PVOID)&results,len);
                n=len;
            }
        } else if (code==HWPA_IOC_LOG && in>=4 && out>=4) {
            UINT pos=*(UINT*)b, last=end;
            if (last-pos>sizeof logbuf) pos=last-sizeof logbuf;
            n=4;
            while (pos!=last && n<out) b[n++]=logbuf[pos++%sizeof logbuf];
            *(UINT*)b=pos;
        } else if (code==HWPA_IOC_SCAN || code==HWPA_IOC_CONNECT || code==HWPA_IOC_DISCONNECT) {
            HWPA_CONNECT *c=(PVOID)b;
            if (code==HWPA_IOC_CONNECT && (in!=sizeof join || !c->ssid_len ||
                c->ssid_len>32 || (c->flags&~3u))) result=STATUS_INVALID_PARAMETER;
            else if (!snapshot.state || !__sync_bool_compare_and_swap(&pending,0,1))
                result=STATUS_DEVICE_BUSY;
            else {
                if (code==HWPA_IOC_CONNECT) join=*c;
                __atomic_store_n(&pending,code,__ATOMIC_RELEASE);
            }
        } else result=STATUS_INVALID_DEVICE_REQUEST;
    }
    IRP_STATUS(irp)=result;
    IRP_INFO(irp)=n;
    IofCompleteRequest(irp,0);
    return result;
}

/* Stan nośnika dla TCP/IP: zgłaszany przy każdej zmianie, skądkolwiek przyszła (timer albo
 * odbiór w DPC, np. koniec uzgadniania kluczy). */
static void media(void)
{
    UINT up=st.state==HWPA_ST_RUN;
    if (up==media_up) return;
    media_up=up;
    NdisMIndicateStatus(adapter,up ? NDIS_STATUS_MEDIA_CONNECT : NDIS_STATUS_MEDIA_DISCONNECT,NULL,0);
    NdisMIndicateStatusComplete(adapter);
}

static void NTAPI isr(BOOLEAN *recognized,BOOLEAN *queue,PVOID ctx)
{
    (void)ctx;
    *recognized=*queue=ready && card_isr();
}

static void NTAPI handle_interrupt(PVOID ctx)
{
    (void)ctx;
    if (!ready) return;
    if (st.state>=HWPA_ST_SCAN) drain();
    card_unmask(irq_ok);
    media();
}

static void NTAPI disable_interrupt(PVOID ctx) { (void)ctx; card_mask(); }
static void NTAPI enable_interrupt(PVOID ctx) { (void)ctx; if (ready) card_unmask(irq_ok); }

static void NTAPI poll(PVOID a,PVOID ctx,PVOID b,PVOID c)
{
    UINT ms, cmd=__atomic_load_n(&pending,__ATOMIC_ACQUIRE);
    (void)a; (void)b; (void)c; (void)ctx;
    if (!ready) return;
    if (cmd==1) cmd=0;
    NdisGetSystemUpTime(&ms);
    tick(ms,cmd,&join);
    snapshot=st;
    results=nets;
    if (cmd) {
        memset(&join,0,sizeof join);
        __atomic_store_n(&pending,0,__ATOMIC_RELEASE);
    }
    card_unmask(irq_ok);
    media();
}

void ethernet(BYTE *frame,int n)
{
    static const BYTE broadcast[]={255,255,255,255,255,255};
    if (!(filter&NDIS_PACKET_TYPE_PROMISCUOUS)) {
        if (!(frame[0]&1)) {
            if (!(filter&NDIS_PACKET_TYPE_DIRECTED)) return;
        } else if (!memcmp(frame,broadcast,6)) {
            if (!(filter&NDIS_PACKET_TYPE_BROADCAST)) return;
        } else if (!(filter&NDIS_PACKET_TYPE_ALL_MULTICAST)) {
            UINT i;
            if (!(filter&NDIS_PACKET_TYPE_MULTICAST)) return;
            for (i=0;i<multi_len;i+=6) if (!memcmp(frame,multicast+i,6)) break;
            if (i==multi_len) return;
        }
    }
    memcpy(rx,frame,n);
    NdisAdjustBufferLength(buffer,n);
    packet->Private.Head=packet->Private.Tail=buffer;
    packet->Private.ValidCounts=FALSE;
    NDIS_OOB(packet)->HeaderSize=14;
    NDIS_OOB(packet)->Status=NDIS_STATUS_RESOURCES;
    NdisMIndicateReceivePacket(adapter,&packet,1);
    st.rx_ok++;
}

static NDIS_STATUS NTAPI send(PVOID ctx,NDIS_PACKET *p,UINT flags)
{
    UINT n=0,len;
    PVOID data;
    (void)ctx; (void)flags;
    for (NDIS_BUFFER *b=p->Private.Head;b;b=b->Next) {
        NdisQueryBuffer(b,&data,&len);
        if (!data || len>sizeof tx-n) return NDIS_STATUS_INVALID_LENGTH;
        memcpy(tx+n,data,len);
        n+=len;
    }
    if (send_eth(tx,n)) st.tx_drop++;
    return 0;
}

static NDIS_STATUS NTAPI query(PVOID ctx,ULONG oid,PVOID buf,ULONG len,ULONG *done,ULONG *need)
{
    static const UINT supported[]={
        OID_GEN_SUPPORTED_LIST,
        OID_GEN_HARDWARE_STATUS,
        OID_GEN_MEDIA_SUPPORTED,
        OID_GEN_MEDIA_IN_USE,
        OID_GEN_MAXIMUM_LOOKAHEAD,
        OID_GEN_MAXIMUM_FRAME_SIZE,
        OID_GEN_LINK_SPEED,
        OID_GEN_TRANSMIT_BUFFER_SPACE,
        OID_GEN_RECEIVE_BUFFER_SPACE,
        OID_GEN_TRANSMIT_BLOCK_SIZE,
        OID_GEN_RECEIVE_BLOCK_SIZE,
        OID_GEN_VENDOR_ID,
        OID_GEN_VENDOR_DESCRIPTION,
        OID_GEN_CURRENT_PACKET_FILTER,
        OID_GEN_CURRENT_LOOKAHEAD,
        OID_GEN_DRIVER_VERSION,
        OID_GEN_MAXIMUM_TOTAL_SIZE,
        OID_GEN_PROTOCOL_OPTIONS,
        OID_GEN_MAC_OPTIONS,
        OID_GEN_MEDIA_CONNECT_STATUS,
        OID_GEN_MAXIMUM_SEND_PACKETS,
        OID_GEN_VENDOR_DRIVER_VERSION,
        OID_GEN_XMIT_OK,
        OID_GEN_RCV_OK,
        OID_GEN_XMIT_ERROR,
        OID_GEN_RCV_ERROR,
        OID_GEN_RCV_NO_BUFFER,
        OID_802_3_PERMANENT_ADDRESS,
        OID_802_3_CURRENT_ADDRESS,
        OID_802_3_MULTICAST_LIST,
        OID_802_3_MAXIMUM_LIST_SIZE,
        OID_802_3_RCV_ERROR_ALIGNMENT,
        OID_802_3_XMIT_ONE_COLLISION,
        OID_802_3_XMIT_MORE_COLLISIONS,
    };
    static const char name[]="HWPA Hermes 802.11b";
    UINT v=0,n=4;
    const void *p=&v;
    (void)ctx;
    *done=*need=0;
    switch (oid) {
    case OID_GEN_SUPPORTED_LIST: p=supported; n=sizeof supported; break;
    case OID_GEN_VENDOR_DESCRIPTION: p=name; n=sizeof name; break;
    case OID_GEN_VENDOR_ID: memcpy(&v,st.mac,3); break;
    case OID_GEN_DRIVER_VERSION: v=0x500; n=2; break;
    case OID_GEN_VENDOR_DRIVER_VERSION: v=0x10000; break;
    case OID_GEN_HARDWARE_STATUS: case OID_GEN_MEDIA_SUPPORTED: case OID_GEN_MEDIA_IN_USE:
    case OID_GEN_RCV_NO_BUFFER: case OID_802_3_RCV_ERROR_ALIGNMENT:
    case OID_802_3_XMIT_ONE_COLLISION: case OID_802_3_XMIT_MORE_COLLISIONS: break;
    case OID_GEN_MAXIMUM_FRAME_SIZE: case OID_GEN_MAXIMUM_LOOKAHEAD: v=1500; break;
    case OID_GEN_CURRENT_LOOKAHEAD: v=lookahead; break;
    case OID_GEN_MAXIMUM_TOTAL_SIZE: case OID_GEN_TRANSMIT_BUFFER_SPACE:
    case OID_GEN_RECEIVE_BUFFER_SPACE: case OID_GEN_TRANSMIT_BLOCK_SIZE:
    case OID_GEN_RECEIVE_BLOCK_SIZE: v=1514; break;
    case OID_GEN_LINK_SPEED: v=110000; break;
    case OID_GEN_CURRENT_PACKET_FILTER: v=filter; break;
    case OID_GEN_PROTOCOL_OPTIONS: v=options; break;
    case OID_GEN_MAC_OPTIONS: v=NDIS_MAC_OPTION_COPY_LOOKAHEAD_DATA|NDIS_MAC_OPTION_RECEIVE_SERIALIZED|
        NDIS_MAC_OPTION_TRANSFERS_NOT_PEND|NDIS_MAC_OPTION_NO_LOOPBACK; break;
    case OID_GEN_MEDIA_CONNECT_STATUS: v=st.state!=HWPA_ST_RUN; break;
    case OID_GEN_MAXIMUM_SEND_PACKETS: v=1; break;
    case OID_GEN_XMIT_OK: v=st.tx_ok; break;
    case OID_GEN_XMIT_ERROR: v=st.tx_err+st.tx_drop; break;
    case OID_GEN_RCV_OK: v=st.rx_ok; break;
    case OID_GEN_RCV_ERROR: v=st.rx_err+st.rx_mic+st.rx_replay; break;
    case OID_802_3_CURRENT_ADDRESS: case OID_802_3_PERMANENT_ADDRESS: p=st.mac; n=6; break;
    case OID_802_3_MULTICAST_LIST: p=multicast; n=multi_len; break;
    case OID_802_3_MAXIMUM_LIST_SIZE: v=32; break;
    default: return NDIS_STATUS_INVALID_OID;
    }
    if (len<n) { *need=n; return NDIS_STATUS_BUFFER_TOO_SHORT; }
    memcpy(buf,p,n);
    *done=n;
    return 0;
}

static NDIS_STATUS NTAPI set(PVOID ctx,ULONG oid,PVOID buf,ULONG len,ULONG *done,ULONG *need)
{
    (void)ctx;
    *done=*need=0;
    if (oid==OID_802_3_MULTICAST_LIST) {
        if (len%6) return NDIS_STATUS_INVALID_LENGTH;
        if (len>sizeof multicast) return NDIS_STATUS_MULTICAST_FULL;
        memcpy(multicast,buf,len);
        multi_len=len;
        *done=len;
        return 0;
    }
    if (len<4) { *need=4; return NDIS_STATUS_INVALID_LENGTH; }
    UINT v=*(UINT*)buf;
    if (oid==OID_GEN_CURRENT_PACKET_FILTER) {
        if (v&~0x2fu) return NDIS_STATUS_NOT_SUPPORTED;
        filter=v;
    } else if (oid==OID_GEN_CURRENT_LOOKAHEAD && v<=1500) lookahead=v;
    else if (oid==OID_GEN_PROTOCOL_OPTIONS) options=v;
    else return NDIS_STATUS_NOT_SUPPORTED;
    *done=4;
    return 0;
}

static void cleanup(void)
{
    if (device) NdisMDeregisterDevice(device);
    if (buffer) NdisFreeBuffer(buffer);
    if (packet) NdisFreePacket(packet);
    if (buffers) NdisFreeBufferPool(buffers);
    if (packets) NdisFreePacketPool(packets);
    if (ports) NdisMDeregisterIoPortRange(adapter,port,64,ports);
    device=packets=buffers=ports=adapter=NULL;
    packet=NULL; buffer=NULL;
}

static void NTAPI halt(PVOID ctx)
{
    BOOLEAN cancelled;
    (void)ctx;
    ready=0;
    card_mask();
    NdisMCancelTimer(&timer,&cancelled);
    if (irq_ok) NdisMDeregisterInterrupt(&intr);
    irq_ok=0;
    tick(0,HWPA_IOC_DISCONNECT,NULL);
    memset(&join,0,sizeof join);
    cleanup();
}

static NDIS_STATUS NTAPI reset(BOOLEAN *address,PVOID ctx)
{
    (void)ctx;
    *address=FALSE;
    __sync_bool_compare_and_swap(&pending,0,HWPA_IOC_DISCONNECT);
    return 0;
}

/* Zapamiętana sieć z klucza karty: HwpaSsid (nazwa szesnastkowo) i HwpaPmk (64 cyfry hex;
 * brak = sieć otwarta). Zapisuje je WIFI.EXE / HWCTL.EXE po udanym połączeniu. */
static int hexval(WCHAR c)
{
    return c>='0' && c<='9' ? c-'0' : (c|32)>='a' && (c|32)<='f' ? (c|32)-'a'+10 : -1;
}

static int read_hex(NDIS_HANDLE cfg,const WCHAR *key,UINT keybytes,BYTE *out,UINT max)
{
    NDIS_STRING k={(USHORT)(keybytes-2),(USHORT)keybytes,(WCHAR*)key};
    NDIS_CONFIGURATION_PARAMETER *v;
    NDIS_STATUS s;
    NdisReadConfiguration(&s,&v,cfg,&k,NdisParameterString);
    if (s || v->ParameterType!=NdisParameterString) return -1;
    UINT n=v->ParameterData.StringData.Length/2;
    const WCHAR *w=v->ParameterData.StringData.Buffer;
    if (n%2 || n/2>max) return -1;
    for (UINT i=0;i<n;i+=2) {
        int hi=hexval(w[i]), lo=hexval(w[i+1]);
        if (hi<0 || lo<0) return -1;
        out[i/2]=(BYTE)(hi*16+lo);
    }
    return (int)(n/2);
}

static void remembered(PVOID wcc)
{
    static const WCHAR kssid[]=L"HwpaSsid", kpmk[]=L"HwpaPmk";
    HWPA_CONNECT c;
    NDIS_HANDLE cfg;
    NDIS_STATUS s;
    int n;
    memset(&c,0,sizeof c);
    NdisOpenConfiguration(&s,&cfg,wcc);
    if (s) return;
    n=read_hex(cfg,kssid,sizeof kssid,(BYTE*)c.ssid,32);
    if (n>0) {
        c.ssid_len=(BYTE)n;
        if (read_hex(cfg,kpmk,sizeof kpmk,c.pmk,32)!=32) c.flags=HWPA_CF_OPEN;
        wlan_remember(&c);
        trace(c.flags ? "remembered open network" : "remembered WPA2 network");
    }
    NdisCloseConfiguration(cfg);
}

/* HwpaRxMode (diagnostyka odbioru ramek grupowych AP): bit 0 = tryb promiscuous także po
 * połączeniu, bit 1 = bez adresu WDS (FC08). Czytane przy każdej inicjalizacji karty. */
static void read_rx_mode(PVOID wcc)
{
    NDIS_STRING key=NDIS_STR(L"HwpaRxMode");
    NDIS_CONFIGURATION_PARAMETER *v;
    NDIS_HANDLE cfg;
    NDIS_STATUS s;
    rx_mode=0;
    NdisOpenConfiguration(&s,&cfg,wcc);
    if (s) return;
    NdisReadConfiguration(&s,&v,cfg,&key,NdisParameterInteger);
    if (!s && v->ParameterType==NdisParameterInteger) rx_mode=v->ParameterData.IntegerData&3;
    NdisCloseConfiguration(cfg);
    trace(rx_mode==0 ? "rx mode 0" : rx_mode==1 ? "rx mode 1 (promisc)" :
          rx_mode==2 ? "rx mode 2 (bez WDS)" : "rx mode 3 (promisc, bez WDS)");
}

static void diagnostic(PVOID wcc,UINT code)
{
    NDIS_STRING key=NDIS_STR(L"HwpaLog");
    NDIS_CONFIGURATION_PARAMETER value={NdisParameterInteger,{code}};
    NDIS_HANDLE cfg;
    NDIS_STATUS s;
    NdisOpenConfiguration(&s,&cfg,wcc);
    if (!s) {
        NdisWriteConfiguration(&s,cfg,&key,&value);
        NdisCloseConfiguration(cfg);
    }
}

static NDIS_STATUS NTAPI init(NDIS_STATUS *err,UINT *idx,UINT *media,UINT count,PVOID mh,PVOID wcc)
{
    static DRIVER_DISPATCH table[IRP_MJ_COUNT];
    static NDIS_STRING name=NDIS_STR(L"\\Device\\HWPA"),link=NDIS_STR(L"\\DosDevices\\HWPA");
    static union { NDIS_RESOURCE_LIST list; BYTE bytes[1024]; } res;
    UINT size=sizeof res;
    NDIS_STATUS s;
    PVOID dev;
    (void)err;
    diagnostic(wcc,201);
    trace("init: wejscie");
    if (adapter) { diagnostic(wcc,211); return NDIS_STATUS_FAILURE; }
    for (*idx=0;*idx<count;(*idx)++) if (media[*idx]==NdisMedium802_3) break;
    if (*idx==count) { diagnostic(wcc,212); return NDIS_STATUS_UNSUPPORTED_MEDIA; }
    diagnostic(wcc,202);
    NdisMSetAttributesEx(mh,&st,0,0,NdisInterfacePcMcia);
    diagnostic(wcc,203);
    NdisMQueryAdapterResources(&s,wcc,&res.list,&size);
    diagnostic(wcc,s ? (UINT)s : 102);
    if (s || res.list.Count>63) return NDIS_STATUS_ADAPTER_NOT_FOUND;
    port=0;
    for (UINT i=0;i<res.list.Count;i++) {
        CM_PARTIAL_RESOURCE_DESCRIPTOR *r=res.list.PartialDescriptors+i;
        if (r->Type==CmResourceTypePort && r->u.Port.Length>=64 && !r->u.Port.StartHigh &&
            r->u.Port.StartLow<=0xffc0 && !(r->u.Port.StartLow&63)) port=r->u.Port.StartLow;
        if (r->Type==CmResourceTypeInterrupt && !irq_found) {
            irq_found=1;
            irq_level=r->u.Interrupt.Level;
            irq_vector=r->u.Interrupt.Vector;
            irq_latched=r->Flags&CM_RESOURCE_INTERRUPT_LATCHED;
            irq_shared=r->ShareDisposition==CmResourceShareShared;
        }
    }
    if (port<0x100) return NDIS_STATUS_ADAPTER_NOT_FOUND;
#ifdef HWPA_PROBE
    /* Próba ładowania przez NDIS. Nigdy nie wystawia interfejsu ani nie dotyka portów. */
    diagnostic(wcc,0x10000u | port);
    return NDIS_STATUS_ADAPTER_NOT_FOUND;
#endif
    adapter=mh;
    pending=end=filter=multi_len=options=media_up=irq_ok=0;
    lookahead=1500;
    memset(&st,0,sizeof st);
    memset(&nets,0,sizeof nets);
    st.version=HWPA_API_VERSION;
    st.size=sizeof st;
    diagnostic(wcc,0x10000u | port);
    if ((s=NdisMRegisterIoPortRange(&ports,mh,port,64))) goto fail;
    NdisAllocatePacketPool(&s,&packets,2,16);
    if (s) goto fail;
    NdisAllocatePacket(&s,&packet,packets);
    if (s) goto fail;
    NdisAllocateBufferPool(&s,&buffers,2);
    if (s) goto fail;
    NdisAllocateBuffer(&s,&buffer,buffers,rx,sizeof rx);
    if (s) goto fail;
    table[IRP_MJ_CREATE]=table[IRP_MJ_CLOSE]=table[IRP_MJ_CLEANUP]=table[IRP_MJ_DEVICE_CONTROL]=dispatch;
    diagnostic(wcc,204);
    s=NdisMRegisterDevice(wrapper,&name,&link,table,&dev,&device);
    if (s) goto fail;
    diagnostic(wcc,103);
    trace("init: start karty");
    read_rx_mode(wcc);
    st.fw_error=card_start((WORD)(UINT)ports);
    trace(st.fw_error ? "init: karta bez firmware" : "init: firmware gotowy");
    diagnostic(wcc,st.fw_error);
    if (st.fw_error==5) { s=NDIS_STATUS_ADAPTER_NOT_FOUND; goto fail; }
    st.state=st.fw_error ? HWPA_ST_NOFW : HWPA_ST_IDLE;
    /* Przy starcie Windows bez łączenia (prośba użytkownika): zapamiętana sieć z rejestru
     * nie jest używana. remembered() zostaje na wypadek opcji w przyszłości. */
    (void)remembered;
    trace(st.state ? "IDLE" : "NOFW");
    snapshot=st;
    results=nets;
    if (irq_found && !st.fw_error) {
        card_mask();
        s=NdisMRegisterInterrupt(&intr,mh,irq_vector,irq_level,TRUE,(BOOLEAN)irq_shared,
                                 irq_latched ? NdisInterruptLatched : NdisInterruptLevelSensitive);
        irq_ok=!s;
        diagnostic(wcc,irq_ok ? 0x20000u | irq_level | irq_latched << 8 | irq_shared << 9
                              : 0x30000u | irq_level);
        trace(irq_ok ? "IRQ on" : "IRQ refused, polling only");
    } else trace("no IRQ resource, polling only");
    NdisMInitializeTimer(&timer,mh,poll,&st);
    ready=1;
    NdisMSetPeriodicTimer(&timer,20);
    return 0;
fail:
    diagnostic(wcc,s);
    cleanup();
    return s;
}

static void NTAPI returned(PVOID ctx,NDIS_PACKET *p) { (void)ctx; (void)p; }

NTSTATUS NTAPI DriverEntry(PVOID driver,PVOID path)
{
    NDIS50_MINIPORT_CHARACTERISTICS c={0};
    c.MajorNdisVersion=5;
    c.InitializeHandler=init;
    c.HaltHandler=halt;
    c.ResetHandler=reset;
    c.QueryInformationHandler=query;
    c.SetInformationHandler=set;
    c.SendHandler=send;
    c.ISRHandler=isr;
    c.HandleInterruptHandler=handle_interrupt;
    c.DisableInterruptHandler=disable_interrupt;
    c.EnableInterruptHandler=enable_interrupt;
    c.ReturnPacketHandler=returned;
    NdisInitializeWrapper(&wrapper,driver,path,NULL);
    NDIS_STATUS s=NdisMRegisterMiniport(wrapper,&c,sizeof c);
    if (s) NdisTerminateWrapper(wrapper,NULL);
    return s;
}
