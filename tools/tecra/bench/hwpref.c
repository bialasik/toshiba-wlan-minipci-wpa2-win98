#include "bench.h"
#include <iphlpapi.h>
#include <string.h>
static BYTE buf[8192];
static void ip(DWORD a) {
    BYTE *p=(BYTE*)&a;
    out("%u.%u.%u.%u",p[0],p[1],p[2],p[3]);
}
void WinMainCRTStartup(void) {
    char *args=bench_args(),*log=next_arg(&args),*mode=next_arg(&args);
    HMODULE h=LoadLibraryA("IPHLPAPI.DLL");
    if (!log || !h || bench_open(log)) ExitProcess(2);
    __typeof__(&GetIpForwardTable) table=(void*)GetProcAddress(h,"GetIpForwardTable");
    __typeof__(&SetIpForwardEntry) set=(void*)GetProcAddress(h,"SetIpForwardEntry");
    __typeof__(&GetAdaptersInfo) get=(void*)GetProcAddress(h,"GetAdaptersInfo");
    __typeof__(&GetBestInterface) best=(void*)GetProcAddress(h,"GetBestInterface");
    out("get=%d table=%d set=%d best=%d\r\n",!!get,!!table,!!set,!!best);
    ULONG n=sizeof buf,eth=0,wifi=0;
    if (get && !get((void*)buf,&n)) {
        for (IP_ADAPTER_INFO *p=(void*)buf;p;p=p->Next) {
            if (!lstrcmpA(p->IpAddressList.IpAddress.String,"192.168.1.82")) eth=p->Index;
            else if (lstrcmpA(p->IpAddressList.IpAddress.String,"0.0.0.0") &&
                     p->IpAddressList.IpAddress.String[0]) wifi=p->Index;   /* Wi-Fi: druga karta z adresem */
        }
    }
    out("eth=%lu wifi=%lu\r\n",eth,wifi);
    n=sizeof buf;
    MIB_IPFORWARDTABLE *t=(void*)buf;
    if (table && !table(t,&n,0)) {
        for (DWORD i=0;i<t->dwNumEntries;i++) {
            MIB_IPFORWARDROW r=t->table[i];
            ip(r.dwForwardDest); out(" "); ip(r.dwForwardNextHop);
            out(" if=%lu proto=%lu metric=%lu",r.dwForwardIfIndex,r.dwForwardProto,r.dwForwardMetric1);
            if (mode && (!lstrcmpA(mode,"prefer") || !lstrcmpA(mode,"inet")) && set && eth && wifi && eth!=wifi &&
                r.dwForwardIfIndex==eth && r.dwForwardMetric1==1 &&
                ((!r.dwForwardDest && !r.dwForwardMask && r.dwForwardNextHop==0x0101a8c0) ||
                 (lstrcmpA(mode,"inet") && r.dwForwardDest==0x0001a8c0 && r.dwForwardMask==0x00ffffff && r.dwForwardNextHop==0x5201a8c0))) {
                r.dwForwardMetric1=10;
                out(" set=%lu",set(&r));
            }
            out("\r\n");
        }
    }
    if (best) {
        DWORD idx;
        if (!best(0x0101a8c0,&idx)) out("router=%lu\r\n",idx);
        if (!best(0x5e6dfa8e,&idx)) out("internet=%lu\r\n",idx);
    }
    bench_close();
    ExitProcess(0);
}
