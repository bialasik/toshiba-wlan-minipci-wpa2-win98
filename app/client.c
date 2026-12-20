#include "client.h"
#include <wincrypt.h>
#include <iphlpapi.h>
#include <string.h>

HWPA_LIST list;
HWPA_STATUS status;
DWORD error;
static HWPA_CONNECT join;
static HANDLE dev=INVALID_HANDLE_VALUE;

int request(DWORD code)
{
    DWORD n=0,len=0;
    void *p=NULL;
    if (dev==INVALID_HANDLE_VALUE)
        dev=CreateFileA(HWPA_DOS_NAME,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,
                        NULL,OPEN_EXISTING,0,NULL);
    if (code==HWPA_IOC_STATUS) { p=&status; len=sizeof status; }
    if (code==HWPA_IOC_LIST) { p=&list; len=sizeof list; }
    if (dev==INVALID_HANDLE_VALUE || !DeviceIoControl(dev,code,&join,code==HWPA_IOC_CONNECT ?
        sizeof join : 0,p,len,&n,NULL)) {
        error=GetLastError();
        if (dev!=INVALID_HANDLE_VALUE) CloseHandle(dev);
        dev=INVALID_HANDLE_VALUE;
        return 0;
    }
    error=ERROR_INVALID_DATA;
    if (n!=len || (code==HWPA_IOC_STATUS && (status.version!=HWPA_API_VERSION ||
        status.size!=len || status.state>7 || status.ssid_len>32))) return 0;
    if (code==HWPA_IOC_LIST) {
        if (list.count>HWPA_MAX_BSS) return 0;
        for (UINT i=0;i<list.count;i++)
            if (list.bss[i].ssid_len>32 || list.bss[i].security>5) return 0;
    }
    error=0;
    return 1;
}

int connect_index(UINT i,const char *pass,const BYTE *pmk)
{
    error=ERROR_INVALID_PARAMETER;
    if (i>=list.count || list.scanning) return 0;
    HWPA_BSS *b=&list.bss[i];
    memset(&join,0,sizeof join);
    join.flags=HWPA_CF_BSSID;
    memcpy(join.bssid,b->bssid,6);
    memcpy(join.ssid,b->ssid,b->ssid_len);
    join.ssid_len=b->ssid_len;
    if (b->security==HWPA_SEC_OPEN) {
        if (pmk || *pass) return 0;
        join.flags|=HWPA_CF_OPEN;
    } else if (b->security==HWPA_SEC_WPA2) {
        HCRYPTPROV h;
        if (!CryptAcquireContextA(&h,NULL,NULL,PROV_RSA_FULL,CRYPT_VERIFYCONTEXT)) {
            error=GetLastError();
            return 0;
        }
        BOOL ok=CryptGenRandom(h,32,join.snonce);
        error=GetLastError();
        CryptReleaseContext(h,0);
        if (!ok) return 0;
        if (pmk) memcpy(join.pmk,pmk,32);
        else if (wpa_pmk((const BYTE*)pass,lstrlenA(pass),(BYTE*)b->ssid,b->ssid_len,join.pmk)) {
            error=ERROR_INVALID_PARAMETER;
            return 0;
        }
    } else { error=ERROR_NOT_SUPPORTED; return 0; }
    int ok=request(HWPA_IOC_CONNECT);
    SecureZeroMemory(&join,sizeof join);
    return ok;
}

static void ssid(char *text,const char *raw,int n)
{
    for (int i=0;i<n;i++) text[i]=(BYTE)raw[i]<32 ? '?' : raw[i];
    text[n]=0;
}

void row(char *text,UINT i)
{
    static const char *sec[]={"otwarta","WEP*","WPA*","WPA2 AES","TKIP*","inne*"};
    char name[33];
    HWPA_BSS *b=&list.bss[i];
    ssid(name,b->ssid,b->ssid_len);
    wsprintfA(text,"%u. %s    %s    %d dBm    kanał %u    %02X:%02X:%02X:%02X:%02X:%02X",
        i+1,name,sec[b->security],b->signal,b->channel,b->bssid[0],b->bssid[1],b->bssid[2],
        b->bssid[3],b->bssid[4],b->bssid[5]);
}

void describe(char *text)
{
    static const char *states[]={"Brak firmware","Rozłączono","Szukanie sieci","Uwierzytelnianie",
        "Asocjacja","Uzgadnianie kluczy","Połączono","Oczekiwanie"};
    static const char *why[]={"","Na życzenie","Brak sieci","Brak odpowiedzi na uwierzytelnienie",
        "Brak odpowiedzi na asocjację","Odmowa AP","Błąd WPA2, sprawdź hasło","Rozłączono przez AP",
        "Utrata sygnału","Nieobsługiwane zabezpieczenie","Błąd karty"};
    char name[33];
    HWPA_STATUS *s=&status;
    ssid(name,s->ssid,s->state>=3 ? s->ssid_len : 0);
    int n=wsprintfA(text,"%s  %s",states[s->state],name);
    if (!s->state) wsprintfA(text+n," (HwpaLog %u)",s->fw_error);
    else if (s->reason && s->reason<=10) wsprintfA(text+n,"  %s (%u)",why[s->reason],s->reason_code);
    else if (s->state==HWPA_ST_RUN)
        wsprintfA(text+n,"  %u s\r\nKanał %u   Sygnał %d dBm   Szum %d dBm   RX %u,%u Mb/s",
            s->connected_s,s->channel,s->signal,s->noise,s->rx_rate/10,s->rx_rate%10);
}

/* Tylko interfejs o adresie MAC Hermesa. Stare wersje IPHLPAPI mogą nie mieć tych funkcji. */
static DWORD adapter_info(char *text,int fresh)
{
    static BYTE adapters[16384], interfaces[8192];
    HMODULE h=LoadLibraryA("IPHLPAPI.DLL");
    if (!h) return GetLastError();
    __typeof__(&GetAdaptersInfo) get=(void*)GetProcAddress(h,"GetAdaptersInfo");
    __typeof__(&GetInterfaceInfo) info=(void*)GetProcAddress(h,"GetInterfaceInfo");
    __typeof__(&IpRenewAddress) run=(void*)GetProcAddress(h,"IpRenewAddress");
    __typeof__(&IpReleaseAddress) release=(void*)GetProcAddress(h,"IpReleaseAddress");
    ULONG a=sizeof adapters,b=sizeof interfaces;
    IP_INTERFACE_INFO *ifs=(void*)interfaces;
    DWORD result=ERROR_NOT_SUPPORTED;
    if (get && !get((void*)adapters,&a)) {
        for (IP_ADAPTER_INFO *p=(void*)adapters;p;p=p->Next) {
            if (p->AddressLength!=6 || memcmp(p->Address,status.mac,6)) continue;
            if (text) {
                wsprintfA(text,"IP %s    Maska %s    Brama %s",p->IpAddressList.IpAddress.String,
                    p->IpAddressList.IpMask.String,p->GatewayList.IpAddress.String);
                result=0;
                break;
            }
            if (!info || !run || info(ifs,&b)) break;
            for (LONG i=0;i<ifs->NumAdapters;i++) {
                IP_ADAPTER_INDEX_MAP *map=&ifs->Adapter[i];
                if (map->Index!=p->Index) continue;
                if (!p->DhcpEnabled) { result=0; break; }
                /* Przy zmianie sieci Win98 próbuje odnawiać dzierżawę u starego serwera. */
                if (fresh && release && p->GatewayList.IpAddress.String[0] &&
                    lstrcmpA(p->GatewayList.IpAddress.String,"0.0.0.0"))
                    release(map);
                result=run(map);
                break;
            }
            break;
        }
    }
    FreeLibrary(h);
    return result;
}

DWORD renew(int fresh)
{
    return adapter_info(NULL,fresh);
}

DWORD ip_info(char text[128])
{
    text[0]=0;
    return adapter_info(text,0);
}
