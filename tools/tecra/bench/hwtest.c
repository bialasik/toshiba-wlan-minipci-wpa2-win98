/* Jednorazowe włączenie miniportu na stanowisku testowym po kopii rejestru.
 * Po CM_Enable przywracamy ustawienia startowe nawet w razie odmowy urządzenia. */
#include "bench.h"
#define DEV "PCMCIA\\TOSHIBA-WIRELESS_LAN_CARD-E5D7\\0"
#define NET "System\\CurrentControlSet\\Services\\Class\\Net\\0006"
typedef DWORD (WINAPI *LOCATE)(DWORD *,const char *,DWORD);
typedef DWORD (WINAPI *ONOFF)(DWORD,DWORD);
typedef DWORD (WINAPI *STATUS)(DWORD *,DWORD *,DWORD,DWORD);

static int matches(HKEY k,const char *name,const char *expected)
{
    char value[128]={0};
    DWORD len=sizeof value-1,type;
    return !RegQueryValueExA(k,name,NULL,&type,(BYTE*)value,&len) &&
           type==REG_SZ && !lstrcmpiA(value,expected);
}

static int put(HKEY k,const char *name,const char *value)
{
    return RegSetValueExA(k,name,0,REG_SZ,(const BYTE*)value,lstrlenA(value)+1);
}

void WinMainCRTStartup(void)
{
    char *args=bench_args(),*dst=next_arg(&args);
    char *mode=next_arg(&args);
    int bridge=mode && !lstrcmpA(mode,"bridge");
    int disable=mode && !lstrcmpA(mode,"off");
    int enable=mode && !lstrcmpA(mode,"on");
    int reload=disable || enable || bridge || (mode && !lstrcmpA(mode,"reload"));
    HMODULE m=LoadLibraryA("CFGMGR32.DLL");
    LOCATE locate=(void*)GetProcAddress(m,"CM_Locate_DevNodeA");
    ONOFF off=(void*)GetProcAddress(m,"CM_Disable_DevNode");
    ONOFF on=(void*)GetProcAddress(m,"CM_Enable_DevNode");
    ONOFF setup=(void*)GetProcAddress(m,"CM_Setup_DevNode");
    STATUS status=(void*)GetProcAddress(m,"CM_Get_DevNode_Status");
    DWORD dn,st=0,pr=0,len=0;
    HKEY k,e;
    if (!dst || bench_open(dst)) ExitProcess(2);
    if (!m || !locate || !off || !on || !status || locate(&dn,DEV,0) ||
        RegOpenKeyA(HKEY_LOCAL_MACHINE,"Enum\\" DEV,&e) || !matches(e,"Driver","Net\\0006") ||
        RegOpenKeyA(HKEY_LOCAL_MACHINE,NET,&k)) ExitProcess(3);
    RegCloseKey(e);
    if (reload) {
        if (!matches(k,"DeviceVxDs","hwpa.sys") || !matches(k,"NTMPDriver","hwpa.sys") ||
            !matches(k,"DevLoader","*ndis,*ntkern,*ndis")) ExitProcess(3);
        RegCloseKey(k);
        DWORD target=dn;
        if (bridge) {
            typedef DWORD (WINAPI *REL)(DWORD *,DWORD,DWORD);
            REL parent=(void*)GetProcAddress(m,"CM_Get_Parent");
            REL sibling=(void*)GetProcAddress(m,"CM_Get_Sibling");
            DWORD pci,other;
            if (!parent || !sibling || parent(&target,dn,0) ||
                locate(&pci,"PCI\\VEN_104C&DEV_AC50&SUBSYS_AB0112A3&REV_01\\60F000",0) ||
                pci!=target || !sibling(&other,dn,0)) ExitProcess(3);
        }
        DWORD rc=enable ? 0 : off(target,0);
        out("off=%lu\r\n",rc);
        if (!rc && !disable) rc=on(target,0);
        Sleep(1500);
        if (locate(&dn,DEV,0) || status(&st,&pr,dn,0)) pr=~0u;
        out("rc=%lu state=%08lx problem=%lu\r\n",rc,st,pr);
        bench_close();
        ExitProcess(rc || (!disable && pr) ? 5 : 0);
    }
    if (mode || !matches(k,"DeviceVxDs","wltos48.sys") ||
        !matches(k,"NTMPDriver","wltos48.sys") ||
        RegQueryValueExA(k,"DevLoader",NULL,NULL,NULL,&len)!=ERROR_FILE_NOT_FOUND)
        ExitProcess(3);
    int err=put(k,"DeviceVxDs","hwpa.sys") || put(k,"NTMPDriver","hwpa.sys") ||
            put(k,"DevLoader","*ndis,*ntkern,*ndis");
    DWORD rc=err ? 1 : off(dn,0);
    if (!rc) rc=on(dn,0);
    DWORD reset=(!rc && setup) ? setup(dn,4) : ~0u;
    out("CM_Setup_DevNode(RESET)=%lu\r\n",reset);
    Sleep(4000);
    int restore=RegDeleteValueA(k,"DevLoader");
    restore|=put(k,"DeviceVxDs","wltos48.sys");
    restore|=put(k,"NTMPDriver","wltos48.sys");
    RegCloseKey(k);
    if (!err && rc) on(dn,0);
    Sleep(1500);
    status(&st,&pr,dn,0);
    out("write=%d enable=%lu restore=%d state=%08lx problem=%lu\r\n",err,rc,restore,st,pr);
    bench_close();
    ExitProcess(restore ? 6 : rc || pr ? 5 : 0);
}
