#include "client.h"
#include "bench.h"

static void finish(int code)
{
    if (code) out("error=%lu exit=%d\r\n",error,code);
    bench_close();
    ExitProcess(code);
}

static void show(void)
{
    char line[512];
    describe(line);
    out("%s\r\nstate=%u reason=%u code=%u fw=%u.%02u fw_error=%u tx=%u err=%u drop=%u rx=%u err=%u mic=%u replay=%u beacons=%u\r\n",
        line,status.state,status.reason,status.reason_code,status.fw_version>>8,status.fw_version&255,
        status.fw_error,status.tx_ok,status.tx_err,status.tx_drop,status.rx_ok,status.rx_err,status.rx_mic,
        status.rx_replay,status.beacons);
}

void WinMainCRTStartup(void)
{
    char *args=bench_args(), *file=next_arg(&args), *op=next_arg(&args);
    char line[512];
    if (!file || !op || bench_open(file)) ExitProcess(2);
    if (!lstrcmpA(op,"on") || !lstrcmpA(op,"off") || !lstrcmpA(op,"power")) {
        DWORD t=GetTickCount(), rc=*op=='p' ? 0 : wifi_power(op[1]=='n');
        int pw=wifi_powered();
        out("power=%d rc=%lx ms=%lu state=%08lx problem=%lu steps=%lu\r\n",pw,rc,
            GetTickCount()-t,wifi_state,wifi_problem,wifi_steps);
        error=rc;
        finish(rc ? 5 : 0);
    }
    if (!request(HWPA_IOC_STATUS)) finish(3);
    if (!lstrcmpA(op,"status")) show();
    else if (!lstrcmpA(op,"ip") || !lstrcmpA(op,"renew") || !lstrcmpA(op,"rebind")) {
        if (*op=='r') {
            if (status.state!=HWPA_ST_RUN) finish(4);
            error=renew(!lstrcmpA(op,"rebind"));
            if (error) finish(6);
        }
        error=ip_info(line);
        if (error) finish(6);
        out("%s\r\n",line);
    } else if (!lstrcmpA(op,"log")) {
        HANDLE h=CreateFileA(HWPA_DOS_NAME,GENERIC_READ|GENERIC_WRITE,3,NULL,OPEN_EXISTING,0,NULL);
        DWORD pos=0,n;
        struct { DWORD next; char text[400]; } part;
        do {
            if (!DeviceIoControl(h,HWPA_IOC_LOG,&pos,4,&part,sizeof part-1,&n,NULL) || n<4) {
                error=GetLastError(); finish(3);
            }
            pos=part.next; part.text[n-4]=0; out("%s",part.text);
        } while (n==sizeof part-1);
        CloseHandle(h);
    } else if (!lstrcmpA(op,"list") || !lstrcmpA(op,"scan")) {
        if (*op=='s') {
            if (!request(HWPA_IOC_SCAN)) finish(3);
            Sleep(200);
        }
        for (int t=0;;t++) {
            if (!request(HWPA_IOC_LIST)) finish(3);
            if (*op=='l' || !list.scanning) break;
            if (t>=80) finish(5);
            Sleep(100);
        }
        out("count=%u scanning=%u\r\n",list.count,list.scanning);
        for (UINT i=0;i<list.count;i++) { row(line,i); out("%s\r\n",line); }
        if (!request(HWPA_IOC_STATUS)) finish(3);
        show();
        if (status.reason==HWPA_R_CARD || !status.state) finish(4);
    } else if (!lstrcmpA(op,"disconnect")) {
        if (!request(HWPA_IOC_DISCONNECT)) finish(3);
    } else if (!lstrcmpA(op,"connect") || !lstrcmpA(op,"pmk") || !lstrcmpA(op,"pmk-once")) {
        char *id=next_arg(&args),*path=next_arg(&args),secret[68]={0};
        UINT i=0;
        if (!id || !request(HWPA_IOC_LIST)) finish(2);
        while (*id) {
            if (*id<'0' || *id>'9' || i>32) finish(2);
            i=i*10+*id++-'0';
        }
        if (!i || i>list.count) finish(2);
        if (path) {
            HANDLE f=CreateFileA(path,GENERIC_READ,0,NULL,OPEN_EXISTING,0,NULL);
            DWORD n;
            if (f==INVALID_HANDLE_VALUE || !ReadFile(f,secret,sizeof secret,&n,NULL) ||
                n>=sizeof secret || (*op=='p' && n!=32)) finish(2);
            CloseHandle(f);
            if (!lstrcmpA(op,"pmk-once") && !DeleteFileA(path)) {
                error=GetLastError();
                SecureZeroMemory(secret,sizeof secret);
                finish(2);
            }
            if (*op!='p') while (n && (secret[n-1]=='\r'||secret[n-1]=='\n')) secret[--n]=0;
        } else if (*op=='p') finish(2);
        int ok=connect_index(i-1,secret,*op=='p' ? (BYTE*)secret : NULL);
        SecureZeroMemory(secret,sizeof secret);
        if (!ok) finish(3);
        for (int t=0;t<60;t++) {
            Sleep(200);
            if (!request(HWPA_IOC_STATUS)) finish(3);
            if (status.state==HWPA_ST_RUN || status.state<=HWPA_ST_IDLE) break;
        }
        show();
        if (status.state!=HWPA_ST_RUN) finish(4);
        out("DHCP=%lu\r\n",renew(1));
        if (!ip_info(line)) out("%s\r\n",line);
    } else finish(2);
    finish(0);
}
