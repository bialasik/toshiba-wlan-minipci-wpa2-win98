#include "client.h"

enum { SCAN=101, LIST, PASS, JOIN, LEAVE, STATE, INFO, DHCP, POWER };
static HWND win;
static UINT scans, old_count=~0u;
static int joining, test_ticks, renewing, switching, powered;
static UINT last_state;

static HWND item(int id) { return GetDlgItem(win,id); }

static void control(int id,const char *type,const char *label,DWORD style,int x,int y,int w,int h)
{
    HWND c=CreateWindowA(type,label,WS_CHILD|WS_VISIBLE|style,x,y,w,h,win,(HMENU)id,NULL,NULL);
    SendMessageA(c,WM_SETFONT,(WPARAM)GetStockObject(DEFAULT_GUI_FONT),TRUE);
}

static DWORD WINAPI dhcp(void *arg)
{
    DWORD result=renew(1);
    PostMessageA((HWND)arg,WM_APP,result,0);
    return 0;
}

/* Włączanie trwa kilka sekund (CFGMGR32 ładuje sterownik i firmware), więc w osobnym wątku. */
static DWORD WINAPI power_thread(void *arg)
{
    PostMessageA(win,WM_APP+1,wifi_power(arg!=NULL),0);
    return 0;
}

static void switch_power(int on)
{
    DWORD tid;
    HANDLE thread;
    if (switching) return;
    SetWindowTextA(item(STATE),on ? "Włączanie karty Wi-Fi (pierwsze po starcie Windows trwa do 30 s)..." : "Wyłączanie karty Wi-Fi...");
    SetWindowTextA(item(INFO),"");
    SetWindowTextA(item(DHCP),"");
    switching=1;
    EnableWindow(item(POWER),FALSE);
    thread=CreateThread(NULL,0,power_thread,on ? (void*)1 : NULL,0,&tid);
    if (thread) CloseHandle(thread);
    else PostMessageA(win,WM_APP+1,GetLastError(),0);
}

static void refresh(void)
{
    char line[512];
    int ok=0;
    if (!switching) {
        powered=wifi_powered();
        ok=powered>0 && request(HWPA_IOC_STATUS) && request(HWPA_IOC_LIST);
        SetWindowTextA(item(POWER),powered>0 ? "Wyłącz &Wi-Fi" : "Włącz &Wi-Fi");
        EnableWindow(item(POWER),powered>=0 && !renewing);
    }
    if (switching) ;
    else if (!ok) {
        if (powered==0) lstrcpyA(line,"Karta Wi-Fi jest wyłączona. Kliknij „Włącz Wi-Fi”.");
        else if (powered<0) lstrcpyA(line,"Windows nie widzi karty Wi-Fi (CFGMGR32).");
        else wsprintfA(line,"Brak dostępu do HWPA.SYS (błąd %lu).",error);
        SetWindowTextA(item(STATE),line);
        SetWindowTextA(item(INFO),"");
        if (old_count) SendMessageA(item(LIST),LB_RESETCONTENT,0,0);
        old_count=0;
        last_state=~0u;
    } else {
        describe(line);
        SetWindowTextA(item(STATE),line);
        wsprintfA(line,"Firmware %u.%02u    Nadano %u    Odebrano %u    Błędy TX / RX  %u / %u",
            status.fw_version>>8,status.fw_version&255,status.tx_ok,status.rx_ok,
            status.tx_err+status.tx_drop,status.rx_err+status.rx_mic+status.rx_replay);
        SetWindowTextA(item(INFO),line);
        if (list.scanning || old_count!=list.count || list.scan_ms<scans) {
            SendMessageA(item(LIST),LB_RESETCONTENT,0,0);
            for (UINT i=0;i<list.count;i++) {
                row(line,i);
                SendMessageA(item(LIST),LB_ADDSTRING,0,(LPARAM)line);
            }
            old_count=list.count;
        }
        scans=list.scan_ms;
        if (status.state!=last_state) {
            last_state=status.state;
            if (last_state==HWPA_ST_RUN && !renewing && !joining && !ip_info(line))
                SetWindowTextA(item(DHCP),line);
            else SetWindowTextA(item(DHCP),"");
        }
        if (joining && status.state==HWPA_ST_RUN) {
            joining=0;
            SetWindowTextA(item(DHCP),"Odnawianie adresu IP...");
            DWORD tid;
            HANDLE thread=CreateThread(NULL,0,dhcp,win,0,&tid);
            renewing=thread!=NULL;
            if (thread) CloseHandle(thread);
            else {
                wsprintfA(line,"Błąd uruchamiania DHCP (%lu).",GetLastError());
                SetWindowTextA(item(DHCP),line);
            }
        } else if (status.state<=HWPA_ST_IDLE) joining=0;
    }
    int idx=SendMessageA(item(LIST),LB_GETCURSEL,0,0);
    int sec=ok && (UINT)idx<list.count ? list.bss[idx].security : -1;
    int idle=!renewing && ok && status.state==HWPA_ST_IDLE;
    EnableWindow(item(SCAN),idle);
    EnableWindow(item(LEAVE),!renewing && ok && status.state>HWPA_ST_IDLE);
    EnableWindow(item(JOIN),idle && (sec==HWPA_SEC_WPA2 || sec==HWPA_SEC_OPEN));
    EnableWindow(item(PASS),idle && sec==HWPA_SEC_WPA2);
}

static LRESULT CALLBACK proc(HWND h,UINT msg,WPARAM wp,LPARAM lp)
{
    char line[256];
    switch (msg) {
    case WM_CREATE:
        win=h;
        control(0,"STATIC","Dostępne sieci   (* nieobsługiwane)",0,12,15,280,18);
        control(POWER,"BUTTON","Włącz &Wi-Fi",WS_TABSTOP,298,8,127,26);
        control(SCAN,"BUTTON","&Szukaj sieci",WS_TABSTOP,430,8,127,26);
        control(LIST,"LISTBOX","",WS_TABSTOP|LBS_NOTIFY|WS_BORDER|WS_VSCROLL|LBS_NOINTEGRALHEIGHT,12,42,545,157);
        control(0,"STATIC","&Hasło WPA2",0,12,216,76,18);
        control(PASS,"EDIT","",WS_TABSTOP|WS_BORDER|ES_PASSWORD|ES_AUTOHSCROLL,92,212,223,23);
        SendMessageA(item(PASS),EM_SETLIMITTEXT,64,0);
        control(JOIN,"BUTTON","&Połącz",WS_TABSTOP|BS_DEFPUSHBUTTON,325,210,110,26);
        control(LEAVE,"BUTTON","&Rozłącz",WS_TABSTOP,447,210,110,26);
        control(STATE,"STATIC","",SS_NOPREFIX,12,251,545,38);
        control(INFO,"STATIC","",0,12,293,545,20);
        control(DHCP,"STATIC","",0,12,317,545,20);
        refresh();
        SetTimer(h,1,1000,NULL);
        return 0;
    case WM_TIMER:
        refresh();
        if (test_ticks && !--test_ticks) {
            int ok=!error && status.state==HWPA_ST_RUN && list.count &&
                GetWindowTextLengthA(item(STATE))>0 && GetWindowTextLengthA(item(DHCP))>0 &&
                SendMessageA(item(LIST),LB_GETCOUNT,0,0)==(LRESULT)list.count &&
                IsWindowEnabled(item(LEAVE)) && !IsWindowEnabled(item(SCAN));
            DestroyWindow(h);
            ExitProcess(ok ? 0 : 7);
        }
        return 0;
    case WM_APP+1:
        switching=0;
        old_count=~0u;
        last_state=~0u;
        refresh();
        if (wp) {
            wsprintfA(line,"Nie udało się przełączyć karty Wi-Fi (błąd %lx).",(DWORD)wp);
            MessageBoxA(h,line,"Wi-Fi",MB_ICONWARNING);
        }
        return 0;
    case WM_APP:
        renewing=0;
        if (status.state!=HWPA_ST_RUN) return 0;
        if (wp) wsprintfA(line,"DHCP (błąd %u). Sprawdź adres Wi-Fi w WINIPCFG.",(UINT)wp);
        else if (ip_info(line)) lstrcpyA(line,"Konfiguracja IP zakończona.");
        SetWindowTextA(item(DHCP),line);
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp)==LIST && HIWORD(wp)==LBN_SELCHANGE) {
            SetWindowTextA(item(PASS),"");
            refresh();
            return 0;
        }
        if (HIWORD(wp)!=BN_CLICKED) break;
        if (LOWORD(wp)==POWER) {
            switch_power(powered<=0);
            return 0;
        }
        if (LOWORD(wp)==JOIN) {
            char pass[65];
            GetWindowTextA(item(PASS),pass,sizeof pass);
            SetWindowTextA(item(PASS),"");
            joining=connect_index(SendMessageA(item(LIST),LB_GETCURSEL,0,0),pass,NULL);
            SecureZeroMemory(pass,sizeof pass);
            if (joining) { EnableWindow(item(JOIN),FALSE); return 0; }
        } else if (LOWORD(wp)==SCAN || LOWORD(wp)==LEAVE) {
            SetWindowTextA(item(DHCP),"");
            SetWindowTextA(item(PASS),"");
            old_count=~0u;
            joining=0;
            if (request(LOWORD(wp)==SCAN ? HWPA_IOC_SCAN : HWPA_IOC_DISCONNECT)) return 0;
        } else break;
        wsprintfA(line,"Błąd %lu. Dla WPA2 wpisz hasło o długości od 8 do 63 bajtów.",error);
        MessageBoxA(h,line,"Wi-Fi",MB_ICONWARNING);
        return 0;
    case WM_CLOSE:
        if (switching) return 0;          /* poczekaj na koniec włączania */
        ShowWindow(h,SW_HIDE);
        if (!test_ticks && wifi_powered()>0) wifi_power(0);
        DestroyWindow(h);
        return 0;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcA(h,msg,wp,lp);
}

void WinMainCRTStartup(void)
{
    WNDCLASSA wc={0};
    MSG m;
    const char *args=GetCommandLineA();
    while (*args && *args!=' ') args++;
    while (*args==' ') args++;
    if (!lstrcmpA(args,"/test")) test_ticks=4;
    wc.lpfnWndProc=proc;
    wc.hInstance=GetModuleHandleA(NULL);
    wc.hCursor=LoadCursor(NULL,IDC_ARROW);
    wc.hbrBackground=(HBRUSH)(COLOR_BTNFACE+1);
    wc.lpszClassName="HwpaWifi";
    if (!RegisterClassA(&wc) || !CreateWindowA(wc.lpszClassName,"Wi-Fi  -  Toshiba Tecra",
        WS_VISIBLE|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX,CW_USEDEFAULT,CW_USEDEFAULT,
        580,375,NULL,NULL,wc.hInstance,NULL)) ExitProcess(1);
    while (GetMessageA(&m,NULL,0,0)>0) {
        if (IsDialogMessageA(win,&m)) continue;
        TranslateMessage(&m);
        DispatchMessageA(&m);
    }
    ExitProcess(0);
}
