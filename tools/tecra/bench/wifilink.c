#define COBJMACROS
#include <windows.h>
#include <shlobj.h>
static void linkfile(int save) {
    IShellLinkA *link;
    IPersistFile *file;
    LPITEMIDLIST pidl;
    char path[MAX_PATH], target[MAX_PATH];
    WCHAR wide[MAX_PATH];
    const char *exe="C:\\WIFITEST\\WIFI.EXE";
    if(GetFileAttributesA(exe)==INVALID_FILE_ATTRIBUTES) ExitProcess(2);
    if(FAILED(SHGetSpecialFolderLocation(NULL,CSIDL_DESKTOPDIRECTORY,&pidl)) ||
       !SHGetPathFromIDListA(pidl,path) || lstrlenA(path)>MAX_PATH-14) ExitProcess(3);
    lstrcatA(path,"\\Wi-Fi.lnk");
    if(!MultiByteToWideChar(CP_ACP,0,path,-1,wide,MAX_PATH)) ExitProcess(4);
    if(FAILED(CoCreateInstance(&CLSID_ShellLink,NULL,CLSCTX_INPROC_SERVER,&IID_IShellLinkA,(void**)&link)) ||
       FAILED(IShellLinkA_QueryInterface(link,&IID_IPersistFile,(void**)&file))) ExitProcess(5);
    if(save && GetFileAttributesA(path)==INVALID_FILE_ATTRIBUTES) {
        if(FAILED(IShellLinkA_SetPath(link,exe)) ||
           FAILED(IShellLinkA_SetWorkingDirectory(link,"C:\\WIFITEST")) ||
           FAILED(IShellLinkA_SetDescription(link,"Wi-Fi - Toshiba Tecra")) ||
           FAILED(IPersistFile_Save(file,wide,TRUE))) ExitProcess(6);
        SHChangeNotify(SHCNE_CREATE,SHCNF_PATHA,path,NULL);
    } else {
        if(FAILED(IPersistFile_Load(file,wide,STGM_READ)) ||
           IShellLinkA_GetPath(link,target,MAX_PATH,NULL,0)!=S_OK ||
           lstrcmpiA(target,exe)) ExitProcess(7);
    }
    IPersistFile_Release(file);
    IShellLinkA_Release(link);
}
void WinMainCRTStartup(void) {
    if(FAILED(CoInitialize(NULL))) ExitProcess(1);
    linkfile(1);
    linkfile(0);
    CoUninitialize();
    ExitProcess(0);
}
