#ifndef CLIENT_H
#define CLIENT_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "hwpaapi.h"
#include "../lib/wpa2.h"
extern HWPA_LIST list;
extern HWPA_STATUS status;
extern DWORD error;
int request(DWORD code);
int connect_index(UINT i,const char *pass,const BYTE *pmk);
void describe(char *text);
void row(char *text,UINT i);
DWORD renew(int fresh);
DWORD ip_info(char text[128]);
#endif
