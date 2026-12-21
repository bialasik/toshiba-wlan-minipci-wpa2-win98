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
int remember_network(const char *ssid,int n,const BYTE *pmk);
int connect_index(UINT i,const char *pass,const BYTE *pmk);
void describe(char *text);
void row(char *text,UINT i);
DWORD renew(int fresh);
DWORD ip_info(char text[128]);
extern DWORD wifi_state, wifi_problem, wifi_steps;
int wifi_powered(void);
DWORD wifi_power(int on);
#endif
