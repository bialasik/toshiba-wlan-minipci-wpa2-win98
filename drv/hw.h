#ifndef HW_H
#define HW_H
#ifdef _WIN32
#include "ndis98.h"
#else
#include <string.h>
typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned int UINT;
#endif
#include "hwpaapi.h"
#include "../lib/wpa2.h"
#ifdef _WIN32
void *memcpy(void *, const void *, __SIZE_TYPE__);
void *memset(void *, int, __SIZE_TYPE__);
int memcmp(const void *, const void *, __SIZE_TYPE__);

#endif

/* Jedna wbudowana karta. Tylko miniport serializowany dotyka portów i stanu WLAN. */
extern HWPA_STATUS st;
extern HWPA_LIST nets;
extern WORD channels;
int card_start(WORD base);
int card_reset(void);
int tune(int ch, const BYTE *ap);
int transmit(WORD fc, const BYTE *da, const BYTE *body, int n);
void drain(void);
int card_isr(void);
void card_inquire(void);
void card_mask(void);
void card_unmask(int allowed);
void receive(const BYTE *desc, BYTE *body, int n);
void ethernet(BYTE *frame, int n);
int send_eth(const BYTE *frame, int n);
void tick(UINT ms, UINT request, const HWPA_CONNECT *join);
void trace(const char *msg);
void wlan_remember(const HWPA_CONNECT *c);
extern UINT rx_mode;
#endif
