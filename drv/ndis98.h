/*
 * Minimalny nagłówek NDIS 5.0 dla miniportu w Windows 98 SE.
 *
 * Napisany od zera z publicznej dokumentacji DDK. Zawiera tylko to, czego używa sterownik.
 * Deklarujemy wyłącznie funkcje, które NDIS.VXD z Tecry naprawdę eksportuje (sprawdzone na kopii
 * pliku z laptopa). Reszta (wskazanie odbioru, koniec nadawania, stan nośnika) idzie przez
 * wskaźniki w bloku miniportu, tak jak robią to makra DDK. Przesunięcia pól bloku
 * sprawdzone na działającym sterowniku karty przewodowej tej samej Tecry (e100bnt5.sys: 0xE8,
 * 0xEC, 0xF4, 0x17C, 0x180, 0x188, 0x18C) i z nagłówkami MinGW.
 *
 * Napisy NDIS (NDIS_STRING) w miniporcie NDIS 5 pod Win98 są w UTF-16, jak w NT.
 */
#ifndef NDIS98_H
#define NDIS98_H

typedef unsigned char UCHAR, BYTE, BOOLEAN;
typedef unsigned short USHORT, WORD, WCHAR;
typedef unsigned int UINT, ULONG, DWORD;
typedef int INT, LONG, NTSTATUS, NDIS_STATUS;
typedef unsigned long long ULONGLONG;
typedef void *PVOID, *NDIS_HANDLE;

#define NTAPI    __attribute__((stdcall))
#define FASTCALL __attribute__((fastcall))
#define TRUE  1
#define FALSE 0
#define NULL  ((void *)0)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } NDIS_STRING;
#define NDIS_STR(s) { sizeof(s) - 2, sizeof(s), (WCHAR *)(s) }    /* s = L"..." */

/* ---------- kody wyniku ---------- */
#define NDIS_STATUS_SUCCESS           0x00000000
#define NDIS_STATUS_PENDING           0x00000103
#define NDIS_STATUS_NOT_RECOGNIZED    0x00010001
#define NDIS_STATUS_NOT_ACCEPTED      0x00010003
#define NDIS_STATUS_MEDIA_CONNECT     0x4001000B
#define NDIS_STATUS_MEDIA_DISCONNECT  0x4001000C
#define NDIS_STATUS_FAILURE           ((int)0xC0000001)
#define NDIS_STATUS_RESOURCES         ((int)0xC000009A)
#define NDIS_STATUS_NOT_SUPPORTED     ((int)0xC00000BB)
#define NDIS_STATUS_ADAPTER_NOT_FOUND ((int)0xC0010006)
#define NDIS_STATUS_MULTICAST_FULL    ((int)0xC0010009)
#define NDIS_STATUS_INVALID_LENGTH    ((int)0xC0010014)
#define NDIS_STATUS_INVALID_DATA      ((int)0xC0010015)
#define NDIS_STATUS_BUFFER_TOO_SHORT  ((int)0xC0010016)
#define NDIS_STATUS_INVALID_OID       ((int)0xC0010017)
#define NDIS_STATUS_UNSUPPORTED_MEDIA ((int)0xC0010019)

#define STATUS_SUCCESS                0x00000000
#define STATUS_UNSUCCESSFUL           ((int)0xC0000001)
#define STATUS_INVALID_PARAMETER      ((int)0xC000000D)
#define STATUS_INVALID_DEVICE_REQUEST ((int)0xC0000010)
#define STATUS_BUFFER_TOO_SMALL       ((int)0xC0000023)
#define STATUS_DEVICE_BUSY            ((int)0x80000011)
#define STATUS_IO_TIMEOUT             ((int)0xC00000B5)

/* ---------- OID ---------- */
#define OID_GEN_SUPPORTED_LIST        0x00010101
#define OID_GEN_HARDWARE_STATUS       0x00010102
#define OID_GEN_MEDIA_SUPPORTED       0x00010103
#define OID_GEN_MEDIA_IN_USE          0x00010104
#define OID_GEN_MAXIMUM_LOOKAHEAD     0x00010105
#define OID_GEN_MAXIMUM_FRAME_SIZE    0x00010106
#define OID_GEN_LINK_SPEED            0x00010107
#define OID_GEN_TRANSMIT_BUFFER_SPACE 0x00010108
#define OID_GEN_RECEIVE_BUFFER_SPACE  0x00010109
#define OID_GEN_TRANSMIT_BLOCK_SIZE   0x0001010A
#define OID_GEN_RECEIVE_BLOCK_SIZE    0x0001010B
#define OID_GEN_VENDOR_ID             0x0001010C
#define OID_GEN_VENDOR_DESCRIPTION    0x0001010D
#define OID_GEN_CURRENT_PACKET_FILTER 0x0001010E
#define OID_GEN_CURRENT_LOOKAHEAD     0x0001010F
#define OID_GEN_DRIVER_VERSION        0x00010110
#define OID_GEN_MAXIMUM_TOTAL_SIZE    0x00010111
#define OID_GEN_PROTOCOL_OPTIONS      0x00010112
#define OID_GEN_MAC_OPTIONS           0x00010113
#define OID_GEN_MEDIA_CONNECT_STATUS  0x00010114
#define OID_GEN_MAXIMUM_SEND_PACKETS  0x00010115
#define OID_GEN_VENDOR_DRIVER_VERSION 0x00010116
#define OID_GEN_XMIT_OK               0x00020101
#define OID_GEN_RCV_OK                0x00020102
#define OID_GEN_XMIT_ERROR            0x00020103
#define OID_GEN_RCV_ERROR             0x00020104
#define OID_GEN_RCV_NO_BUFFER         0x00020105
#define OID_802_3_PERMANENT_ADDRESS   0x01010101
#define OID_802_3_CURRENT_ADDRESS     0x01010102
#define OID_802_3_MULTICAST_LIST      0x01010103
#define OID_802_3_MAXIMUM_LIST_SIZE   0x01010104
#define OID_802_3_RCV_ERROR_ALIGNMENT 0x01020101
#define OID_802_3_XMIT_ONE_COLLISION  0x01020102
#define OID_802_3_XMIT_MORE_COLLISIONS 0x01020103

#define NdisMedium802_3               0
#define NdisHardwareStatusReady       0
#define NdisMediaStateConnected       0
#define NdisMediaStateDisconnected    1
#define NdisInterfacePcMcia           8
#define NdisInterruptLevelSensitive   0
#define NdisInterruptLatched          1

#define NDIS_MAC_OPTION_COPY_LOOKAHEAD_DATA 0x00000001
#define NDIS_MAC_OPTION_RECEIVE_SERIALIZED  0x00000002
#define NDIS_MAC_OPTION_TRANSFERS_NOT_PEND  0x00000004
#define NDIS_MAC_OPTION_NO_LOOPBACK         0x00000008

#define NDIS_PACKET_TYPE_DIRECTED      0x00000001
#define NDIS_PACKET_TYPE_MULTICAST     0x00000002
#define NDIS_PACKET_TYPE_ALL_MULTICAST 0x00000004
#define NDIS_PACKET_TYPE_BROADCAST     0x00000008
#define NDIS_PACKET_TYPE_PROMISCUOUS   0x00000020

/* ---------- zasoby (CM_PARTIAL_RESOURCE_LIST) ---------- */
#define CmResourceTypePort      1
#define CmResourceTypeInterrupt 2
#define CmResourceShareShared   3
#define CM_RESOURCE_INTERRUPT_LATCHED 1

typedef struct {
    UCHAR Type, ShareDisposition;
    USHORT Flags;
    union {
        struct { ULONG StartLow, StartHigh, Length; } Port;
        struct { ULONG Level, Vector, Affinity; } Interrupt;
        ULONG Raw[3];
    } u;
} CM_PARTIAL_RESOURCE_DESCRIPTOR;              /* 16 B */

typedef struct {
    USHORT Version, Revision;
    ULONG Count;
    CM_PARTIAL_RESOURCE_DESCRIPTOR PartialDescriptors[1];
} NDIS_RESOURCE_LIST;

/* ---------- pakiet i bufor ---------- */
typedef struct _NDIS_BUFFER { struct _NDIS_BUFFER *Next; } NDIS_BUFFER;  /* reszta prywatna */

typedef struct _NDIS_PACKET {
    struct {
        UINT PhysicalCount, TotalLength;
        NDIS_BUFFER *Head, *Tail;
        PVOID Pool;
        UINT Count;
        ULONG Flags;
        BOOLEAN ValidCounts;
        UCHAR NdisPacketFlags;
        USHORT NdisPacketOobOffset;           /* 0x1E */
    } Private;
    UCHAR MiniportReserved[8];
    UCHAR WrapperReserved[8];
    UCHAR ProtocolReserved[1];
} NDIS_PACKET;

typedef struct {
    ULONGLONG TimeToSend, TimeReceived;
    UINT HeaderSize, SizeMediaSpecificInfo;
    PVOID MediaSpecificInformation;
    NDIS_STATUS Status;                        /* 0x1C */
} NDIS_PACKET_OOB_DATA;

#define NDIS_OOB(p) ((NDIS_PACKET_OOB_DATA *)((UCHAR *)(p) + (p)->Private.NdisPacketOobOffset))

/* ---------- konfiguracja z rejestru ---------- */
#define NdisParameterInteger   0
#define NdisParameterHexInteger 1
#define NdisParameterString    2

typedef struct {
    int ParameterType;
    union { ULONG IntegerData; NDIS_STRING StringData; } ParameterData;
} NDIS_CONFIGURATION_PARAMETER;

/* ---------- obiekty z miejscem zarezerwowanym na prywatne pola NDIS ---------- */
typedef struct { UCHAR opaque[160]; } NDIS_MINIPORT_TIMER;     /* w NT 0x58 B; z zapasem */
typedef struct { UCHAR opaque[160]; } NDIS_MINIPORT_INTERRUPT; /* w NT 0x50 B */
typedef struct { UCHAR opaque[32]; } NDIS_EVENT;               /* KEVENT: 0x10 B */
typedef struct { UCHAR opaque[16]; } NDIS_SPIN_LOCK;

typedef void (NTAPI *TIMER_FN)(PVOID s1, PVOID ctx, PVOID s2, PVOID s3);

/* ---------- charakterystyka miniportu NDIS 5.0 (0x60 B) ---------- */
typedef struct {
    UCHAR MajorNdisVersion, MinorNdisVersion;
    USHORT Filler;
    UINT Reserved;
    BOOLEAN (NTAPI *CheckForHangHandler)(NDIS_HANDLE ctx);
    void (NTAPI *DisableInterruptHandler)(NDIS_HANDLE ctx);
    void (NTAPI *EnableInterruptHandler)(NDIS_HANDLE ctx);
    void (NTAPI *HaltHandler)(NDIS_HANDLE ctx);
    void (NTAPI *HandleInterruptHandler)(NDIS_HANDLE ctx);
    NDIS_STATUS (NTAPI *InitializeHandler)(NDIS_STATUS *open_err, UINT *medium_index, UINT *media,
                                           UINT media_size, NDIS_HANDLE mh, NDIS_HANDLE wcc);
    void (NTAPI *ISRHandler)(BOOLEAN *recognized, BOOLEAN *queue_dpc, NDIS_HANDLE ctx);
    NDIS_STATUS (NTAPI *QueryInformationHandler)(NDIS_HANDLE ctx, ULONG oid, PVOID buf, ULONG len,
                                                 ULONG *written, ULONG *needed);
    PVOID ReconfigureHandler;
    NDIS_STATUS (NTAPI *ResetHandler)(BOOLEAN *addressing_reset, NDIS_HANDLE ctx);
    NDIS_STATUS (NTAPI *SendHandler)(NDIS_HANDLE ctx, NDIS_PACKET *p, UINT flags);
    NDIS_STATUS (NTAPI *SetInformationHandler)(NDIS_HANDLE ctx, ULONG oid, PVOID buf, ULONG len,
                                               ULONG *read, ULONG *needed);
    PVOID TransferDataHandler;
    void (NTAPI *ReturnPacketHandler)(NDIS_HANDLE ctx, NDIS_PACKET *p);
    PVOID SendPacketsHandler;
    PVOID AllocateCompleteHandler;
    PVOID CoCreateVcHandler, CoDeleteVcHandler, CoActivateVcHandler, CoDeactivateVcHandler;
    PVOID CoSendPacketsHandler, CoRequestHandler;
} NDIS50_MINIPORT_CHARACTERISTICS;

/* ---------- wskaźniki w bloku miniportu (MiniportAdapterHandle) ---------- */
#define MB_FN(h, off) (*(PVOID *)((UCHAR *)(h) + (off)))
typedef void (NTAPI *PKT_IND_FN)(NDIS_HANDLE, NDIS_PACKET **, UINT);
typedef void (NTAPI *SEND_CPL_FN)(NDIS_HANDLE, NDIS_PACKET *, NDIS_STATUS);
typedef void (NTAPI *STATUS_FN)(NDIS_HANDLE, NDIS_STATUS, PVOID, UINT);
typedef void (NTAPI *STATUS_CPL_FN)(NDIS_HANDLE);
#define NdisMIndicateReceivePacket(h, pp, n) ((PKT_IND_FN)MB_FN(h, 0xE8))(h, pp, n)
#define NdisMSendComplete(h, p, s)           ((SEND_CPL_FN)MB_FN(h, 0xEC))(h, p, s)
#define NdisMIndicateStatus(h, s, b, n)      ((STATUS_FN)MB_FN(h, 0x17C))(h, s, b, n)
#define NdisMIndicateStatusComplete(h)       ((STATUS_CPL_FN)MB_FN(h, 0x180))(h)

/* ---------- WDM: tyle, ile trzeba do własnego urządzenia (DeviceIoControl) ---------- */
typedef struct _IRP IRP;
typedef NTSTATUS (NTAPI *DRIVER_DISPATCH)(PVOID dev, IRP *irp);
#define IRP_MJ_CREATE          0x00
#define IRP_MJ_CLOSE           0x02
#define IRP_MJ_DEVICE_CONTROL  0x0E
#define IRP_MJ_CLEANUP         0x12
#define IRP_MJ_COUNT           0x1C

/* Pola IRP i IO_STACK_LOCATION po przesunięciach z DDK (x86). */
#define IRP_STATUS(i)      (*(NTSTATUS *)((UCHAR *)(i) + 0x18))
#define IRP_INFO(i)        (*(ULONG *)((UCHAR *)(i) + 0x1C))
#define IRP_SYSBUF(i)      (*(PVOID *)((UCHAR *)(i) + 0x0C))
#define IRP_STACK(i)       (*(UCHAR **)((UCHAR *)(i) + 0x60))
#define IOS_MAJOR(s)       ((s)[0])
#define IOS_OUTLEN(s)      (*(ULONG *)((s) + 4))
#define IOS_INLEN(s)       (*(ULONG *)((s) + 8))
#define IOS_CODE(s)        (*(ULONG *)((s) + 12))

/* ---------- importy ---------- */
#define NDISAPI __attribute__((dllimport)) NTAPI
void NDISAPI NdisInitializeWrapper(NDIS_HANDLE *wh, PVOID drv, PVOID path, PVOID unused);
NDIS_STATUS NDISAPI NdisMRegisterMiniport(NDIS_HANDLE wh, NDIS50_MINIPORT_CHARACTERISTICS *c, UINT len);
void NDISAPI NdisTerminateWrapper(NDIS_HANDLE wh, PVOID unused);
void NDISAPI NdisMSetAttributesEx(NDIS_HANDLE mh, NDIS_HANDLE ctx, UINT hang_secs, ULONG flags,
                                  int iface);
void NDISAPI NdisMQueryAdapterResources(NDIS_STATUS *st, NDIS_HANDLE wcc, NDIS_RESOURCE_LIST *rl,
                                        UINT *size);
NDIS_STATUS NDISAPI NdisMRegisterIoPortRange(PVOID *ports, NDIS_HANDLE mh, UINT first, UINT n);
void NDISAPI NdisMDeregisterIoPortRange(NDIS_HANDLE mh, UINT first, UINT n, PVOID ports);
NDIS_STATUS NDISAPI NdisMRegisterInterrupt(NDIS_MINIPORT_INTERRUPT *i, NDIS_HANDLE mh, UINT vector,
                                           UINT level, BOOLEAN isr, BOOLEAN shared, int mode);
void NDISAPI NdisMDeregisterInterrupt(NDIS_MINIPORT_INTERRUPT *i);
BOOLEAN NDISAPI NdisMSynchronizeWithInterrupt(NDIS_MINIPORT_INTERRUPT *i, PVOID fn, PVOID ctx);
void NDISAPI NdisMInitializeTimer(NDIS_MINIPORT_TIMER *t, NDIS_HANDLE mh, TIMER_FN fn, PVOID ctx);
void NDISAPI NdisSetTimer(NDIS_MINIPORT_TIMER *t, UINT ms);
void NDISAPI NdisMSetPeriodicTimer(NDIS_MINIPORT_TIMER *t, UINT ms);
void NDISAPI NdisMCancelTimer(NDIS_MINIPORT_TIMER *t, BOOLEAN *cancelled);
NDIS_STATUS NDISAPI NdisAllocateMemoryWithTag(PVOID *va, UINT len, ULONG tag);
void NDISAPI NdisFreeMemory(PVOID va, UINT len, UINT flags);
void NDISAPI NdisAllocatePacketPool(NDIS_STATUS *st, NDIS_HANDLE *pool, UINT n, UINT reserved);
void NDISAPI NdisFreePacketPool(NDIS_HANDLE pool);
void NDISAPI NdisAllocatePacket(NDIS_STATUS *st, NDIS_PACKET **p, NDIS_HANDLE pool);
void NDISAPI NdisFreePacket(NDIS_PACKET *p);
void NDISAPI NdisAllocateBufferPool(NDIS_STATUS *st, NDIS_HANDLE *pool, UINT n);
void NDISAPI NdisFreeBufferPool(NDIS_HANDLE pool);
void NDISAPI NdisAllocateBuffer(NDIS_STATUS *st, NDIS_BUFFER **b, NDIS_HANDLE pool, PVOID va, UINT len);
void NDISAPI NdisFreeBuffer(NDIS_BUFFER *b);
void NDISAPI NdisAdjustBufferLength(NDIS_BUFFER *b, UINT len);
void NDISAPI NdisQueryBuffer(NDIS_BUFFER *b, PVOID *va, UINT *len);
void NDISAPI NdisOpenConfiguration(NDIS_STATUS *st, NDIS_HANDLE *cfg, NDIS_HANDLE wcc);
void NDISAPI NdisReadConfiguration(NDIS_STATUS *st, NDIS_CONFIGURATION_PARAMETER **val, NDIS_HANDLE cfg,
                                   NDIS_STRING *key, int type);
void NDISAPI NdisWriteConfiguration(NDIS_STATUS *st, NDIS_HANDLE cfg, NDIS_STRING *key,
                                    NDIS_CONFIGURATION_PARAMETER *val);
void NDISAPI NdisCloseConfiguration(NDIS_HANDLE cfg);
void NDISAPI NdisOpenFile(NDIS_STATUS *st, NDIS_HANDLE *fh, UINT *len, NDIS_STRING *name,
                          ULONG high_lo, ULONG high_hi);
void NDISAPI NdisMapFile(NDIS_STATUS *st, PVOID *va, NDIS_HANDLE fh);
void NDISAPI NdisUnmapFile(NDIS_HANDLE fh);
void NDISAPI NdisCloseFile(NDIS_HANDLE fh);
void NDISAPI NdisInitializeEvent(NDIS_EVENT *e);
void NDISAPI NdisSetEvent(NDIS_EVENT *e);
void NDISAPI NdisResetEvent(NDIS_EVENT *e);
BOOLEAN NDISAPI NdisWaitEvent(NDIS_EVENT *e, UINT ms);
void NDISAPI NdisMSleep(ULONG us);
void NDISAPI NdisGetSystemUpTime(ULONG *ms);
void NDISAPI NdisMRegisterAdapterShutdownHandler(NDIS_HANDLE mh, PVOID ctx, PVOID fn);
void NDISAPI NdisMDeregisterAdapterShutdownHandler(NDIS_HANDLE mh);
NDIS_STATUS NDISAPI NdisMRegisterDevice(NDIS_HANDLE wh, NDIS_STRING *name, NDIS_STRING *link,
                                        DRIVER_DISPATCH *fns, PVOID *dev, NDIS_HANDLE *devh);
NDIS_STATUS NDISAPI NdisMDeregisterDevice(NDIS_HANDLE devh);

/* HAL i jądro (w Win98 dostarcza je NTKERN; e100bnt5.sys importuje tak samo) */
void __attribute__((dllimport)) NTAPI KeStallExecutionProcessor(ULONG us);
void __attribute__((dllimport)) FASTCALL IofCompleteRequest(IRP *irp, char boost);

#endif
