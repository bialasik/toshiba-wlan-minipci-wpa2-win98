/*
 * Interfejs między sterownikiem HWPA.SYS a programami (WIFI.EXE, HWCTL.EXE).
 *
 * Program otwiera urządzenie CreateFile("\\\\.\\HWPA") i woła DeviceIoControl (METHOD_BUFFERED).
 * Struktury mają stały układ (pola 32-bitowe tam, gdzie to możliwe). Wersja w HWPA_STATUS.version
 * rośnie przy każdej niezgodnej zmianie.
 *
 * Hasła sterownik nie widzi: program sam liczy PMK (PBKDF2-SHA1, 4096 iteracji, sól = nazwa
 * sieci) i przekazuje 32 bajty.
 * SNonce pochodzi z CryptoAPI w programie. Każde połączenie wymaga nowej wartości.
 */
#ifndef HWPAAPI_H
#define HWPAAPI_H

#define HWPA_API_VERSION 2
#define HWPA_DOS_NAME    "\\\\.\\HWPA"

#define HWPA_IOC(n)          (0x9A570000u | ((n) << 2))     /* METHOD_BUFFERED, FILE_ANY_ACCESS */
#define HWPA_IOC_STATUS      HWPA_IOC(1)   /* wyjście: HWPA_STATUS */
#define HWPA_IOC_SCAN        HWPA_IOC(2)   /* bez danych: zacznij szukanie sieci (ok. 3 s) */
#define HWPA_IOC_LIST        HWPA_IOC(3)   /* wyjście: HWPA_LIST (wynik ostatniego szukania) */
#define HWPA_IOC_CONNECT     HWPA_IOC(4)   /* wejście: HWPA_CONNECT */
#define HWPA_IOC_DISCONNECT  HWPA_IOC(5)   /* bez danych */
#define HWPA_IOC_LOG         HWPA_IOC(6)   /* wejście: DWORD od którego znaku; wyjście: DWORD następny,
                                              potem tekst dziennika (bez zera na końcu) */

/* Stan połączenia */
#define HWPA_ST_NOFW       0   /* brak firmware w RAM karty (plik obrazu nie wczytany) */
#define HWPA_ST_IDLE       1   /* rozłączony */
#define HWPA_ST_SCAN       2   /* szuka sieci */
#define HWPA_ST_AUTH       3   /* uwierzytelnianie (open system) */
#define HWPA_ST_ASSOC      4   /* asocjacja */
#define HWPA_ST_KEYS       5   /* uzgadnianie kluczy WPA2 (4-way handshake) */
#define HWPA_ST_RUN        6   /* połączony */
#define HWPA_ST_WAIT       7   /* czeka na ponowną próbę połączenia */

/* Zabezpieczenie sieci */
#define HWPA_SEC_OPEN      0   /* otwarta */
#define HWPA_SEC_WEP       1   /* WEP (nieobsługiwane) */
#define HWPA_SEC_WPA       2   /* tylko WPA1 (nieobsługiwane) */
#define HWPA_SEC_WPA2      3   /* WPA2-PSK, AES-CCMP (obsługiwane) */
#define HWPA_SEC_WPA2_TKIP 4   /* WPA2 z kluczem grupowym TKIP (tryb mieszany; nieobsługiwane) */
#define HWPA_SEC_OTHER     5   /* WPA2-Enterprise, WPA3 i inne (nieobsługiwane) */

/* Powód ostatniego rozłączenia albo nieudanej próby (HWPA_STATUS.reason) */
#define HWPA_R_NONE        0
#define HWPA_R_USER        1   /* rozłączenie na życzenie */
#define HWPA_R_NOTFOUND    2   /* sieci nie ma w zasięgu */
#define HWPA_R_AUTH        3   /* brak odpowiedzi na uwierzytelnienie */
#define HWPA_R_ASSOC       4   /* brak odpowiedzi na asocjację */
#define HWPA_R_REFUSED     5   /* punkt dostępu odmówił (kod w reason_code) */
#define HWPA_R_KEYS        6   /* uzgodnienie kluczy nieudane (najczęściej złe hasło) */
#define HWPA_R_DEAUTH      7   /* punkt dostępu rozłączył (kod w reason_code) */
#define HWPA_R_LOST        8   /* zanik sygnału (brak beaconów) */
#define HWPA_R_UNSUPP      9   /* zabezpieczenie nieobsługiwane */
#define HWPA_R_CARD        10  /* błąd karty */

#pragma pack(push, 4)

typedef struct {
    unsigned char bssid[6];
    unsigned char channel;
    unsigned char ssid_len;
    char ssid[32];
    signed char signal;             /* dBm */
    signed char noise;              /* dBm */
    unsigned char security;         /* HWPA_SEC_* */
    unsigned char max_rate;         /* najwyższa prędkość 802.11b w 500 kb/s (np. 22 = 11 Mb/s) */
    unsigned short capab;           /* pole capability z beaconu */
    unsigned short beacons;         /* ile beaconów i odpowiedzi odebrano w czasie szukania */
    unsigned int age_ms;            /* ile ms temu ostatni raz słyszana */
} HWPA_BSS;                         /* 52 B */

#define HWPA_MAX_BSS 32

typedef struct {
    unsigned int count;
    unsigned int scanning;          /* 1: szukanie trwa, lista jeszcze się zmieni */
    unsigned int scan_ms;           /* ile ms temu skończyło się ostatnie szukanie */
    HWPA_BSS bss[HWPA_MAX_BSS];
} HWPA_LIST;

typedef struct {
    unsigned int version;           /* HWPA_API_VERSION */
    unsigned int size;              /* sizeof(HWPA_STATUS) */
    unsigned int state;             /* HWPA_ST_* */
    unsigned int reason;            /* HWPA_R_* ostatniego rozłączenia albo nieudanej próby */
    unsigned int reason_code;       /* kod 802.11 (status albo powód) z ramki punktu dostępu */
    unsigned int fw_version;        /* major << 8 | minor; 0 = brak */
    unsigned int fw_error;          /* 0 = firmware załadowany; inaczej kod z dziennika */
    unsigned char mac[6];           /* adres karty */
    unsigned char bssid[6];
    unsigned char ssid_len;
    unsigned char channel;
    signed char signal;             /* dBm, ostatnia ramka od punktu dostępu */
    signed char noise;              /* dBm */
    unsigned char security;         /* HWPA_SEC_* */
    unsigned char pad0[3];
    char ssid[32];
    unsigned int rx_rate;           /* prędkość ostatniej odebranej ramki danych, 100 kb/s */
    unsigned int aid;
    unsigned int connected_s;       /* od ilu sekund połączony */
    unsigned int tx_ok, tx_err, tx_drop;
    unsigned int rx_ok, rx_err, rx_mic, rx_replay;
    unsigned int beacons, rekeys, joins;
    unsigned int autoconnect;       /* 1: sterownik sam łączy się z zapamiętaną siecią */
} HWPA_STATUS;

#define HWPA_CF_BSSID  1            /* łączyć tylko z tym punktem dostępu (pole bssid) */
#define HWPA_CF_OPEN   2            /* sieć otwarta: pmk ignorowane */

typedef struct {
    unsigned int flags;             /* HWPA_CF_* */
    unsigned char bssid[6];
    unsigned char ssid_len;
    unsigned char pad;
    char ssid[32];
    unsigned char pmk[32], snonce[32];
} HWPA_CONNECT;

#pragma pack(pop)

#endif
