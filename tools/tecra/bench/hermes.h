/*
 * Interfejs układu Hermes widziany z hosta: okno 64 bajtów portów I/O, rejestry 16-bitowe.
 * Opis własny na podstawie źródeł wymienionych w docs/01-sprzet.md. Tylko nazwy i numery
 * potrzebne programom testowym. Poleceń programowania pamięci karty celowo tu nie ma: zapis do
 * RAM karty ma tylko fwram.c, a zapisu do flash nie robimy wcale (CLAUDE.md).
 */
#ifndef HERMES_H
#define HERMES_H

/* Polecenie: argumenty P0-P2, potem kod do CMD; bit BUSY znika, gdy karta je przyjęła.
 * Zakończenie: zdarzenie EV_CMD, wynik w STATUS, odpowiedź w RESP0-2. */
#define HR_CMD        0x00
#define HR_P0         0x02
#define HR_P1         0x04
#define HR_P2         0x06
#define HR_STATUS     0x08
#define HR_RESP0      0x0A
#define HR_RESP1      0x0C
#define HR_RESP2      0x0E
#define HR_INFOFID    0x10      /* numer bufora z informacją (EV_INFO) */
#define HR_SELECT0    0x18      /* okno danych 0: numer bufora albo rekordu */
#define HR_OFFSET0    0x1C      /* przesunięcie; odczyt: BUSY / ERR */
#define HR_RXFID      0x20
#define HR_ALLOCFID   0x22
#define HR_TXFID      0x24
#define HR_SW0        0x28      /* rejestr do dowolnego użytku hosta */
#define HR_EVSTAT     0x30
#define HR_INTEN      0x32
#define HR_EVACK      0x34
#define HR_DATA0      0x36

#define HC_BUSY       0x8000
#define HO_BUSY       0x8000
#define HO_ERR        0x4000
#define HS_RESULT     0x7F00    /* STATUS: kod błędu, 0 = powodzenie */

#define HCMD_INIT     0x0000
#define HCMD_ENABLE   0x0001
#define HCMD_DISABLE  0x0002
#define HCMD_ACCESS   0x0021    /* P0 = numer rekordu: rekord -> bufor okna danych */

#define HCMD_ALLOC    0x000A    /* P0 = rozmiar; numer bufora w ALLOCFID przy EV_ALLOC */
#define HCMD_TX       0x000B    /* P0 = bufor; zostaje u hosta, koniec = EV_TX / EV_TXEXC */
#define HCMD_RECLAIM  0x0100    /* z TX: karta kopiuje ramkę do siebie i od razu oddaje bufor
                                 * przez EV_ALLOC; TXFID to wtedy numer jej kopii */
#define HCMD_WRITE    0x0100    /* z ACCESS: bufor okna danych -> rekord (tylko RAM karty) */
#define HCMD_MONITOR  0x0B38    /* tryb testowy: odbiór wszystkich ramek kanału; w nim nie nadawać */
#define HCMD_MONSTOP  0x0F38    /* koniec trybu testowego */

/* Rekordy konfiguracji (znikają po INIT) i informacyjne */
#define HRID_PORTTYPE 0xFC00    /* 3 = bez punktu dostępu i bez własnych beaconów */
#define HRID_OWNMAC   0xFC01
#define HRID_OWNCHAN  0xFC03
#define HRID_WEPON    0xFC20    /* szyfrowanie WEP w karcie: 0 / 1 */
#define HRID_WEPKEYS  0xFCB0    /* 4 klucze: długość (słowo) i 14 bajtów każdy */
#define HRID_WDSADDR  0xFC08    /* 6 bajtów: adres partnera WDS */
#define HRID_TXRATE   0xFC84    /* 1 = stałe 1 Mb/s, 3 = automatycznie (domyślnie) */
#define HRID_PROMISC  0xFC85
#define HRID_CURBSSID 0xFD42    /* BSSID, którego używa firmware */
#define HRID_CHANNELS 0xFD10    /* maska kanałów dozwolonych, bit 0 = kanał 1 */

/* Odebrana ramka w buforze: 14 bajtów opisu, nagłówek 802.11 (4 adresy), długość danych,
 * nagłówek 802.3, dane. */
#define HRX_STATUS    0x00
#define HRX_HDR       0x0E
#define HRX_LEN       0x2C
#define HRX_DATA      0x3C
#define HRXS_BADCRC   0x0001
#define HRXS_UNDECR   0x0002    /* karta próbowała odszyfrować WEP i się nie udało */

/* Ramka do nadania ma ten sam układ; słowo sterujące pod 0x0C. */
#define HTX_CTRL      0x0C
#define HTXC_OK       0x0002    /* zdarzenie po udanym nadaniu (przyszło potwierdzenie) */
#define HTXC_EXC      0x0004    /* zdarzenie po nieudanym */
#define HTXC_NOCRYPT  0x0080    /* flaga z układów Prism; na tej karcie nie działa */
#define HTXC_80211    0x0008    /* nagłówek 802.11 podaje host */

#define HEV_RX        0x0001
#define HEV_TX        0x0002
#define HEV_TXEXC     0x0004
#define HEV_ALLOC     0x0008
#define HEV_CMD       0x0010
#define HEV_INFO      0x0080

#endif
