# Sprzęt: wbudowana karta Wi-Fi Tecry 8200

## Co pokazał rejestr Windows 98 (20.12.2026)

Eksport `HKLM\Enum` i klas `Net`, `PCMCIA` przez `regedit /e` (kopie w `work/results/hw/`).

| Element | Dane | Pewność |
| --- | --- | --- |
| Karta | PC Card „TOSHIBA-Wireless LAN Card”, `PCMCIA\TOSHIBA-WIRELESS_LAN_CARD-E5D7` i `...-0156-0002` | pewne |
| Producent układu | manfid `0x0156` = Lucent/Agere; para `0156:0002` to karty rodziny Hermes (WaveLAN/IEEE, ORiNOCO) | prawdopodobne (zgodne z tablicami sterowników open source) |
| Sterownik | pierwotnie brak (`ConfigFlags` 0x40); od 20.12.2026 zainstalowany sterownik Toshiby, patrz niżej | pewne |
| Zasoby z CIS (`LogConfig`) | dwie konfiguracje, każda z oknem 64 portów I/O i przerwaniem | pewne co do obecności; rozkład pól do odczytania |
| Gniazdo | mostek CardBus TI PCI-1410 `104C:AC50` rev 01, subsystem `12A3:AB01` (12A3 = Lucent), sterownik `cbss.vxd` sekcja `TI12xxCB` | pewne |
| Położenie | za mostkiem PCI `8086:2448` (ICH2-M, urządzenie 1E) | pewne |
| Zewnętrzne gniazda | dwa kontrolery Toshiba ToPIC `1179:0617` rev 31 | pewne |
| Sieć przewodowa | Intel PRO/100 VE `8086:2449`, sterownik `e100bnt5.sys` (NDIS 5) | pewne |
| ACPI `*TOS6200` | nieznane urządzenie bez sterownika; może mieć związek z klawiszami Fn i przełącznikiem radia | do sprawdzenia |

Wniosek: moduł Wi-Fi to prawdopodobnie płytka Lucenta z mostkiem PCI-1410 i kartą Hermes
w środku. Dla systemu jest to zwykła karta PC Card w trzecim gnieździe. Sterownik pisze się
więc jak dla karty PCMCIA (zasoby I/O i IRQ od Card Services), a nie jak dla urządzenia PCI.

## Sterownik producenta (zainstalowany 20.12.2026)

- Pakiet Toshiby `z460wlanm.exe` 1.03 dla Windows 98SE/Me (Tecra 8200, Satellite Pro 4600),
  sterownik `WLTOS48.SYS` 6.32.1.10 z 22.01.2001, miniport NDIS 3.10. INF wymienia dokładnie
  `PCMCIA\TOSHIBA-WIRELESS_LAN_CARD-E5D7` jako „Toshiba Wireless LAN Mini PCI Card”.
- Instalacja przez INF (bez `install.exe`): pliki w `C:\WIFITEST\WLAN98` i
  `C:\WINDOWS\OPTIONS\CABS`, INF w `C:\WINDOWS\INF`, `ConfigFlags` = 0x20, restart.
- Wynik (pewne): `Problem` 0, I/O 0xD000-0xD03F, IRQ 11, MAC odczytany z karty (pula Agere
  `00:02:2D`), podpięty TCP/IP. Bez skojarzenia z siecią karta dostała adres 169.254.x.x.
  Łączenia z siecią jeszcze nie sprawdzono.
- Szyfrowanie: w pakiecie nie ma śladu WPA (prawdopodobne: tylko WEP).
- Kopia rejestru sprzed instalacji: `C:\WIFITEST\BAK` i `work/results/hw/backup-przed-wlan/`.

## Rodzina Hermes: co wiadomo ze źródeł publicznych

- Wersja układu: Hermes-I, firmware station 6.14, primary 4.04 (pewne, `04-testy-hermes.md`).
  Zgadza się to ze źródłami: sterownik `orinoco` (Hermes-I) ma na liście
  `0156:0002`, a `wlags49` (Hermes-II i II.5) tylko `0156:0003` i `0156:0004`.
- Element RSN w żądaniu asocjacji: `orinoco` na firmware Agere ustawia tylko zestaw
  uwierzytelniania (RID 0xFCB5, od firmware 9.42), a element WPA buduje firmware. Nie
  znaleziono rekordu, który pozwalałby podać własny element. `wlags49` odrzuca klucze CCMP.

- Interfejs: okno rejestrów I/O (komendy, zdarzenia, bufory ramek przez rejestry offsetu
  i danych), konfiguracja przez rekordy RID. Opisy w publicznych sterownikach open source
  (`orinoco` w Linuksie, sterownik Agere `wlags49` w staging Linuksa) i dokumentacji
  hostap/wlan-ng. Kod GPL tylko czytamy jako opis, nie kopiujemy (`CLAUDE.md`).
- Szyfrowanie sprzętowe: WEP. Sterownik `orinoco` obsługuje WPA-PSK z TKIP na kartach
  Agere dopiero od firmware 9.42 (zalecane 9.48 z `linux-firmware`), ładowanego do karty
  przy starcie. WPA2 i CCMP są tam wymienione jako nieobsługiwane. W wątku z 2008 r. autor
  łatki pisze, że brakuje informacji, jak ustawić CCMP/AES, nawet jeśli firmware je ma.
- W deskryptorze nadawania istnieje flaga „sterownik podaje nagłówek 802.11”
  (`HERMES_TXCTRL_802_11`, 0x0008 w `hermes.h`). To podstawa pomysłu na programowe CCMP
  (`docs/02-plan.md`, droga B). Działanie z bitem Protected nie jest nigdzie opisane:
  do sprawdzenia na sprzęcie.
- Tryb monitora na firmware Agere zależy od wersji. Na części wersji 8.x sterownik Linuksa
  go wyłącza jako wadliwy.

Źródła:
- https://wireless.wiki.kernel.org/en/users/Drivers/orinoco
- https://wiki.debian.org/orinoco
- https://lore.kernel.org/all/20080908183203.GA7090@bougret.hpl.hp.com/T/
- https://lists.openwall.net/linux-kernel/2008/10/02/41
- https://ftp.riken.jp/Linux/kernel/people/marcelo/linux-2.4/drivers/net/wireless/hermes.h

## Pytania otwarte (kolejność sprawdzania)

1. Czy radio jest włączone (przełącznik na obudowie, ewentualnie `*TOS6200`)? Karta ma
   zasilanie i odpowiada sterownikowi (pewne).
2. (rozstrzygnięte) Hermes-I, station 6.14, primary 4.04.
3. Pełny CIS karty (konfiguracje, rejestr COR).
4. Czy firmware przyjmuje ramki z własnym nagłówkiem 802.11 z bitem Protected i oddaje
   zaszyfrowane ramki bez odszyfrowania (droga B)?
5. Czy jest firmware z WPA (≥ 9.42) dla tej karty i na jakich warunkach można go używać?
6. Jaki punkt dostępu do testów i czy pozwala na WPA2 z TKIP (droga A)?
