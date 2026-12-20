# Sterownik HWPA.SYS i programy WIFI.EXE / HWCTL.EXE: stan prac i plan

## Przejście z hotspotu do sieci domowej

WPA2 na kanale 8 zadziałało z programu okienkowego. Stary GUI zgłosił błąd utworzenia
wątku DHCP. W poprawionej wersji CreateThread dostaje wskaźnik na DWORD z identyfikatorem
wątku. Po zmianie sieci samo IpRenewAddress zwróciło 121 i pozostał adres hotspotu.
Nowe `HWCTL.EXE IP.TXT rebind` zwolniło starą dzierżawę Wi-Fi i pobrało nową w 6,8 s.
Programy po połączeniu korzystają teraz z tej samej funkcji. Do zweryfikowania przy
kolejnym łączeniu z GUI. Polecenie `renew` jedynie odnawia dzierżawę.

Gdy Ethernet i Wi-Fi należą do tej samej podsieci, Win98 zachował obie trasy do LAN
i obie trasy domyślne z metryką 1 nawet po wyjęciu kabla. Agent wciąż próbował użyć
Ethernetu. Przejściowo pomogła trasa /32 do Maca przez lokalny adres Wi-Fi.
W bieżącej sesji SetIpForwardEntry ustawiło metrykę 10 na trasie domyślnej i trasie
do LAN Ethernetu. Wi-Fi zachowało 1, Ethernet pozostał włączony. GetBestInterface
wskazało kartę Wi-Fi dla routera i internetu. Ping google.pl bez kabla 4/4, średnio
1402 ms. Po usunięciu /32 agent nadal odpowiada przez Wi-Fi. Metryki mogą wrócić
do poprzednich po restarcie. Narzędzie stanowiskowe w `tools/tecra/bench/hwpref.c` jest związane
z adresami z testu. Nie stosować automatycznie do innych sieci. Adres agenta w lokalnym
work/tecra.ini zmieniono na adres Wi-Fi z DHCP. Dla kabla użyć `--agent-ip 192.168.1.82`.

## Wynik testu na Tecrze z Windows 98 SE

**Działa połączenie WPA2-PSK/CCMP przez miniport HWPA.SYS i stos TCP/IP Windows.**
Po restarcie dziennik potwierdził `HWPA build 3`, `firmware name` oraz `IDLE`.
W systemie jest włączony HWPA.SYS z SHA-256 zaczynającym się od 548644082e430bf3.
Windows wczytuje miniport przy starcie, a miniport ładuje 9.48g do RAM.
Nie uruchamiać wtedy FWRAM, HERMT ani CARDRST. Po restarcie połączenie trzeba wybrać ponownie.

- Skan z HWCTL w 2,5 s wykrył 11 AP. Hotspot na kanale 6. Pierwsza próba doszła do
  ASSOC, po czym AP rozłączył kartę (powód 39). Druga, bez resetu ani ponownego
  skanowania, przeszła do RUN. Jeśli to się powtórzy, ponowić połączenie.
- DHCP zwróciło 0. Karta dostała 172.20.10.2/28 z bramą 172.20.10.1.
  Ping bramy 4/4. Windows miał dwie trasy domyślne o metryce 1, więc na czas
  `ping -n 4 google.pl` dodano trasę /32 do 142.250.109.94 przez 172.20.10.1.
  ROUTE PRINT potwierdziło interfejs 172.20.10.2. Wynik 4/4, 58–90 ms, średnio 78 ms.
  Po usunięciu trasy testowej wydruk był identyczny z początkowym.
  Wyniki lokalne w work/recon/HWGW.txt, HWRT2.txt, HWGOOG.txt i HWRT3.txt.
- Po testach RX 5,5 Mb/s, sygnał ok. −41 dBm, szum ok. −100 dBm, błędy MIC i powtórki 0.
  Liczniki zawierały 7 odrzuconych nadań sprzed połączenia i 3 błędy odbioru ze skanu.
- Na Tecrze programy są w C:\WIFITEST. Test `WIFI.EXE /test` na aktywnym połączeniu
  zwrócił 0 po 4 s. Sprawdza listę, stan, tekst IP oraz przyciski Rozłącz i Szukaj.
  Łączenie sprawdzono przez HWCTL z jednorazową kopią PMK. Wpisywanie hasła w GUI,
  dłuższa praca, odnowienie klucza grupowego przez AP, sieci otwarte na sprzęcie
  i instalacja z INF pozostają do sprawdzenia. Instalacja testowa użyła istniejących
  powiązań w Net\0006. Nie ustalono trwałego priorytetu Wi-Fi nad kablem.

## Pierwsze próby na Tecrze (20.12.2026)

- SCANREGW /backup zwrócił 0. Nowa kopia to C:\WINDOWS\SYSBCKUP\RB005.CAB (958911 B).
  Oryginalny klucz Net\0006 jest w work/recon/pre-hwpa.reg. HWOFF.REG na Tecrze
  usuwa DevLoader i HwpaLog, przywraca DeviceVxDs i NTMPDriver na wltos48.sys.
- HWCTL.EXE przed instalacją działa i raportuje błąd 2 (brak urządzenia).
  Pliki w C:\WINDOWS\SYSTEM zostały porównane bajt po bajcie z lokalnymi.
  HWPA.SYS z próby ma początek SHA-256 9b8aa875ce9bd956, obraz RAM f48a4a735d30fdc7.
- `make -C drv build/hwtest.exe` buduje narzędzie do tymczasowej podmiany ustawień
  tylko na tej Tecrze. CM_Disable/Enable i CM_Setup_DevNode(RESET) zwróciły 0.
  HWCTL nadal zwracał kod 3, nie było HwpaLog. Eksport klucza po próbie identyczny
  z kopią. Nie zakładać, że system przeładował sterownik po tej operacji.
- Przed pełnym restartem zmieniono tylko trzy wartości w Net\0006 według HWON.REG.
  Przy pierwszym restarcie wybrany został inny system operacyjny. Uzgodnić restart
  z użytkownikiem, który musi wybrać Windows 98. Agent może wracać ponad 4 minuty.
  Po wejściu do Win98 pierwotny HWPA zgłosił HwpaLog=101, problem 10, port 0xD000.
- Po przeniesieniu bufora zasobów ze stosu do pamięci statycznej i wyrównaniu sekcji PE
  w pliku do RVA (wypełnienie .bss zerami) wersja 0ab0c7aee46f33dd startuje.
  Nie wiadomo, która z tych zmian była konieczna. Potwierdzone działanie NdisMRegisterDevice,
  CreateFile i IOCTL, NdisOpenFile po samej nazwie HWPAFW.IMG, weryfikacja RAM i wersja 9.48.
  Skan w 2,5 s znalazł 11 AP. Hotspot na kanale 6. Dwie próby połączenia zakończone
  w AUTH (powód 3, 13 beaconów na próbę, TX OK i TX EXC oba 0).
- HWTEST.EXE WYNIK.TXT off, podmiana pliku i HWTEST.EXE WYNIK.TXT on wczytały ponownie
  firmware, ale bez oznaczenia „HWPA build 3” w logu. Prawdopodobnie Windows zachował
  poprzedni moduł. Włączenie karty może trwać ponad 60 s, sprawdzić potem wynik z pliku.
  Nowa wersja 548644082e430bf3 dodaje DISABLE przed INIT, potwierdzenie zdarzeń po INIT,
  pozycjonowanie okna przed zapisem treści ramki i powtórki AUTH.
  Gdyby Windows nie startował, F8, tryb awaryjny, import C:\WIFITEST\HWOFF.REG
  i ponowny start. Alternatywa w DOS to scanreg /restore.
- `make -C drv build/hwprobe.sys` buduje osobny wariant do diagnozy ładowania.
  Ma zapisać do HwpaLog wartość 0x10000 + port, po czym celowo zgłosić brak karty.
  Nie rejestruje urządzenia sterującego i nie uruchamia firmware.

## Implementacja i uruchamianie

`make -C tests` sprawdza kryptografię i maszynę stanów WLAN na Macu (ASan i UBSan).
`make -C drv` buduje w `drv/build/` pliki HWPA.SYS, HWPA.INF, WIFI.EXE i HWCTL.EXE.
`make -C drv package` tworzy paczkę `drv/build/HWPA98.zip` z oryginalnym firmware i łatką g.
Procedura przygotowania obrazu dla konkretnej karty jest w `drv/INSTALL.TXT`.
Do instalacji przez INF potrzebny jest jeszcze osobny HWPAFW.IMG (lokalna kopia
`work/fw-agere/ram948g.img` z danymi tej konkretnej karty). Nie dołączać go do repozytorium.
Po każdym resecie sprzętowym wraca firmware flash. Przy inicjalizacji miniport wczytuje
łatkę g razem z firmware 9.48 do RAM, sprawdza odczyt zwrotny, wersję, MAC i kanały.
Z aktywnym miniportem nie uruchamiać narzędzi piszących bezpośrednio do portów karty.

WIFI.EXE pokazuje listę po naciśnięciu „Szukaj sieci”. Wybierz sieć, podaj hasło dla WPA2
i naciśnij „Połącz”. Ponowne szukanie wymaga rozłączenia. Gwiazdka oznacza nieobsługiwaną sieć.
HWCTL.EXE zapisuje wyniki w CP1250 do pliku. Przykłady z katalogu C:\WIFITEST (ścieżki bez spacji)

```
HWCTL.EXE STATUS.TXT status
HWCTL.EXE SCAN.TXT scan
HWCTL.EXE LIST.TXT list
HWCTL.EXE JOIN.TXT connect 1 HASLO.TXT
HWCTL.EXE JOIN.TXT pmk 1 PMK.BIN
HWCTL.EXE JOIN.TXT connect 2
HWCTL.EXE IP.TXT ip
HWCTL.EXE DHCP.TXT renew
HWCTL.EXE LOG.TXT log
HWCTL.EXE STOP.TXT disconnect
```

Wariant `pmk-once` usuwa podany plik PMK po jego odczycie. Używać tylko z kopią tymczasową.
Numer jest pozycją od 1 w bieżącym wyniku skanowania. Wariant bez pliku jest tylko dla sieci
otwartej. Plik hasła zawiera 8–63 bajtów, plik PMK dokładnie 32 bajty binarne. Oba są poufne.
Programy nie zapamiętują klucza. API v2 przekazuje losowy SNonce z CryptoAPI razem z PMK.
Odnowienie DHCP dotyczy tylko interfejsu o MAC karty Wi-Fi. Kod 50 oznacza brak obsługi,
wtedy można wybrać kartę Wi-Fi w WINIPCFG.

Wersja próbna obsługuje odbiór timerem 20 ms i czeka na ALLOC dla każdej ramki.
Nie ma jeszcze obsługi IRQ, puli TX ani automatycznego ponownego łączenia.
Polecenia zmiany stanu są asynchroniczne. Dziennik IOCTL zawiera przejścia stanów.
HwpaLog w kluczu karty oznacza 201 przy wejściu do Initialize, 202 po wyborze medium,
203 po ustawieniu atrybutów, 102 po pobraniu zasobów, 204 przed rejestracją urządzenia,
103 przed inicjalizacją karty, 0 po wczytaniu firmware, 1 przy braku pliku, 2 przy błędzie
mapowania, 3 przy złym obrazie, 5–11 przy błędzie karty jak w FWRAM lub kod błędu NDIS.

## Pierwotne założenia i wyniki rozpoznania (archiwum sprzed implementacji)

## Cel (prośba użytkownika)

„rób sterownik oraz program w windows, abym mógł wyszukiwać sieci, łączyć się z nimi oraz
sprawdzać parametry połączenia”. Czyli:
- miniport NDIS dla Win98 SE, dzięki któremu karta Wi-Fi jest zwykłą kartą sieciową z TCP/IP;
- program (okienkowy WIFI.EXE i wierszowy HWCTL.EXE do testów przez agenta) do wyszukiwania
  sieci, łączenia (hasło WPA2) i podglądu stanu połączenia.

## Co już jest (pewne, sprawdzone na sprzęcie, `docs/04-testy-hermes.md`)

- WPA2-PSK/CCMP z hotspotem iPhone'a działa z `tools/tecra/bench/hermt.c`: firmware 9.48
  w RAM karty z łatką g (`work/fw-agere/ram948g.img`, 64540 B, zawiera dane fabryczne TEJ karty).
  Ping google.pl przez Wi-Fi 4 z 4 (tryb `i`).
- Działająca sekwencja (do powtórzenia w sterowniku; wariant 1000 w `hermt.c`, `blind=1`):
  1. INIT (8 ms). Szukanie sieci: na każdym kanale DISABLE, PORTTYPE(FC00)=3, OWNCHAN(FC03)=kanał,
     PROMISC(FC85)=1, MONITOR (0x0B38), ENABLE; beacony przychodzą jako zwykłe RX. Potem INIT.
     W trybie MONITOR **nie nadawać** (zawiesza firmware).
  2. Połączenie: INIT, DISABLE, PORTTYPE=3, OWNCHAN=kanał AP, PROMISC=0, **WDSADDR(FC08)=BSSID**,
     ENABLE, ALLOC(1600) i czekanie na EV_ALLOC.
  3. Pierwsza ramka po ENABLE czeka w karcie na następną: najpierw wysłać zbędne auth „na rozruch”,
     potem auth (open, seq 1), odpowiedź przychodzi (dzięki łatce g), potem asocjacja
     z elementem RSN `30 14 01 00 00 0f ac 04 01 00 00 0f ac 04 01 00 00 0f ac 02 00 00`,
     status 0, potem EAPOL 1-4 (`wpa2()` w `hermt.c`), klucz grupowy z KDE (AES Key Wrap).
  4. Ramka do nadania (firmware 9.x, `send_hdr` z `tx_lay=1`, `tx_own=1`): w buforze 0x00-0x0B
     zera, 0x0C = 0, 0x0E nagłówek 802.11 (30 B, adres 4 zerowy), **0x2C słowo sterujące
     0x000E** (OK|EXC|80211), 0x2E nagłówek 802.3 (A1, A2, długość big-endian), od 0x3C treść.
     HCMD_TX (0x000B) bez RECLAIM. **Każda ramka wymaga nowego bufora** (ALLOC); ponowne użycie daje
     kod 127, firmware sam zwalnia bufor po nadaniu. Poprawianie adresu 1 (`guard_ra`) przy łatce g
     zbędne (0 poprawek w logu pingu); sterownik ma go nie robić.
  5. Odbiór: RXFID, opis 14 B (0 status, 6 szum, 7 sygnał, 8 prędkość w 100 kb/s), 0x0E nagłówek
     802.11 (30 B), 0x2C długość treści, od 0x3C treść. Sygnał/szum w dBm = bajt − 149
     (prawdopodobne: bajt 7 stały 0x55 = −64 dBm, bajt 6 zmienny ≈ −93 dBm).
  6. Dane: FC 0x4108 (ToDS+Protected), A1=BSSID, A2=nasz MAC, A3=cel; LLC/SNAP + CCMP
     (`ccmp_seal`, PN od 1, keyid 0). Od AP: FC 0x4208, A1=my/grupa, A2=BSSID, A3=nadawca.
- Kryptografia: `lib/wpa2.c` (bez CRT, działa w sterowniku). Brakuje PBKDF2 (PMK z hasła) –
  dopisać `wpa_pmk()` + wektor z IEEE 802.11i (hasło „password”, SSID „IEEE”) w `tests/`.

## Rozpoznanie Windows 98 (pewne, z plików z Tecry w `work/recon/`)

- Wzór: `e100bnt5.sys` (karta przewodowa Intel tej Tecry, miniport NDIS 5 `.sys`). **Służy tylko
  jako wzór formatu i zestawu funkcji NDIS; karta Wi-Fi to Lucent/Agere.** PE: baza 0x10000,
  SectionAlignment = FileAlignment = 0x200, podsystem 1 (native) 5.0, `.reloc` obecne. Importuje
  z `NDIS.SYS`, `HAL.dll` (KeStallExecutionProcessor, READ/WRITE_PORT_*), `ntoskrnl.exe`.
- NDIS.VXD **nie eksportuje**: NdisMEthIndicateReceive(Complete), NdisMIndicateReceivePacket,
  NdisMSendComplete, NdisMSetTimer, NdisStallExecution, NdisQueryPacket, NdisInitializeString.
  Pierwsze to makra przez blok miniportu: przesunięcia **0xE8 PacketIndicate, 0xEC SendComplete,
  0xF4 ResetComplete, 0x17C Status, 0x180 StatusComplete, 0x188/0x18C Query/SetComplete**
  (te same w e100bnt5.sys i w nagłówku MinGW). Intel odbiera przez PacketIndicate (0xE8).
  Zamiast NdisMSetTimer: NdisSetTimer. Eksportowane są m.in. NdisMRegisterDevice,
  NdisOpenFile/NdisMapFile, NdisMSetPeriodicTimer, NdisGetSystemUpTime, NdisWriteConfiguration,
  NdisMIndicateStatus (i tak użyć makra 0x17C).
- Napisy NDIS (słowa kluczowe rejestru) w UTF-16 (sprawdzone w e100bnt5.sys).
- Nagłówek `ddk/ndis.h` z MinGW (ReactOS) ma błąd składni (l. 4426) i makra NT (MDL), dlatego
  napisany został własny `drv/ndis98.h`; rozmiary/przesunięcia sprawdzone z MinGW (timer 0x58 B,
  przerwanie 0x50 B, IRP: IoStatus 0x18, SystemBuffer 0x0C, CurrentStackLocation 0x60;
  OOB pakietu pod `Private.NdisPacketOobOffset` (0x1E), HeaderSize 0x10, Status 0x1C).
- Rejestr: karta = `Enum\PCMCIA\TOSHIBA-WIRELESS_LAN_CARD-E5D7\0` → `Driver=Net\0006`, powiązania
  `MSTCP\0001`, `ICSHAREP\0004`. W `Class\Net\0006` jest sterownik Toshiby (wltos48.sys, NDIS 3.10);
  `DevLoader` usunięty do testów. Dla NDIS 5 `.sys` wzór z `Net\0005` (Intel):
  `DevLoader=*ndis,*ntkern,*ndis`, `DeviceVxDs=` i `NTMPDriver=` nazwa `.sys`. Najprościej
  podmienić te wartości w `Net\0006` (zostają powiązania TCP/IP), potem CM_Disable/Enable_DevNode
  (jak `cardrst.c`) albo restart. Windows jest polski (napisy w programach w CP1250 przez
  `-fexec-charset=CP1250`, sprawdzone).
- `tecractl.py run` zwraca tylko kod wyjścia; programy piszą wynik do pliku podanego w argumencie.

## Projekt (decyzje podjęte)

- Pliki: `drv/ndis98.h` (gotowy), `drv/hwpaapi.h` (gotowy: IOCTL, HWPA_STATUS, HWPA_LIST,
  HWPA_CONNECT, stany, powody), do napisania: `drv/card.c` (dostęp do karty, ładowanie obrazu jak
  `fwram.c`), `drv/wlan.c` (szukanie, auth, asocjacja, 4-way, klucz grupowy, dane 802.3↔802.11),
  `drv/mp.c` (NDIS: DriverEntry, Initialize, Halt, Query/Set OID, Send, ISR/HandleInterrupt, timer,
  urządzenie `\Device\HWPA` + `\DosDevices\HWPA` przez NdisMRegisterDevice), `drv/Makefile`,
  `drv/hwpa.inf`, `app/hwctl.c`, `app/wifi.c`.
- Firmware: sterownik czyta gotowy obraz HRAM (`hermesfw.py` + łatka g) z pliku
  (NdisOpenFile; nie wiadomo, jaką ścieżkę przyjmuje Win98: próbować samej nazwy, potem
  `C:\WINDOWS\SYSTEM\HWPAFW.IMG`; wynik zapisać do rejestru wartością `HwpaLog` przez
  NdisWriteConfiguration, bo to działa nawet bez IOCTL). Bez obrazu: stan NOFW.
- Współbieżność: jednoprocesorowa Tecra; całą pracę z kartą robić w DPC (HandleInterrupt) i w
  okresowym timerze (20-50 ms), które się nie wywłaszczają. IOCTL (PASSIVE) tylko wstawia żądanie
  i czeka na zdarzenie (NdisWaitEvent), wykonanie w timerze. ISR: odczyt EVSTAT&INTEN, INTEN=0,
  DPC; DPC obsługuje zdarzenia i przywraca INTEN = RX|TX|TXEXC|ALLOC|INFO. Polecenia (cmd)
  czekają aktywnie na EV_CMD (krótko), czekanie na odpowiedzi AP przez stany i terminy w timerze.
- Nadawanie: pula 3 buforów (ALLOC asynchronicznie, EV_ALLOC dokłada do puli); brak bufora albo
  brak połączenia = odrzucenie ramki (SUCCESS + licznik). Odbiór: NdisMIndicateReceivePacket
  z własnym pakietem, status NDIS_STATUS_RESOURCES (protokół kopiuje od razu), HeaderSize 14.
  Stan nośnika: NDIS_STATUS_MEDIA_CONNECT/DISCONNECT przez 0x17C/0x180.
- Prędkości w asocjacji: 1/2/5,5/11 + te OFDM, które AP ma jako obowiązkowe (bit 7).
- Obsługiwane: sieci otwarte i WPA2-PSK z CCMP (parowy i grupowy). Nie: WEP, WPA1, TKIP
  w grupie (tryb mieszany), WPA3/MFP wymagane, sieci ukryte (szukanie bierne).
- Po połączeniu program ma odnowić DHCP (iphlpapi IpRenewAddress, zapas: `winipcfg /renew_all`).
  Uwaga: dwie bramy domyślne (Wi-Fi i kabel); ruch do Maca 192.168.1.0/24 i tak idzie kablem.

## Ryzyka do sprawdzenia na sprzęcie

1. Czy CreateFile("\\\\.\\HWPA") działa w Win98 dla urządzenia z NdisMRegisterDevice
   (prawdopodobne). Jeśli nie: zapas przez rejestr albo inny kanał.
2. Ścieżka NdisOpenFile w Win98.
3. Tryb przerwania karty PC Card za TI PCI-1410 (zbocze czy poziom; brać z zasobów).
4. Czy wywołanie IofCompleteRequest (ntoskrnl) jest w NTKERN (prawdopodobne).
5. Bezpieczeństwo testów: przed pierwszą instalacją `scanreg /backup`; sterownik włączać
   najpierw przez CM_Enable_DevNode, a nie przy starcie, żeby zawieszenie nie blokowało startu
   (procedura: `docs/03-stanowisko.md`).

## Pierwotna kolejność prac (archiwalna)

1. `wpa_pmk()` w `lib/wpa2.c` + test.
2. `drv/card.c`, `drv/wlan.c`, `drv/mp.c`, Makefile (MinGW, `-nostdlib`, `--subsystem native`,
   entry `_DriverEntry@8`, `-lndis -lhal -lntoskrnl`, wyrównanie 0x200, `.reloc`), INF.
3. `app/hwctl.c` (scan/list/connect/status/log do pliku), potem `app/wifi.c` (okno: lista sieci,
   Połącz z pytaniem o hasło, panel stanu odświeżany co sekundę).
4. Test na Tecrze: podmiana w `Net\0006`, włączenie urządzenia, HWCTL status/log, połączenie
   z hotspotem, `ping -n 4 google.pl` przez Windows z trasą przez Wi-Fi.
