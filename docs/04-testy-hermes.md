# Testy karty Hermes bez sterownika

Cel: sprawdzić, czy na tej karcie da się zrobić WPA2 z szyfrowaniem CCMP liczonym na
procesorze (droga B w `02-plan.md`), zanim powstanie sterownik.

## Wniosek (20.12.2026)

**Droga B działa z firmware 9.48 załadowanym do RAM karty i zmienionym w 5 słowach (pewne,
sprawdzone na sprzęcie z hotspotem iPhone'a).** Pełne WPA2-PSK z CCMP liczonym na procesorze:
uzgodnienie kluczy, zaszyfrowana oferta DHCP i odpowiedzi ARP od iPhone'a odszyfrowane, żaden
zły MIC, nasze zaszyfrowane ramki potwierdzane. Szczegóły: „Firmware 9.48 w RAM z poprawkami”.

Z firmware 6.14 z pamięci flash droga B odpada (prawdopodobne, bliskie pewności): karta dokłada
WEP do każdej ramki danych, która wychodzi w eter z bitem Protected. Szczegóły: „Nadawanie
ramek z bitem Protected”.

## Sposób

- Sterownik Toshiby odłączony: z klucza `...\Services\Class\Net\0006` usunięta wartość
  `DevLoader`, restart. Windows dalej zasila kartę i trzyma dla niej porty (0xD000-0xD03F,
  IRQ 11), ale nikt jej nie obsługuje.
- Przywrócenie: `REGEDIT /s C:\WIFITEST\WLANON.REG` (wartość `*ndis,*ntkern,*ndis`) i restart.
- `HERMT.EXE` (`tools/tecra/bench/hermt.c`, `hermes.h`) rozmawia z kartą przez porty,
  z odpytywaniem, bez przerwań. Ustawia tylko rekordy w RAM karty, na końcu wykonuje INIT.
  Poleceń programowania pamięci karty nie zawiera.

## Wyniki (20.12.2026, surowe w `work/results/hermes/`)

| Pytanie | Wynik | Pewność |
| --- | --- | --- |
| Układ | Hermes-I: karta podaje nazwę „HERMES I.” | pewne |
| Firmware | station 6.14 (rekord FD20), primary 4.04 (FD02) | pewne |
| Kanały | 1-11 (FD10 = 0x07FF) | pewne |
| Radio | włączone, odbiera beacony na kanałach 1-4 i 6 | pewne |
| Tryb nasłuchu | działa (typ portu 3, polecenie testowe 0x0B38, ENABLE) | pewne |
| Odbiór ramek CCMP | przechodzą bez zmian: 12 z 12 ramek grupowych z nagłówkiem CCMP, licznik pakietów rośnie o 1, długość obejmuje nagłówek i MIC (ARP: 54 + 16 = 70 bajtów) | pewne dla nagłówka i długości; zgodność treści potwierdzi dopiero odszyfrowanie |
| Nadanie własnej ramki zarządzającej | działa, punkt dostępu potwierdza i odpowiada | pewne |
| Asocjacja z elementem RSN (warunek 1) | działa: hotspot iPhone'a przyjął ją i wysłał pierwszą wiadomość EAPOL (key info 0x008A) | pewne |
| Potwierdzenia (ACK) z karty | port typu 3 bez nasłuchu: tak (zero powtórek); w trybie nasłuchu: nie (około 20 powtórek każdej ramki) | pewne |
| Nadanie własnej ramki danych do punktu dostępu | działa po obejściu zerowania adresu 1 (niżej) | pewne |
| Uzgodnienie kluczy WPA2-PSK | działa: wiadomość 3 ze zgodnym MIC, klucz grupowy odpakowany, wiadomość 4 z ACK | pewne |
| Nadanie ramek CCMP | nie: każda ramka z bitem Protected jest dłuższa o 8 bajtów (287 z 287), czyli karta dokłada WEP. ACK dostają, bo ACK nie zależy od treści | pewne co do długości, prawdopodobne co do WEP |
| Odbiór ramek CCMP bez nasłuchu | firmware oddaje je tylko z WEP i odbiorem wszystkich ramek; RC4 daje się cofnąć (4 z 4) | pewne dla ramek grupowych |
| Dwukierunkowy ruch zaszyfrowany | nie: hotspot nie odpowiedział na DHCP, ARP ani zaszyfrowane EAPOL | pewne |

Każda odebrana ramka, także beacon, ma w statusie bit 0x0002 („nieodszyfrowana”). W trybie
nasłuchu nic on więc nie mówi o szyfrowaniu.

Wniosek: firmware 6.14 nie poda elementu RSN samo (prawdopodobne: obsługa WPA dopiero od
9.42), więc asocjację prowadzi host.

## Asocjacja prowadzona przez hosta

Działająca kolejność (`HERMT.EXE ... blind000`):

1. Nasłuch (port 3, polecenie 0x0B38): z beaconu BSSID, kanał i prędkości.
2. INIT, port typu 3 bez nasłuchu, ten sam kanał, ENABLE.
3. Uwierzytelnienie otwarte i żądanie asocjacji jako własne ramki 802.11 (bit 0x0008 w słowie
   sterującym). Firmware nie oddaje hostowi odpowiedzi zarządzających, więc oba kroki idą
   bez czekania na wynik.
4. Przyjęcie poznaje się po EAPOL: ramki danych od punktu dostępu firmware oddaje.

Asocjacja przeszła, gdy żądanie zawierało prędkości przepisane z beaconu. Hotspot ogłasza
jako obowiązkowe także 6 i 12 Mb/s, których 802.11b nie ma (prawdopodobna przyczyna
wcześniejszej porażki; w tym samym przebiegu zmienił się tylko pomiar i ta lista).

## Adres 1 w ramkach danych

W porcie typu 3 firmware zeruje adres 1 ramek danych z samym bitem ToDS (wpisuje swój BSSID,
rekord FD42, a ten jest zerowy). Ramka wraca wtedy ze statusem 0x0001. Ramek zarządzających
i danych bez ToDS nie zmienia. Rekord FC08, nagłówek 802.3 i inne podtypy danych nie pomagają.

Obejście (pewne):
1. Nadawać poleceniem 0x000B bez bitu 0x0100. Z tym bitem karta kopiuje ramkę do własnego
   bufora, a nasz oddaje po około 0,4 ms, więc poprawianie naszego nic nie daje.
2. Po zleceniu odpytywać adres 1 w buforze. Firmware zeruje go raz, po około 0,1 ms; wpisany
   wtedy dobry adres idzie w eter już przy pierwszym nadaniu.

W sterowniku to odpytywanie rzędu 0,1 ms na ramkę. Po niektórych nadaniach karta odmawia
dostępu do bufora (błąd w rejestrze przesunięcia); pomaga przydzielenie nowego.

## Odbiór ramek zaszyfrowanych

| Ustawienie (port 3) | Ramki CCMP | ACK od karty |
| --- | --- | --- |
| nasłuch | całe, bez zmian | nie |
| zwykłe | brak | tak |
| odbiór wszystkich (FC85) | brak | uzgodnienie nie rusza |
| WEP (FC20) | brak cudzych grupowych; adresowane do nas niesprawdzone | tak |
| odbiór wszystkich i WEP | są, ale przepuszczone przez RC4 | uzgodnienie nie rusza |

Z włączonym WEP karta traktuje ramkę CCMP jak WEP: obcina 4 pierwsze bajty (PN0, PN1, 0, numer
klucza) i 4 ostatnie (pół MIC), a resztę przepuszcza przez RC4 z kluczem IV i kluczem z rekordu
FCB0. Znając ten klucz i przewidując licznik, da się to cofnąć (`ccmp_open_wep` w `lib/wpa2.c`).
Koszt: z 8 bajtów MIC zostają 4, czyli słabsza kontrola integralności.

Przy włączonym WEP karta szyfruje także ramki jawne (też są dłuższe o 8 bajtów), dlatego punkt
dostępu odrzuca wtedy nasze EAPOL.

## Nadawanie ramek z bitem Protected

Pomiar: czas od zlecenia do ACK przy stałych 1 Mb/s, ramka 100 bajtów treści, w trakcie
asocjacji. 8 bajtów WEP (IV i ICV) to 64 us. Bez powtórki ramka jawna trwa 1,89-1,90 ms,
z WEP 1,95-1,97 ms, więc widać to w każdej ramce z osobna.

| Sposób | Wynik |
| --- | --- |
| bit ustawiony od razu | WEP, także przy FC20 = 0 |
| bit 0x0080 w słowie sterującym | bez wpływu; opis Agere (HCF) nie wymienia go dla Hermes-I, to flaga układów Prism |
| FC20 = 0x02, 0x10, 0x11, 0x80, 0x90 | karta zapamiętuje wartość, ale działa tylko bit 0; ramki Protected zawsze z WEP |
| FC28 = 0x10 (tak włącza to Prism) | karta nie przyjmuje rekordu |
| bit dopisany do ok. 63 us po zleceniu | WEP |
| bit dopisany ok. 67-86 us po zleceniu | pierwsza próba bez ACK: 145 z 160 ramek wyszło dopiero w powtórce, 14 wcale, 1 od razu z WEP; samo FC bez zmian nie szkodzi |
| bit dopisany ok. 91-113 us (krawędź okna) | albo pierwsza próba bez WEP, ale i bez bitu (hotspot przyjął 21 z 21 takich wiadomości 2), albo dopiero powtórka z bitem (odrzucił 14 z 14) |
| bit dopisany od ok. 111 us | bez WEP, ale bit nie wychodzi w eter: hotspot przyjmuje jawną wiadomość 2 z takim „bitem” |
| bit wpisany przed powtórką (pierwsza próba pod adres zerowy) | bit wychodzi w eter (hotspot odrzucił wiadomość 2 dwa razy na dwa), ramka dłuższa średnio o 107 us (95%: 68-143) |
| port 3 z nasłuchem | nadawanie się nie kończy |
| port typu 1 | hotspot nie potwierdza żadnej ramki |

Próba kontrolna: jawna wiadomość 2 przez wymuszoną powtórkę przechodzi, więc sama powtórka nie
psuje ramki. Kombinacja „bit w eterze, bez dodatkowych bajtów” nie wystąpiła ani razu.

Nie da się też uprzedzić WEP i wysłać treści, która po RC4 da ramkę CCMP: karta nie ustawia
bitu ExtIV w bajcie z numerem klucza, a ostatnie 4 bajty (ICV) zastępują połowę MIC.

Pewności zabrakło tylko co do zawartości dodatkowych 8 bajtów. Rozstrzygnąłby to podsłuch
drugą kartą Wi-Fi.

## Firmware 9.48 w RAM z poprawkami

Ładowanie: `FWRAM.EXE` (`tools/tecra/bench/fwram.c`) wgrywa obraz do RAM karty przez port
pomocniczy, czyta go z powrotem (0 różnic za każdym razem) i uruchamia. Obraz składa
`tools/hermesfw.py` z pliku firmware Agere (HFW000) i danych fabrycznych odczytanych z karty
(kalibracja nadajnika, kanały, MAC); opcjonalny plik łatki zmienia pojedyncze słowa, a pól danych
fabrycznych ruszyć nie może. Pamięci flash nic nie zapisuje: reset karty (`CARDRST.EXE`) wraca
do 6.14. Po załadowaniu karta zgłasza 9.48, maska kanałów 07ff i MAC bez zmian. Oryginalny plik Agere,
jego licencja i osobna łatka g są w `vendor/`. Złożone obrazy zawierają MAC i numer seryjny
i pozostają w `work/fw-agere/`.

Różnice 9.48 względem 6.14 ważne dla hosta: słowo sterujące TX pod 0x2C zamiast 0x0C, długość
tylko w nagłówku 802.3; bufor raz zlecony do nadania odmawia drugiego zlecenia (kod 127), więc
każda ramka dostaje nowy bufor; pierwsza ramka po ENABLE czeka na następną (na rozruch idzie
dodatkowa ramka auth).

Co ustaliła analiza kodu 9.48 (własny podgląd, bez opisu procesora; prawdopodobne, potwierdzone
skutkiem zmian na sprzęcie):

- O szyfrowaniu ramki decyduje firmware, nie układ. Tuż przed wysłaniem nagłówka sprawdza bit
  Protected: bez klucza WEP przerywa wysyłanie (stąd 0 ze 150 ramek Protected na czystym 9.48),
  z kluczem wstawia nagłówek WEP i kieruje treść przez port układu szyfrującego.
- „Zerowanie” adresu 1 to wpisywanie przez firmware BSSID, który w porcie 3 jest pusty.
- Odbiór: ramki zaadresowane do nas trafiają do obsługi stacji, która w porcie 3 porzuca dane
  i sama zjada odpowiedzi auth i asocjacji. W trybie monitora te same ramki idą do hosta (stan
  0x0700), ale wtedy karta nie wysyła ACK i nie nadaje.

Łatka g (5 słów): ramka z bitem Protected zawsze idzie drogą zwykłej ramki (3 słowa: nagłówek,
treść, sprzątanie po ramce), adres 1 zostaje taki, jaki podał host (1 słowo), ramki do nas idą
do hosta drogą trybu monitora, a reszta karty pracuje normalnie (1 słowo).

| Próba (surowe: `work/results/hermes/fw948*`) | Wynik |
| --- | --- |
| 9.48 bez zmian, jawne i Protected na zmianę, 5 ustawień FC20/kluczy | jawne ACK 147 ze 150, Protected 0 ze 150 |
| łatka d (3 słowa nadawania), FC20 = 0 | jawne 60 z 60, Protected 60 z 60; mediana 1963 i 1960 us, czyli bez dodatkowych bajtów |
| łatka d, asocjacja z hosta | iPhone przyjmuje asocjację i wysyła EAPOL 1 (widać w nasłuchu), ale bez nasłuchu karta nie oddaje żadnej ramki |
| łatki e i f (skoki w dalszej części filtra odbioru) | bez zmian: ramki giną wcześniej |
| łatka g, pełne WPA2 | auth i asocjacja (status 0), EAPOL 1-4, MIC zgodny, klucz grupowy; potem oferta DHCP (172.20.10.2) i 6 odpowiedzi ARP odszyfrowane, 0 złych MIC, 14 nadań z ACK, 0 nieudanych |

Ping do internetu (`HERMT ... wpa2 ... 0 i`, wynik `work/results/hermes/fw948g-ping.txt`): po
uzgodnieniu kluczy pełne DHCP (adres 172.20.10.2, brama i DNS 172.20.10.1), ARP bramy, DNS
google.pl → 142.251.98.94 i 4 pingi: odebrane 4 z 4, 42-101 ms (średnio 65), TTL 108. Całość
przez kartę Wi-Fi w ramkach CCMP. Stos TCP/IP Windows i kabel Ethernet nie biorą w tym udziału:
pakiety składa program, a odpowiedź liczy się tylko jako ramka od BSSID iPhone'a z poprawnym MIC.
Pierwsze zapytanie DNS nie dostało ACK (status 0001), powtórzone po 2 s przeszło.

iPhone wysyła do karty dane z prędkością 2, 5,5 i 11 Mb/s (rośnie w trakcie połączenia).
Pierwsze 3 z 8 ramek danych przyszły jako powtórki, kolejne 5 od razu. Czy pierwsze próby szły
w OFDM, czy nie dostały naszego ACK: do sprawdzenia.

Do sprawdzenia: dłuższy ruch i nadawanie z prędkością wybieraną przez firmware, zachowanie
przy zmianie klucza grupowego, odbiór ramek grupowych (w tej próbie żadnej nie było).

## Zawieszenia karty

Firmware kilka razy przestało odpowiadać, łącznie z INIT. Windows działał dalej.

- **Przywracanie bez restartu (pewne):** `CARDRST.EXE` wyłącza i włącza samo urządzenie przez
  CFGMGR32, około 3 s.
- Po nadawaniu w trybie nasłuchu (pewne co do kolejności). W nasłuchu nie nadawać.
- W seriach danych bez asocjacji, po kilku ramkach. Odstęp 30 ms nie pomógł. Te same serie
  w trakcie asocjacji (do 4800 ramek co 6 ms) nie wieszają karty.
- Adres 1 wystarczy poprawić raz; ciągłe odpytywanie bufora do końca nadawania było podejrzane
  i zostało usunięte.

Odmowy dostępu do bufora zdarzają się nadal, pomaga przydzielenie nowego.

Dodatkowo: ramka danych wysłana jako pierwsza po ENABLE nie wychodzi. W udanych próbach
pierwsza była ramka zarządzająca.

## Nierozstrzygnięte

1. Zawartość 8 bajtów dokładanych przez 6.14 do ramek Protected (przy 9.48 z łatką bez znaczenia).
2. Odbiór ramek grupowych CCMP przez 9.48 z łatką g.

## Hotspot iPhone'a

- Musi być włączone 2,4 GHz („Maksymalizuj zgodność”).
- Jedyny szyfr w RSN to CCMP (dla stacji i grupowy), uwierzytelnianie PSK. TKIP nie ma.
- Prędkości nie da się wynegocjować: przyjmuje wyłącznie zestaw 802.11b z dodanymi 6, 12
  i 24 Mb/s, a każdy mniejszy odrzuca (9 z 9 prób).
- EAPOL wysyła z prędkością 1 Mb/s i te ramki karta słyszy.
- Z 6.14 po uzgodnieniu kluczy karta nie słyszała od niego danych, bo hotspot nie dostał
  od nas poprawnej ramki CCMP. Z 9.48 i łatką g odpowiada w 802.11b (2-11 Mb/s), nie w OFDM.

## Kryptografia

`lib/wpa2.c` (SHA-1, HMAC, PRF, AES-128, Key Wrap, CCMP) przechodzi wektory z norm:
`make -C tests`. Test cofania RC4 naśladuje kartę.

## Źródła opisu rejestrów

- HCF Agere, tabela bitów sterujących nadawaniem i lista rekordów:
  https://github.com/torvalds/linux/blob/v3.8/drivers/staging/wlags49_h2/mdd.h
- Flagi szyfrowania w układach Prism, dla porównania:
  https://github.com/torvalds/linux/blob/v3.8/drivers/net/wireless/hostap/hostap_wlan.h
- Lista funkcji nieobsługiwanych (WPA2, CCMP):
  https://wireless.wiki.kernel.org/en/users/Drivers/orinoco
