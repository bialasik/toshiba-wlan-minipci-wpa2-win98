# Plan: WPA2 na karcie Hermes w Windows 98 SE

## Ograniczenia na starcie

- Windows 98 SE nie ma suplikanta WPA ani usługi konfiguracji sieci bezprzewodowej.
  Uzgodnienie kluczy (4-way handshake) musi zrobić nasz kod.
- Karta jest 802.11b (do 11 Mb/s). Programowe AES na Pentium III 847 MHz jest wielokrotnie
  szybsze niż łącze, więc koszt procesora nie jest przeszkodą (prawdopodobne; zmierzyć).
- Sprzęt Hermes szyfruje tylko RC4 (WEP, a z nowszym firmware TKIP). AES-CCMP w firmware
  nie jest publicznie opisany (`docs/01-sprzet.md`).

## Drogi do WPA2

| Droga | Na czym polega | Za | Przeciw |
| --- | --- | --- | --- |
| A: WPA2 z TKIP | RSN z szyfrem TKIP liczonym przez firmware (≥ 9.42, ładowany do RAM) | opisane publicznie, działa w Linuksie (jako WPA) | wiele obecnych routerów nie pozwala na WPA2-TKIP; TKIP jest przestarzały; potrzebny firmware Agere |
| B: WPA2-CCMP na hoście | sterownik sam szyfruje i deszyfruje CCMP, firmware tylko nadaje i odbiera ramki z naszym nagłówkiem 802.11 | prawdziwe WPA2-AES, działa z każdym routerem WPA2 | nie wiadomo, czy firmware przepuści ramki z bitem Protected w obie strony ani czy da się dołożyć element RSN do asocjacji |
| C: CCMP w firmware | nieopisane wsparcie AES w firmware Hermes-II lub nowszym | odciąża procesor | brak źródeł; wymaga analizy firmware lub sterowników Agere |

Droga B ma dwa warunki konieczne: (1) asocjacja z elementem RSN (bez niego punkt dostępu
WPA2 odrzuci kartę), (2) ramki z bitem Protected przechodzą w obie strony bez zmian.
Wystarczy, że jeden nie jest spełniony, i droga B odpada.

Stan 20.12.2026 (`04-testy-hermes.md`): z firmware 6.14 z flash warunek 2 jest niespełniony
(karta dokłada WEP do każdej ramki z bitem Protected). **Z firmware 9.48 ładowanym do RAM przy
starcie i zmienionym w 5 słowach oba warunki są spełnione: pełne WPA2-PSK/CCMP z hotspotem
iPhone'a działa** (pewne, sprawdzone na sprzęcie). Sterownik musi więc przy każdym starcie karty
złożyć obraz (firmware Agere + dane fabryczne karty + łatka) i załadować go do RAM. Firmware
Agere nie może trafić do repozytorium, więc użytkownik musi go dostarczyć sam. Droga A nie połączy
z hotspotem iPhone'a, bo ten oferuje tylko CCMP.

Zmiana systemu nie pomaga: na tej karcie `orinoco` w Linuksie obsługuje najwyżej TKIP.

Drogi bez wbudowanej karty (gdy liczy się działające WPA2, a nie sama karta):
- mostek Wi-Fi-Ethernet (router w trybie klienta) na kablu: WPA2 robi mostek, w Windows
  nic się nie zmienia;
- karta CardBus z układem Atheros lub Ralink w zewnętrznym gnieździe i sterownikiem dla
  Windows 98 z WPA2-PSK: znane tylko z relacji na forach, do sprawdzenia przed zakupem;
- wymiana modułu Mini PCI: jak wyżej, dodatkowo nie wiadomo, czy BIOS przyjmie obcą kartę.

Kolejność (stan 20.12.2026): B z 9.48 w RAM i łatką g. Drogi bez wbudowanej karty zostają
jako zapas.

## Architektura sterownika (wstępna)

- Miniport NDIS 5.0 (`.sys`, jak `e100bnt5.sys` na Tecrze) dla karty PCMCIA: zasoby I/O i IRQ
  z Card Services przez NDIS, instalacja przez własny INF dopasowany do
  `PCMCIA\TOSHIBA-WIRELESS_LAN_CARD-E5D7`. Wariant zapasowy: miniport NDIS 3.1 jako VxD
  (`tools/mkvxd.py`), jeśli `.sys` okaże się kłopotliwy w Win98.
- Dla systemu karta Ethernet (802.3). Tłumaczenie na 802.11 i z powrotem w sterowniku.
- W sterowniku: skan, asocjacja, suplikant WPA2-PSK (PBKDF2-SHA1 z hasła i SSID, PRF-SHA1,
  EAPOL-Key, odpakowanie GTK przez AES Key Wrap), CCMP (AES-CTR + CBC-MAC) i licznik
  powtórzeń. Kryptografia napisana od zera, sprawdzana wektorami testowymi z norm (IEEE
  802.11i, RFC 3394, RFC 6070) na Macu przed uruchomieniem na Tecrze.
- Konfiguracja (SSID, hasło) w rejestrze, ustawiana zakładką właściwości karty albo małym
  programem. Stan (sieci w zasięgu, poziom sygnału) przez własne OID.
- Diagnostyka: sterownik nie ma dostępu do Winsocka. Log do pierścienia w pamięci, czytany
  przez agenta albo program pomocniczy (sposób do ustalenia w W0).

## Etapy

| Etap | Zakres | Kryterium |
| --- | --- | --- |
| W0 | identyfikacja: CIS, wersja układu i firmware, stan radia; sposób logowania ze sterownika | znane wersje, wybrany format sterownika |
| W1 | miniport bez szyfrowania: inicjalizacja karty, skan, asocjacja z siecią otwartą, ping; eksperyment z ramką z bitem Protected (droga B) | ping przez Wi-Fi; odpowiedź na pytanie B |
| W2 | suplikant WPA2-PSK i CCMP (droga B) albo TKIP (droga A) | połączenie z siecią WPA2-PSK, ruch TCP/IP bez błędów |
| W3 | stabilność: ponowne łączenie, zmiana klucza grupowego, uśpienie i wybudzenie, wyjęcie karty, długi transfer | godzinny transfer bez zerwań |
| W4 | instalacja i konfiguracja: INF, zakładka ustawień, dokumentacja dla użytkownika | instalacja na czystym Win98 SE |

## Sieć testowa

Potrzebny punkt dostępu, który można przełączać między siecią otwartą, WPA2-PSK (AES)
i ewentualnie WPA2-TKIP, najlepiej osobna sieć gościnna. Adresacja Wi-Fi Tecry w innej
podsieci niż kabel albo bez TCP/IP na starcie, żeby ruch agenta nie poszedł przez Wi-Fi.
Do ustalenia z użytkownikiem.
