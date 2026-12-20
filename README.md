# toshiba-wlan-minipci-wpa2-win98

Eksperymentalny sterownik do karty **Toshiba Wireless LAN Mini PCI Card** (Lucent/Agere Hermes-I, 802.11b) dla Windows 98 SE. Miniport NDIS 5 udostępnia kartę systemowemu stosowi TCP/IP. Program Wi-Fi wyszukuje sieci, łączy się z wybranym punktem dostępu i pokazuje parametry połączenia.

Na Toshibie Tecra 8200 sprawdzono WPA2-PSK z AES-CCMP, DHCP i dostęp do internetu przez hotspot telefonu oraz domową sieć Wi-Fi. W sieci domowej opóźnienie wynosiło około 1,4 s. Czasem trzeba ponowić próbę połączenia. Sterownik nie zapamiętuje hasła.

**Do uruchomienia potrzebny jest osobny obraz firmware `HWPAFW.IMG`.** Testy wykonano na wersji 9.48 z łatką g i danymi fabrycznymi konkretnego egzemplarza karty. Repozytorium nie zawiera firmware producenta, łatki ani danych kalibracyjnych. Samo zbudowanie kodu nie wystarczy do uruchomienia karty. Sterownik ładuje obraz wyłącznie do RAM.

## Budowanie

Potrzebne są GNU Make, Python 3, MinGW-w64 dla i686 oraz kompilator C z ASan i UBSan do testów lokalnych.

```sh
make -C tests
make -C drv
```

W katalogu `drv/build/` powstają sterownik `HWPA.SYS`, plik instalacyjny `HWPA.INF`, aplikacja `WIFI.EXE` oraz narzędzie diagnostyczne `HWCTL.EXE`.

Opcjonalne narzędzia stanowiskowe buduje się osobno.

```sh
make -C tools/tecra/bench
make -C tools/tecra/agent
```

## Uruchamianie i ograniczenia

Przed testem zrób kopię rejestru. Instalacja przez INF wymaga jeszcze weryfikacji. Na stanowisku wykorzystano istniejące powiązania TCP/IP. Numery kluczy rejestru, porty, adresy IP i identyfikatory urządzeń opisane w dokumentacji dotyczą testowego laptopa.

Po uruchomieniu sterownika otwórz `WIFI.EXE`, kliknij **Szukaj sieci**, wybierz sieć, wpisz hasło i kliknij **Połącz**. Obsługiwane są widoczne sieci otwarte oraz WPA2-PSK z CCMP dla ruchu indywidualnego i grupowego. Karta pracuje w paśmie 2,4 GHz. Brak obsługi WPA3, TKIP i sieci wymagających ochrony ramek zarządzających.

## Dokumentacja

- [Sterownik, obsługa programów i wyniki testów](docs/05-sterownik.md)
- [Identyfikacja sprzętu](docs/01-sprzet.md)
- [Pierwotny plan projektu](docs/02-plan.md)
- [Stanowisko testowe i agent](docs/03-stanowisko.md)
- [Doświadczenia z kartą Hermes i firmware](docs/04-testy-hermes.md)

Kod projektu jest dostępny na [licencji MIT](LICENSE).
