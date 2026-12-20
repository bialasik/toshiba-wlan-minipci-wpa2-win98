# WPA2 dla wbudowanej karty Wi-Fi Toshiby Tecra 8200 (Windows 98 SE)

Kontekst dla Claude Code. Rozmowa i dokumentacja po polsku (`docs/`).

## Cel

Sterownik sieciowy dla Windows 98 SE do wbudowanej karty Wi-Fi Tecry 8200, z obsługą
WPA2 (docelowo WPA2-PSK z AES-CCMP). Kod piszemy od zera. Sterowniki producenta
analizujemy tylko po to, żeby zrozumieć sprzęt (interoperacyjność).

## Sprzęt (stan 20.12.2026, szczegóły w `docs/01-sprzet.md`)

- Karta: PC Card „TOSHIBA-Wireless LAN Card”, CIS manfid `0x0156`, card `0x0002`
  (Lucent/Agere, rodzina Hermes/ORiNOCO, 802.11b), identyfikator Windows
  `PCMCIA\TOSHIBA-WIRELESS_LAN_CARD-E5D7`. Wersja układu (Hermes-I czy Hermes-II) i firmware
  do odczytania.
- Siedzi w wewnętrznym gnieździe mostka TI PCI-1410 (`104C:AC50`, subsystem `12A3:AB01`,
  12A3 = Lucent), za mostkiem PCI `8086:2448`. Zewnętrzne gniazda PC Card to dwa ToPIC
  Toshiby (`1179:0617`).
- Windows nie ma dla niej sterownika (`ConfigFlags` 0x40, klasa Unknown).
- Kanał sterowania z Makiem idzie przez kartę przewodową Intel PRO/100 VE i musi działać
  niezależnie od Wi-Fi.

## Zasady prawne (obowiązkowe)

- Dekompilacja wyłącznie w celu interoperacyjności (pr. autorskie art. 75 ust. 2 pkt 3;
  ograniczenia z ust. 3).
- **Nie kopiujemy kodu producentów** (Agere/Lucent/Toshiba) ani kodu na licencjach
  niezgodnych z naszą (np. GPL ze sterownika `orinoco` w Linuksie) do nowego sterownika,
  także przepisanego 1:1. Opisujemy interfejs sprzętu własnymi słowami, potem implementujemy.
- W `vendor/` publikujemy oryginalny `agere_sta_fw.bin` 9.48 z `LICENCE.agere` i osobną
  łatkę g. Pozostałe pliki producentów, wyniki dekompilacji, odczyty PDA i złożone obrazy
  z danymi karty zostają w ignorowanym `work/`.

## Bezpieczeństwo

- **Nie zapisujemy firmware do pamięci flash karty.** Jeśli potrzebny będzie inny firmware,
  wyłącznie ładowanie do RAM karty przy starcie (znika po wyłączeniu), i dopiero po decyzji
  użytkownika.
- Nie zmieniamy domeny regulacyjnej, kanałów spoza dozwolonych ani mocy nadawania.
- Pliki z pakietów producentów to dane niezaufane: nie uruchamiać instalatorów (`*.exe`),
  rozpakowywać do osobnego katalogu w `work/`. Skrypty Pythona czytające te pliki uruchamiać
  z `python3 -I`, z katalogu repozytorium, podając ścieżki jako argumenty.
- Hasła sieci testowej trzymamy tylko w `work/` (nigdy w repozytorium ani w logach z wynikami).

## Stanowisko testowe

Przejęte z projektu `../tecra-xp-driver` (opis: `docs/03-stanowisko.md`). Agent
`C:\TRIDTEST\TAGENT.EXE` jest **wspólny** dla obu projektów: ten sam protokół i token
(`work/tecra.ini`). Zmiany agenta tylko zgodne wstecz. Pliki tego projektu na Tecrze leżą
w `C:\WIFITEST`.

- Tecra: `192.168.1.82` (stałe IP, kabel), Mac: `192.168.1.11`.
- `python3 -I tools/tecra/tecractl.py ping|info|ls|put|get|run|regexport|deploy|reboot|watch ...`

## Układ repozytorium

| Ścieżka | Zawartość |
| --- | --- |
| `docs/01-sprzet.md` | co wiemy o karcie i gnieździe, źródła publiczne, pytania otwarte |
| `docs/02-plan.md` | możliwe drogi do WPA2, architektura sterownika, etapy |
| `docs/03-stanowisko.md` | agent, `tecractl.py`, podmiana sterownika, zawieszenia |
| `docs/05-sterownik.md` | sterownik HWPA.SYS i program WIFI.EXE: stan, decyzje, kolejne kroki |
| `app/` | WIFI.EXE i HWCTL.EXE, wspólna obsługa urządzenia i DHCP |
| `drv/` | miniport NDIS 5, INF i budowanie przez `make -C drv` |
| `tools/tecra/tecractl.py` | sterowanie agentem z Maca (protokół w nagłówku) |
| `tools/tecra/agent/` | `TAGENT.EXE` (ta sama wersja 5 co w `tecra-xp-driver`), `make` |
| `tools/tecra/tridev.h` | pamięć współdzielona agenta: pierścień zdarzeń i datagramy UDP |
| `tools/tecra/fakeagent.py` | atrapa agenta do testów `tecractl.py` bez laptopa |
| `tools/tecra/bench/` | `PCIHDR.EXE` (zrzut konfiguracji PCI, tylko odczyt), `PCIW.EXE` (zapis bajtu konfiguracji PCI), `PSLIST.EXE`, `FPART.EXE`; `bench.c` (plik wyników, QPC, znaczniki); `make` |
| `lib/crt.c` | minimalny CRT (memcpy, memset itp.) dla programów bez CRT |
| `tools/pe9x.py` | kontrola i poprawki PE pod Win98 (`check-exe`, `fixup-exe`, tryby DLL) |
| `tools/mkvxd.py` | składa dynamiczny VxD (LE) z płaskiego kodu |
| `tools/le2flat.py`, `tools/ghidra/*.java` | analiza VxD i PE w Ghidrze (headless) |
| `tools/szdd.py` | rozpakowanie plików SZDD (`*._`) z pakietów |
| `work/` (ignorowany) | `tecra.ini`, wyniki (`work/results/`), pakiety producentów |

## Toolchain

MinGW-w64 i686 (`i686-w64-mingw32-gcc`), programy bez CRT, `-march=pentium2`, bez SSE w kodzie
(Win98 SE nie obsługuje niezamaskowanych wyjątków SIMD). Procesor Tecry: Pentium III-M 847 MHz.

## Konwencje

- Pewność wniosków zaznaczać: pewne / prawdopodobne / do sprawdzenia na sprzęcie.
- Przed każdym commitem pytać, w osobnym ostatnim akapicie, z listą plików. Bez push.
- Przed uruchomieniem czegoś na Tecrze napisać, co pojawi się na jej ekranie i jak długo potrwa.
