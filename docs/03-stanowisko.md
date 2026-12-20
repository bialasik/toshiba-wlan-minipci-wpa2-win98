# Stanowisko testowe

Przejęte z projektu `../tecra-xp-driver` (tam pełny opis: `docs-pl/05-testy-na-tecrze.md`).
Tutaj to, co potrzebne do pracy nad sterownikiem Wi-Fi.

## Elementy

| Element | Gdzie | Rola |
| --- | --- | --- |
| `tecractl.py` | Mac, `tools/tecra/` | Python, tylko biblioteka standardowa. Każde wywołanie otwiera port TCP 7099, czeka na agenta i wykonuje polecenie; `watch` odbiera puls i zdarzenia po UDP 7100 i zapisuje je w `work/results/` |
| `TAGENT.EXE` | Tecra, `C:\TRIDTEST\` | agent w wersji 5, wspólny z projektem grafiki; startuje z systemem (`HKLM\...\Run`, wartość `TridAgent`) i sam łączy się z Makiem |
| `fakeagent.py` | Mac | atrapa agenta do sprawdzania `tecractl.py` bez laptopa |
| `work/tecra.ini` | Mac | adresy, porty i token (ten sam co w `tecra-xp-driver`) |

Agent jest wspólny, więc:
- nie przebudowujemy go bez potrzeby; zmiany muszą zostać zgodne wstecz z `tecractl.py`
  z obu projektów (polecenia `HALMODE`, `STATS`, `HALEVENTS` zostają);
- po zawieszeniu agent ustawia też tryb `orig` HAL-a grafiki (nieszkodliwe dla tego projektu).

## Polecenia

```
python3 -I tools/tecra/tecractl.py ping
python3 -I tools/tecra/tecractl.py info
python3 -I tools/tecra/tecractl.py ls 'C:\WIFITEST\*'
python3 -I tools/tecra/tecractl.py put build/x.exe 'C:\WIFITEST\X.EXE'
python3 -I tools/tecra/tecractl.py run --timeout 60 --cwd 'C:\WIFITEST' -- 'C:\WIFITEST\X.EXE' arg
python3 -I tools/tecra/tecractl.py regexport 'HKEY_LOCAL_MACHINE\Enum\PCMCIA' work/results/hw/pcmcia.reg
python3 -I tools/tecra/tecractl.py deploy build/x.sys 'C:\WINDOWS\SYSTEM\X.SYS'
python3 -I tools/tecra/tecractl.py reboot
python3 -I tools/tecra/tecractl.py watch -v --seconds 10
```

`regexport` uruchamia `REGEDIT.EXE /e` (tylko odczyt, nic nie widać na ekranie) i pobiera plik
w kodowaniu cp1250. `deploy` wysyła plik jako `*.NEW`, dopisuje zamianę do
`C:\WINDOWS\WININIT.INI` (`[rename]`), restartuje Tecrę i sprawdza skrót pliku po starcie.
Tak podmienia się sterownik załadowany przez system.

`run --guard` tworzy na czas programu znacznik `C:\TRIDTEST\RUNNING`. Jeśli Tecra się zawiesi,
agent po starcie zgłosi to w powitaniu („PO ZAWIESZENIU”).

## Zawieszenia sterownika

Zawieszenie w sterowniku sieci zatrzyma cały system. Wtedy:
1. `tecractl.py watch -v --seconds 6`: brak pulsu przy odpowiadającym pingu oznacza
   zawieszony system.
2. Poprosić użytkownika o twardy restart (przytrzymanie zasilania).
3. Gdyby nowy sterownik zawieszał system już przy starcie: menu startowe Windows 98 (F8),
   tryb awaryjny, usunięcie sterownika albo `scanreg /restore`. Przed pierwszą instalacją
   sterownika zrobić kopię rejestru (`scanreg /backup` lub kopia `SYSTEM.DAT`/`USER.DAT`).

## Sieć

- Tecra `192.168.1.82` (stałe IP, kabel), Mac `192.168.1.11` (Wi-Fi).
- Tecra po starcie potrafi długo nie znaleźć Maca, dopóki Mac sam się nie odezwie;
  `tecractl.py` w czasie czekania pinguje Tecrę co 2 s.
- Kanał sterowania zostaje na kablu przez cały projekt. Interfejs Wi-Fi Tecry nie może
  przejąć trasy do `192.168.1.0/24`, chyba że celowo.

## Pomiary

Licznik cykli na Tecrze stoi, gdy procesor śpi, a Pentium III-M zmienia częstotliwość
(SpeedStep). Czas mierzymy `QueryPerformanceCounter` (`bench.c`: `now()`, `us()`), testy
na zasilaczu.
