#!/usr/bin/env python3
"""Obraz firmware Hermes-I do załadowania do RAM karty (tools/tecra/bench/fwram.c).

  python3 -I tools/hermesfw.py PLIK-HFW WYNIK-PDA OBRAZ [ŁATKA]

PLIK-HFW   firmware w formacie HFW000: nagłówek 48 bajtów (start, liczba bloków, przesunięcia
           tabel), bloki {adres u32, długość u16, dane}, tabela pól danych fabrycznych
           {numer, adres, długość} po u32
WYNIK-PDA  plik z FWRAM.EXE ... pda: dane fabryczne {liczba słów razem z numerem, numer, dane}
ŁATKA      wiersze „adres stare nowe” szesnastkowo (adres bajtowy w RAM karty, słowa 16-bitowe),
           # zaczyna komentarz; stara wartość musi się zgadzać, pól danych fabrycznych nie wolno ruszać
OBRAZ      HRAM, start u32, liczba bloków u32, bloki {adres u32, długość u32, dane}

Dane fabryczne z karty (kalibracja nadajnika, kanały, MAC) wchodzą w pola firmware. Pole nadajnika
bez danych z karty przerywa pracę. Obraz zawiera MAC i numer seryjny: trzymać tylko w work/.
"""
import struct
import sys

RAM = (0x1EF000, 0x1FEC00)
DEFAULTS = {0x0160: bytes(28)}          # strojenie VCO: zera = domyślne
KEEP = {0x0161}                         # wzmocnienie odbiornika: obraz ma już wartości domyślne
REQUIRED = {0x0101, 0x0103, 0x0104, 0x0105, 0x0110, 0x0120, 0x0130, 0x0140, 0x0150}


def parse_hfw(d):
    if d[:6] != b"HFW000":
        raise SystemExit("to nie jest plik HFW000")
    hs, entry, n, blk, pdr = struct.unpack_from("<H4I", d, 6)
    blocks, p = [], hs + blk
    for _ in range(n):
        a, size = struct.unpack_from("<IH", d, p)
        p += 6
        if not (RAM[0] <= a and a + size <= RAM[1]) or p + size > len(d) or (a | size) & 1:
            raise SystemExit(f"blok {a:06x} poza RAM albo uciety")
        blocks.append([a, bytearray(d[p:p + size])])
        p += size
    fields, p = [], hs + pdr
    while p + 12 <= len(d):
        i, a, size = struct.unpack_from("<3I", d, p)
        p += 12
        if not i:
            return entry, blocks, fields
        fields.append((i, a, size))
    raise SystemExit("tabela pol bez konca")


def parse_pda(text):
    w = [int(x, 16) for line in text.splitlines() if line.startswith("PDA ") for x in line[4:].split()]
    items, i = {}, 0
    while i + 1 < len(w) and w[i + 1]:
        n, t = w[i], w[i + 1]
        if n < 1 or i + 1 + n > len(w) or t in items:
            raise SystemExit(f"dane fabryczne uszkodzone przy slowie {i}")
        items[t] = struct.pack(f"<{n - 1}H", *w[i + 2:i + 1 + n])
        i += 1 + n
    return items


def plug(blocks, fields, pda):
    done = []
    for i, a, size in fields:
        data = pda.get(i, DEFAULTS.get(i))
        if data is None:
            if i in REQUIRED:
                raise SystemExit(f"brak danych karty dla pola {i:04x}")
            done.append((i, a, size, "bez zmian"))
            continue
        if len(data) != size:
            raise SystemExit(f"pole {i:04x}: karta {len(data)} B, firmware {size} B")
        for b, mem in blocks:
            if b <= a and a + size <= b + len(mem):
                mem[a - b:a - b + size] = data
                break
        else:
            raise SystemExit(f"pole {i:04x} poza blokami")
        done.append((i, a, size, "z karty" if i in pda else "domyslne"))
    return done


def patch(blocks, fields, text):
    taken = {x for _, a, n in fields for x in range(a, a + n)}
    seen = set()
    for no, line in enumerate(text.splitlines(), 1):
        w = line.split("#")[0].split()
        if not w:
            continue
        if len(w) != 3:
            raise SystemExit(f"latka, wiersz {no}: adres stare nowe")
        a, old, new = (int(x, 16) for x in w)
        if a & 1 or a in seen or {a, a + 1} & taken or (old | new) >> 16:
            raise SystemExit(f"latka, wiersz {no}: niedozwolony adres albo wartosc")
        for b, mem in blocks:
            if b <= a and a + 2 <= b + len(mem):
                if struct.unpack_from("<H", mem, a - b)[0] != old:
                    raise SystemExit(f"latka, wiersz {no}: pod {a:06x} jest inna wartosc")
                struct.pack_into("<H", mem, a - b, new)
                break
        else:
            raise SystemExit(f"latka, wiersz {no}: {a:06x} poza blokami")
        seen.add(a)
    return len(seen)


def build(entry, blocks):
    return b"HRAM" + struct.pack("<2I", entry, len(blocks)) + b"".join(
        struct.pack("<2I", a, len(m)) + bytes(m) for a, m in blocks)


def main():
    if len(sys.argv) not in (4, 5):
        raise SystemExit(__doc__)
    src = open(sys.argv[1], "rb").read()
    entry, blocks, fields = parse_hfw(src)
    orig = [(a, bytes(m)) for a, m in blocks]
    pda = parse_pda(open(sys.argv[2], encoding="cp1250").read())
    done = plug(blocks, fields, pda)
    inside = {x for i, a, n, how in done if how != "bez zmian" for x in range(a, a + n)}
    for (a, old), (_, new) in zip(orig, blocks):    # zmienione wolno tylko pola danych
        if any(o != n and a + k not in inside for k, (o, n) in enumerate(zip(old, new))):
            raise SystemExit("zmiana poza polami danych fabrycznych")
    changed = patch(blocks, fields, open(sys.argv[4], encoding="utf-8").read()) if len(sys.argv) == 5 else 0
    open(sys.argv[3], "wb").write(build(entry, blocks))
    for i, a, n, how in done:
        print(f"  pole {i:08x} @ {a:06x} {n:3} B: {how}")
    print(f"start {entry:06x}, blokow {len(blocks)}, kanaly {pda[0x104].hex()}, zmienionych slow {changed}")


if __name__ == "__main__":
    main()
