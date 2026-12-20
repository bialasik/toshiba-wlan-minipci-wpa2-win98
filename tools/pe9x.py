#!/usr/bin/env python3
"""Krok po linkowaniu i kontrola DLL-a HAL dla Windows 98.

  pe9x.py fixup PLIK    ustawia IMAGE_SCN_MEM_SHARED na każdej sekcji poza odrzucanymi
                        (.reloc): HAL musi być we wspólnym obszarze 0x80000000-0xBFFFFFFF
                        i współdzielony przez wszystkie procesy, jak oryginalny trid9910.dll;
                        sekcji z tablicą adresów importów (IAT) daje prawo zapisu, bo wpisuje
                        do niej loader (GNU ld robi .idata tylko do odczytu, oryginał ma RW)
  pe9x.py check PLIK    sprawdza wymagania Win98 (wzór: oryginał, docs/04-building-for-win98.md);
                        kod wyjścia 1, gdy coś się nie zgadza
  pe9x.py fixup-exe PLIK  dla zwykłego programu: tylko prawo zapisu dla sekcji z IAT
  pe9x.py check-exe PLIK  to samo co check dla zwykłego programu Win98 (agent, programy testowe):
                        bez wymagań HAL-a (wspólny obszar, SHARED, eksport DriverInit)
  pe9x.py fixup-icd PLIK  dla sterownika OpenGL (tridgl.dll): zwykła biblioteka ładowana
                        w procesie aplikacji, bez SHARED; tylko prawo zapisu dla sekcji z IAT
  pe9x.py check-icd PLIK  wymagania Win98 dla ICD: baza poniżej 0x80000000, bez SHARED,
                        importy także z msvcrt.dll, eksporty Drv*
  pe9x.py fixup-cfg PLIK, check-cfg PLIK
                        to samo dla zakładki właściwości ekranu (cfg/tridcfg.dll): prywatna
                        biblioteka, importy także z comctl32.dll, eksporty DllGetClassObject
                        i DllCanUnloadNow
  pe9x.py check-imports PLIK KATALOG
                        czy każda importowana funkcja istnieje w bibliotece o tej nazwie
                        w KATALOGU (np. kopie KERNEL32.DLL, MSVCRT.DLL z Tecry)

Uruchamiać przez python3 -I. Bez zależności poza biblioteką standardową.
"""
import struct
import sys

SCN_DISCARDABLE = 0x02000000
SCN_SHARED = 0x10000000
SCN_WRITE = 0x80000000

# Biblioteki, z których importuje oryginał (wszystkie są w Win98); msvcrt i api-ms-win-*
# oznaczałyby zależność od CRT, której nie chcemy.
ALLOWED_DLLS = {"kernel32.dll", "user32.dll", "advapi32.dll", "gdi32.dll", "ddraw.dll", "winmm.dll"}
REQUIRED_EXPORTS = {"DriverInit"}
# Programy testowe i agent mogą dodatkowo korzystać z Winsocka 1.1, OpenGL (GLBENCH) oraz COM
# i powłoki (MKLINK: CoCreateInstance, SHGetSpecialFolderLocation, są w Win95/98).
ALLOWED_DLLS_EXE = ALLOWED_DLLS | {"wsock32.dll", "opengl32.dll", "ole32.dll", "shell32.dll"}
# ICD OpenGL: rdzeń Mesy potrzebuje biblioteki C; msvcrt.dll jest w Win98 (wersja 6.x),
# zgodność funkcji sprawdza check-imports na kopiach bibliotek z Tecry.
ALLOWED_DLLS_ICD = ALLOWED_DLLS | {"msvcrt.dll"}
# Zakładka właściwości ekranu (cfg/tridcfg.dll): rozszerzenie powłoki w procesie panelu
# sterowania, strony arkusza z comctl32.dll.
ALLOWED_DLLS_CFG = ALLOWED_DLLS | {"comctl32.dll"}
REQUIRED_EXPORTS_CFG = {"DllGetClassObject", "DllCanUnloadNow"}
REQUIRED_EXPORTS_ICD = {"DrvCopyContext", "DrvCreateContext", "DrvCreateLayerContext",
                        "DrvDeleteContext", "DrvDescribeLayerPlane", "DrvDescribePixelFormat",
                        "DrvGetLayerPaletteEntries", "DrvGetProcAddress", "DrvReleaseContext",
                        "DrvRealizeLayerPalette", "DrvSetContext", "DrvSetLayerPaletteEntries",
                        "DrvSetPixelFormat", "DrvShareLists", "DrvSwapBuffers",
                        "DrvSwapLayerBuffers", "DrvValidateVersion"}


class PE:
    def __init__(self, data):
        self.d = data
        if data[:2] != b"MZ":
            raise ValueError("brak nagłówka MZ")
        self.pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[self.pe:self.pe + 4] != b"PE\0\0":
            raise ValueError("brak sygnatury PE")
        (self.machine, self.nsec, _, _, _, self.optsz, self.chars) = struct.unpack_from("<HHIIIHH", data, self.pe + 4)
        self.opt = self.pe + 24
        self.magic = struct.unpack_from("<H", data, self.opt)[0]
        if self.magic != 0x10B:
            raise ValueError("to nie jest PE32 (32-bit)")
        o = self.opt
        self.base, self.salign, self.falign = struct.unpack_from("<III", data, o + 28)
        self.osver = struct.unpack_from("<HH", data, o + 40)
        self.subver = struct.unpack_from("<HH", data, o + 48)
        self.size_image = struct.unpack_from("<I", data, o + 56)[0]
        self.subsystem, self.dllchars = struct.unpack_from("<HH", data, o + 68)
        ndd = struct.unpack_from("<I", data, o + 92)[0]
        self.dirs = [struct.unpack_from("<II", data, o + 96 + 8 * i) for i in range(ndd)]
        self.sec_off = o + self.optsz
        self.sections = []
        for i in range(self.nsec):
            p = self.sec_off + 40 * i
            name, vsize, va, rsize, rptr = struct.unpack_from("<8sIIII", data, p)
            chars = struct.unpack_from("<I", data, p + 36)[0]
            self.sections.append({"name": name.rstrip(b"\0").decode("latin1"), "va": va, "vsize": vsize,
                                  "rptr": rptr, "rsize": rsize, "chars": chars, "hdr": p})

    def dir(self, i):
        return self.dirs[i] if i < len(self.dirs) else (0, 0)

    def off(self, rva):
        for s in self.sections:
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["rsize"]):
                return rva - s["va"] + s["rptr"]
        raise ValueError("RVA %#x poza sekcjami" % rva)

    def cstr(self, rva):
        p = self.off(rva)
        return self.d[p:self.d.index(b"\0", p)].decode("latin1")

    def imports(self):
        va, size = self.dir(1)
        out = {}
        if not size:
            return out
        p = self.off(va)
        while True:
            olt, _, _, name, iat = struct.unpack_from("<IIIII", self.d, p)
            if not name:
                break
            funcs = []
            q = self.off(olt or iat)
            while True:
                t = struct.unpack_from("<I", self.d, q)[0]
                if not t:
                    break
                funcs.append("#%d" % (t & 0xFFFF) if t & 0x80000000 else self.cstr(t + 2))
                q += 4
            out[self.cstr(name)] = funcs
            p += 20
        return out

    def exports(self):
        va, size = self.dir(0)
        if not size:
            return []
        e = self.off(va)
        nnames, _, anames = struct.unpack_from("<III", self.d, e + 24)
        return [self.cstr(struct.unpack_from("<I", self.d, self.off(anames) + 4 * i)[0]) for i in range(nnames)]


    def section_of(self, rva):
        for s in self.sections:
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["rsize"]):
                return s
        return None

    def iat_section(self):
        va, size = self.dir(12)
        if not size:
            va, size = self.dir(1)
        return self.section_of(va) if size else None


def cmd_fixup(path, kind="hal"):
    data = bytearray(open(path, "rb").read())
    pe = PE(bytes(data))
    iat = pe.iat_section()
    exe = kind != "hal"
    for s in pe.sections:
        if s["chars"] & SCN_DISCARDABLE:
            continue
        chars = s["chars"] | (0 if exe else SCN_SHARED) | (SCN_WRITE if s is iat else 0)
        struct.pack_into("<I", data, s["hdr"] + 36, chars)
    open(path, "wb").write(data)
    if exe:
        print("%s: IAT zapisywalna w %s" % (path, iat["name"] if iat else "-"))
    else:
        print("%s: sekcje współdzielone: %s; IAT zapisywalna w %s" % (
            path, " ".join(s["name"] for s in pe.sections if not s["chars"] & SCN_DISCARDABLE),
            iat["name"] if iat else "-"))
    return 0


def cmd_check(path, kind="hal"):
    pe = PE(open(path, "rb").read())
    errors = []
    exe = kind == "exe"

    def need(cond, msg):
        if not cond:
            errors.append(msg)

    need(pe.machine == 0x14C, "maszyna %#x zamiast i386 (0x14c)" % pe.machine)
    if exe:
        need(not pe.chars & 0x2000, "flaga DLL w nagłówku programu")
    else:
        need(pe.chars & 0x2000, "brak flagi DLL w nagłówku")
    need(pe.osver[0] <= 4, "wersja systemu %d.%d: Win98 wymaga <= 4.x" % pe.osver)
    need(pe.subver[0] == 4, "wersja podsystemu %d.%d: Win98 wymaga 4.x" % pe.subver)
    need(pe.subsystem in (2, 3), "podsystem %d (oczekiwany GUI 2 albo konsola 3)" % pe.subsystem)
    if kind == "hal":
        need(0x80000000 <= pe.base and pe.base + pe.size_image <= 0xC0000000,
             "baza %#x+%#x poza wspólnym obszarem 0x80000000-0xBFFFFFFF" % (pe.base, pe.size_image))
    elif kind in ("icd", "cfg"):
        need(0x00400000 <= pe.base and pe.base + pe.size_image <= 0x80000000,
             "baza %#x+%#x poza prywatnym obszarem procesu" % (pe.base, pe.size_image))
    need(pe.salign == 0x1000, "wyrównanie sekcji %#x (oczekiwane 0x1000)" % pe.salign)
    need(pe.falign >= 0x200, "wyrównanie w pliku %#x (Win9x: co najmniej 0x200)" % pe.falign)
    if not exe:
        need(pe.dir(5)[1] > 0, "brak relokacji (.reloc)")
    need(pe.dir(9)[1] == 0, "katalog TLS: Win9x nie obsługuje statycznego TLS w ładowanych DLL")
    iat = pe.iat_section()
    need(iat is None or iat["chars"] & SCN_WRITE, "sekcja z IAT (%s) bez prawa zapisu" % (iat or {}).get("name"))
    for s in pe.sections:
        if not s["chars"] & SCN_DISCARDABLE and kind == "hal":
            need(s["chars"] & SCN_SHARED, "sekcja %s bez flagi SHARED" % s["name"])
        if kind in ("icd", "cfg"):
            need(not s["chars"] & SCN_SHARED, "sekcja %s współdzielona między procesami" % s["name"])
        need(s["rsize"] % pe.falign == 0, "sekcja %s: rozmiar w pliku niewyrównany" % s["name"])
    allowed = {"hal": ALLOWED_DLLS, "exe": ALLOWED_DLLS_EXE, "icd": ALLOWED_DLLS_ICD,
               "cfg": ALLOWED_DLLS_CFG}[kind]
    imps = pe.imports()
    for dll in imps:
        need(dll.lower() in allowed, "import z %s (dozwolone: %s)" % (dll, ", ".join(sorted(allowed))))
    exps = set(pe.exports())
    required = {"hal": REQUIRED_EXPORTS, "exe": set(), "icd": REQUIRED_EXPORTS_ICD,
                "cfg": REQUIRED_EXPORTS_CFG}[kind]
    for name in sorted(required):
        need(name in exps, "brak eksportu %s" % name)

    print("%s: baza %#x, rozmiar %#x, system %d.%d, podsystem %d %d.%d" %
          ((path, pe.base, pe.size_image) + pe.osver + (pe.subsystem,) + pe.subver))
    for s in pe.sections:
        flags = "".join(f for b, f in [(0x20000000, "X"), (0x40000000, "R"), (0x80000000, "W"),
                                       (SCN_SHARED, "S"), (SCN_DISCARDABLE, "D")] if s["chars"] & b)
        print("  %-8s va %#08x rozmiar %#07x %s" % (s["name"], s["va"], s["vsize"], flags))
    for dll, funcs in imps.items():
        print("  import %s: %s" % (dll, " ".join(funcs)))
    print("  eksport: %s" % " ".join(sorted(exps)))
    for e in errors:
        print("BŁĄD: " + e)
    print("OK: spełnia wymagania Win98" if not errors else "%d błędów" % len(errors))
    return 1 if errors else 0


def cmd_check_imports(path, libdir):
    import os
    pe = PE(open(path, "rb").read())
    files = {f.lower(): os.path.join(libdir, f) for f in os.listdir(libdir)}
    missing = 0
    for dll, funcs in pe.imports().items():
        lib = files.get(dll.lower())
        if not lib:
            print("BŁĄD: brak %s w %s" % (dll, libdir))
            missing += 1
            continue
        have = set(PE(open(lib, "rb").read()).exports())
        bad = [f for f in funcs if not f.startswith("#") and f not in have]
        print("  %s: %d funkcji, brakuje %d%s" % (dll, len(funcs), len(bad),
                                                 (": " + " ".join(bad)) if bad else ""))
        missing += len(bad)
    print("OK: wszystkie importy istnieją" if not missing else "%d brakujących importów" % missing)
    return 1 if missing else 0


def main(argv):
    if len(argv) == 4 and argv[1] == "check-imports":
        return cmd_check_imports(argv[2], argv[3])
    modes = {"fixup": ("fixup", "hal"), "fixup-exe": ("fixup", "exe"), "fixup-icd": ("fixup", "icd"),
             "fixup-cfg": ("fixup", "cfg"), "check": ("check", "hal"), "check-exe": ("check", "exe"),
             "check-icd": ("check", "icd"), "check-cfg": ("check", "cfg")}
    if len(argv) != 3 or argv[1] not in modes:
        print(__doc__)
        return 2
    op, kind = modes[argv[1]]
    if op == "fixup":
        return cmd_fixup(argv[2], kind)
    return cmd_check(argv[2], kind)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
