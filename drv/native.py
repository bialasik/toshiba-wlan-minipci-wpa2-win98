"""Oznacza rezydentne sekcje miniportu x86 i przelicza sumę PE."""
import struct
import sys
from pathlib import Path

path = Path(sys.argv[1])
data = bytearray(path.read_bytes())
pe, = struct.unpack_from("<I", data, 60)
cpu, count = struct.unpack_from("<HH", data, pe+4)
size, = struct.unpack_from("<H", data, pe+20)
opt = pe+24
if (cpu != 0x14c or struct.unpack_from("<III", data, opt+28) != (0x10000, 512, 512)
        or struct.unpack_from("<H", data, opt+68)[0] != 1
        or not struct.unpack_from("<I", data, opt+136)[0]):
    sys.exit("Niepoprawny format miniportu")
# Przy wyrównaniu 512 B zachowujemy położenie sekcji w pliku równe RVA.
# GNU ld pomija zawartość .bss i przesuwa w pliku .idata oraz .reloc.
original = data
data = bytearray(original[:struct.unpack_from("<I", original, opt+60)[0]])
for i in range(count):
    off = opt+size+40*i
    virtual, rva, raw, pos = struct.unpack_from("<IIII", original, off+8)
    if rva < len(data) or rva % 512 or raw % 512 or pos+raw > len(original):
        sys.exit("Niepoprawne sekcje PE")
    data.extend(bytes(rva-len(data)))
    if raw:
        data.extend(original[pos:pos+raw])
        struct.pack_into("<I", data, off+20, rva)
    flags, = struct.unpack_from("<I", data, off+36)
    if not raw and virtual and flags & 0x80:
        raw = (virtual+511) & ~511
        data.extend(bytes(raw))
        struct.pack_into("<II", data, off+16, raw, rva)
        flags = (flags & ~0x80) | 0x40
        initialized, uninitialized = struct.unpack_from("<II", data, opt+8)
        struct.pack_into("<II", data, opt+8, initialized+raw, uninitialized-raw)
    if not flags & 0x02000000:
        flags |= 0x08000000  # IMAGE_SCN_MEM_NOT_PAGED
    if data[off:off+6] == b".idata":
        flags |= 0x80000000
    struct.pack_into("<I", data, off+36, flags)
struct.pack_into("<I", data, opt+64, 0)
total = sum(v for v, in struct.iter_unpack("<H", data))
while total >> 16:
    total = (total & 65535) + (total >> 16)
struct.pack_into("<I", data, opt+64, total+len(data))
path.write_bytes(data)
