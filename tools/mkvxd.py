#!/usr/bin/env python3
"""Build a minimal dynamically loadable Windows 9x VxD (LE format) from a flat binary.

Usage: mkvxd.py <code.bin> <out.vxd> <NAME> <description> <fixup_off>[,<fixup_off>...]

code.bin is one object (code and data together) that starts with the DDB
(VxD_Desc_Block). Each fixup_off (hex) is the offset of a 32-bit absolute
address inside the object; the file holds the target offset relative to the
object start and the loader adds the object's address. The output has one
preloaded object (readable, writable, executable, 32-bit), the DDB exported
as ordinal 1 (NAME_DDB) and 4 KiB pages, like VxDs from the Microsoft linker.
Own code, written from the LE layout (same fields le2flat.py reads).
"""
import struct
import sys

PAGE = 0x1000


def main():
    src, dst, name, desc = sys.argv[1:5]
    fixups = [int(x, 16) for x in sys.argv[5].split(",")] if len(sys.argv) > 5 else []
    code = bytearray(open(src, "rb").read())
    assert code[0x0C:0x14].rstrip(b" ").decode() == name[:8], "DDB name differs from NAME"
    npages = (len(code) + PAGE - 1) // PAGE
    last = len(code) - (npages - 1) * PAGE

    le_off = 0x80
    hdr_len = 0xC4
    objtab = hdr_len
    pagemap = objtab + 24
    resnames = pagemap + 4 * npages
    modname = name.encode()
    res = bytes([len(modname)]) + modname + struct.pack("<H", 0) + b"\0"
    entry = resnames + len(res)
    ent = struct.pack("<BBHBI", 1, 3, 1, 3, 0) + b"\0"   # one 32-bit entry: obj 1 + 0 (DDB)
    fixpage = entry + len(ent)

    # fixup records per page: 32-bit offset (07), internal target, 32-bit target offset (flag 10)
    recs = [b"" for _ in range(npages)]
    for off in sorted(fixups):
        target = struct.unpack_from("<I", code, off)[0]
        struct.pack_into("<I", code, off, 0)
        pg = off // PAGE
        recs[pg] += struct.pack("<BBhBI", 0x07, 0x10, off - pg * PAGE, 1, target)
    fp = []
    acc = 0
    for r in recs:
        fp.append(acc)
        acc += len(r)
    fp.append(acc)
    fixrec = fixpage + 4 * (npages + 1)
    imp = fixrec + acc                                   # import tables: empty
    loader_end = imp
    datapages = (le_off + loader_end + PAGE - 1) // PAGE * PAGE
    nonres_off = datapages + len(code)
    ddbname = (name + "_DDB").encode()
    nonres = (bytes([len(desc)]) + desc.encode() + struct.pack("<H", 0)
              + bytes([len(ddbname)]) + ddbname + struct.pack("<H", 1) + b"\0")

    h = bytearray(hdr_len)
    def put(o, v):
        struct.pack_into("<I", h, o, v)
    h[0:2] = b"LE"
    put(0x08, 0x00040002)            # CPU 386, OS Windows 386
    put(0x10, 0x00038000)            # module flags as in VxDs (tvdd9910.vxd)
    put(0x14, npages)
    put(0x28, PAGE)
    put(0x2C, last)
    put(0x30, imp - fixpage)         # fixup section size
    put(0x38, fixpage - objtab)      # loader section size
    put(0x40, objtab)
    put(0x44, 1)
    put(0x48, pagemap)
    put(0x58, resnames)
    put(0x5C, entry)
    put(0x68, fixpage)
    put(0x6C, fixrec)
    put(0x70, imp)
    put(0x78, imp)
    put(0x80, datapages)
    put(0x84, npages)
    put(0x88, nonres_off)
    put(0x8C, len(nonres))
    put(0xC0, 0x04000000)            # DDK 4.0, device ID 0 (undefined, dynamic)

    obj = struct.pack("<6I", npages * PAGE, 0, 0x2047, 1, npages, 0)
    pm = b"".join(bytes([(k >> 16) & 0xFF, (k >> 8) & 0xFF, k & 0xFF, 0]) for k in range(1, npages + 1))

    mz = bytearray(le_off)
    mz[0:2] = b"MZ"
    struct.pack_into("<HHHHHHHH", mz, 2, 0x90, 3, 0, 4, 0, 0xFFFF, 0, 0xB8)
    struct.pack_into("<H", mz, 0x18, 0x40)
    struct.pack_into("<I", mz, 0x3C, le_off)

    out = bytearray(mz) + h + obj + pm + res + ent
    out += b"".join(struct.pack("<I", x) for x in fp) + b"".join(recs)
    assert len(out) == le_off + loader_end, (len(out), le_off + loader_end)
    out += bytes(datapages - len(out)) + code + nonres
    open(dst, "wb").write(out)
    print(f"{dst}: {len(out)} B, {npages} page(s), {len(fixups)} fixup(s)")


if __name__ == "__main__":
    main()
