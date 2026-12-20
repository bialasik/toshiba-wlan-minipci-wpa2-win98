#!/usr/bin/env python3
"""Flatten a Windows 9x VxD (LE format) into a raw image with fixups applied.

Usage: le2flat.py <in.vxd> <out.bin> [base_hex]
Objects are laid out one after another from base (default 0xC0000000), each
aligned to 4 KiB. Prints the object map, entry table and the DDB address so the
raw image can be imported into Ghidra as x86:LE:32 at the same base.
"""
import struct
import sys


def main():
    src, dst = sys.argv[1], sys.argv[2]
    base = int(sys.argv[3], 16) if len(sys.argv) > 3 else 0xC0000000
    d = open(src, "rb").read()
    le = struct.unpack_from("<I", d, 0x3C)[0]
    assert d[le:le + 2] == b"LE", "not LE"
    H = lambda fmt, off: struct.unpack_from(fmt, d, le + off)[0]
    page_size = H("<I", 0x28)
    last_page = H("<I", 0x2C)
    obj_tab = le + H("<I", 0x40)
    n_obj = H("<I", 0x44)
    page_map = le + H("<I", 0x48)
    res_names = le + H("<I", 0x58)
    entry_tab = le + H("<I", 0x5C)
    fix_page = le + H("<I", 0x68)
    fix_rec = le + H("<I", 0x6C)
    data_pages = H("<I", 0x80)
    n_pages = H("<I", 0x14)

    objs = []
    cur = base
    for i in range(n_obj):
        vsize, reloc_base, flags, pmi, pmc, _ = struct.unpack_from("<6I", d, obj_tab + i * 24)
        objs.append(dict(idx=i + 1, vsize=vsize, flags=flags, pmi=pmi, pmc=pmc, addr=cur))
        cur += (vsize + 0xFFF) & ~0xFFF
    total = cur - base
    img = bytearray(total)

    # LE page map entries: 4 bytes, page number in bytes 1..3 (big-endian-ish 24-bit) for LE
    def page_file_off(pnum):  # pnum 1-based logical page
        e = d[page_map + (pnum - 1) * 4: page_map + (pnum - 1) * 4 + 4]
        phys = (e[0] << 16) | (e[1] << 8) | e[2]
        return data_pages + (phys - 1) * page_size, phys

    for o in objs:
        for j in range(o["pmc"]):
            pnum = o["pmi"] + j
            off, phys = page_file_off(pnum)
            size = last_page if phys == n_pages else page_size
            chunk = d[off:off + size]
            dst_off = o["addr"] - base + j * page_size
            img[dst_off:dst_off + len(chunk)] = chunk

    # fixups
    nfix = 0
    for o in objs:
        for j in range(o["pmc"]):
            pnum = o["pmi"] + j
            start = struct.unpack_from("<I", d, fix_page + (pnum - 1) * 4)[0]
            end = struct.unpack_from("<I", d, fix_page + pnum * 4)[0]
            p = fix_rec + start
            pend = fix_rec + end
            page_va = o["addr"] + j * page_size
            while p < pend:
                src_t = d[p]; flg = d[p + 1]; p += 2
                multi = src_t & 0x20
                if multi:
                    cnt = d[p]; p += 1
                else:
                    srcoff = struct.unpack_from("<h", d, p)[0]; p += 2
                ttype = flg & 3
                if ttype != 0:
                    raise SystemExit(f"unsupported fixup target type {ttype}")
                if flg & 0x40:
                    tobj = struct.unpack_from("<H", d, p)[0]; p += 2
                else:
                    tobj = d[p]; p += 1
                stype = src_t & 0x0F
                if stype == 2:  # 16-bit selector: no offset
                    toff = 0
                elif flg & 0x10:
                    toff = struct.unpack_from("<I", d, p)[0]; p += 4
                else:
                    toff = struct.unpack_from("<H", d, p)[0]; p += 2
                target = objs[tobj - 1]["addr"] + toff
                offs = []
                if multi:
                    for _ in range(cnt):
                        offs.append(struct.unpack_from("<h", d, p)[0]); p += 2
                else:
                    offs.append(srcoff)
                for so in offs:
                    va = page_va + so
                    io = va - base
                    if stype == 7:  # 32-bit offset
                        if 0 <= io <= len(img) - 4:
                            struct.pack_into("<I", img, io, target & 0xFFFFFFFF)
                    elif stype == 8:  # 32-bit self-relative
                        if 0 <= io <= len(img) - 4:
                            struct.pack_into("<I", img, io, (target - (va + 4)) & 0xFFFFFFFF)
                    elif stype == 5:  # 16-bit offset
                        if 0 <= io <= len(img) - 2:
                            struct.pack_into("<H", img, io, target & 0xFFFF)
                    nfix += 1

    open(dst, "wb").write(img)
    print(f"base {base:#x} size {total:#x} fixups {nfix}")
    for o in objs:
        print(f"  obj{o['idx']} {o['addr']:#x} vsize {o['vsize']:#x} flags {o['flags']:#x}")
    # resident names + entry table (first bundle only is enough for VxDs: DDB)
    p = res_names
    while d[p]:
        l = d[p]; name = d[p + 1:p + 1 + l].decode("latin1"); ordn = struct.unpack_from("<H", d, p + 1 + l)[0]
        print(f"  name {ordn}: {name}")
        p += 3 + l
    cnt = d[entry_tab]; btype = d[entry_tab + 1]
    if cnt and btype == 3:
        eobj = struct.unpack_from("<H", d, entry_tab + 2)[0]
        q = entry_tab + 4
        for k in range(cnt):
            fl = d[q]; off = struct.unpack_from("<I", d, q + 1)[0]; q += 5
            print(f"  entry {k + 1}: obj{eobj}+{off:#x} = {objs[eobj - 1]['addr'] + off:#x} (DDB)")


if __name__ == "__main__":
    main()
