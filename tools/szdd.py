#!/usr/bin/env python3
"""Expand Microsoft COMPRESS.EXE 'SZDD' files (LZSS, 4 KiB window).

Usage: szdd.py <in_dir> <out_dir>
Every *._ file (last char of extension is '_') whose header is SZDD is
expanded; the missing last character of the name is taken from the header.
"""
import os
import sys

MAGIC = b"SZDD\x88\xf0\x27\x33"


def expand(data: bytes) -> bytes:
    if data[:8] != MAGIC:
        raise ValueError("not SZDD")
    if data[8:9] != b"A":
        raise ValueError("unsupported mode %r" % data[8:9])
    out_len = int.from_bytes(data[10:14], "little")
    win = bytearray(b" " * 4096)
    pos = 4096 - 16
    src = 14
    out = bytearray()
    n = len(data)
    while src < n and len(out) < out_len:
        flags = data[src]
        src += 1
        for bit in range(8):
            if src >= n or len(out) >= out_len:
                break
            if flags & (1 << bit):
                c = data[src]
                src += 1
                out.append(c)
                win[pos] = c
                pos = (pos + 1) & 0xFFF
            else:
                if src + 1 >= n:
                    break
                lo, hi = data[src], data[src + 1]
                src += 2
                mpos = lo | ((hi & 0xF0) << 4)
                mlen = (hi & 0x0F) + 3
                for i in range(mlen):
                    c = win[(mpos + i) & 0xFFF]
                    out.append(c)
                    win[pos] = c
                    pos = (pos + 1) & 0xFFF
    return bytes(out[:out_len])


def main():
    src_dir, dst_dir = sys.argv[1], sys.argv[2]
    os.makedirs(dst_dir, exist_ok=True)
    for name in sorted(os.listdir(src_dir)):
        path = os.path.join(src_dir, name)
        with open(path, "rb") as f:
            data = f.read()
        if data[:8] == MAGIC and name.endswith("_"):
            last = chr(data[9]) if data[9] else ""
            out_name = (name[:-1] + last).lower()
            res = expand(data)
            with open(os.path.join(dst_dir, out_name), "wb") as f:
                f.write(res)
            print(f"{name:16s} -> {out_name:16s} {len(res):8d} B")
        else:
            with open(os.path.join(dst_dir, name.lower()), "wb") as f:
                f.write(data)


if __name__ == "__main__":
    main()
