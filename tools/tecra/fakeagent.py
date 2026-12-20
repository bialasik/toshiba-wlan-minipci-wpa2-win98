#!/usr/bin/env python3
"""fakeagent.py: atrapa agenta Tecry do sprawdzania tecractl.py bez laptopa.

Mówi tym samym protokołem co tools/tecra/agent (opis w nagłówku tecractl.py). Dysk C:
to katalog podany w --root; C:\\WINDOWS\\SYSTEM jest tam zakładany na starcie. RUN rozumie
tylko "exit N" i "sleep S"; REBOOT wykonuje wpisy z WININIT.INI i łączy się znowu.

  python3 -I tools/tecra/fakeagent.py --root /tmp/fakec --host 127.0.0.1 [--token T]
"""
import argparse
import os
import shutil
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tecractl import dec_tok, enc_tok, ENC  # noqa: E402

UDP_HB = 0x42484454


class Fake:
    def __init__(self, a):
        self.a = a
        self.root = os.path.abspath(a.root)
        os.makedirs(self.local("C:\\WINDOWS\\SYSTEM"), exist_ok=True)
        os.makedirs(self.local("C:\\TRIDTEST"), exist_ok=True)
        self.new_boot()

    def new_boot(self):
        self.bootid = "%08x" % (int(time.time() * 1000) & 0xFFFFFFFF)
        self.t0 = time.time()
        self.crashed = os.path.exists(self.local("C:\\TRIDTEST\\RUNNING"))
        if self.crashed:
            os.replace(self.local("C:\\TRIDTEST\\RUNNING"), self.local("C:\\TRIDTEST\\RUNNING.OLD"))
            self.halmode("orig")

    def uptime(self):
        return int((time.time() - self.t0) * 1000)

    def local(self, path):
        p = path.replace("/", "\\")
        if len(p) < 2 or p[1] != ":":
            raise ValueError("ścieżka bez dysku: " + path)
        parts = [x for x in p[2:].split("\\") if x]
        cur = os.path.join(self.root, p[0].upper())
        for x in parts:              # jak FAT: wielkość liter bez znaczenia
            cand = cur if not os.path.isdir(cur) else next(
                (os.path.join(cur, e) for e in os.listdir(cur) if e.upper() == x.upper()), os.path.join(cur, x))
            cur = cand
        return cur

    def halmode(self, mode):
        with open(self.local("C:\\TRIDTEST\\HAL.INI"), "w") as f:
            f.write("[hal]\r\nmode=%s\r\n" % mode)

    events = 0

    def send(self, s, *fields, data=b""):
        s.sendall((" ".join(enc_tok(x) for x in fields) + " %d\n" % len(data)).encode("ascii") + data)

    def heartbeat(self, stop):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        while not stop.is_set():
            pkt = struct.pack("<8I", UDP_HB, int(self.bootid, 16), self.uptime(), 0, 0, 0, 1, 0)
            u.sendto(pkt, (self.a.host, self.a.udp))
            stop.wait(1.0)

    def session(self, s):
        f = s.makefile("rb")
        self.send(s, "HELLO", 1, self.a.token, 1, self.bootid, self.uptime(), int(self.crashed), "FAKETECRA")
        while True:
            line = f.readline()
            if not line:
                return False
            toks = line.decode("ascii").rstrip("\n").split(" ")
            n = int(toks[-1])
            t = [dec_tok(x) for x in toks[:-1]]
            data = f.read(n) if n else b""
            cmd = t[0].upper()
            try:
                if cmd == "PING":
                    self.send(s, "OK", self.uptime())
                elif cmd == "INFO":
                    info = "agent=1\nbootid=%s\nuptime_ms=%d\ncrashed=%d\nwindir=C:\\WINDOWS\n" \
                           "sysdir=C:\\WINDOWS\\SYSTEM\ncpu_mhz=1000\nhal_loaded=-\n" % (
                               self.bootid, self.uptime(), int(self.crashed))
                    self.send(s, "OK", data=info.encode(ENC))
                elif cmd == "PUT":
                    with open(self.local(t[1]), "wb") as o:
                        o.write(data)
                    self.send(s, "OK")
                elif cmd == "GET":
                    self.send(s, "OK", data=open(self.local(t[1]), "rb").read())
                elif cmd == "LIST":
                    import fnmatch
                    p = t[1]
                    if os.path.isdir(self.local(p)):
                        d, pat = p, "*"
                    else:
                        d, pat = p.rsplit("\\", 1)
                        pat = "*" if pat == "*.*" else pat
                    names = [e for e in os.listdir(self.local(d)) if fnmatch.fnmatch(e.upper(), pat.upper())]
                    if not names:
                        raise OSError("brak plikow")
                    out = ""
                    for e in names:
                        full = os.path.join(self.local(d), e)
                        out += "%s\t-\t%d\t%x\n" % (e, os.path.getsize(full), 0x10 if os.path.isdir(full) else 0x20)
                    self.send(s, "OK", data=out.encode(ENC))
                elif cmd == "DEL":
                    os.remove(self.local(t[1]))
                    self.send(s, "OK")
                elif cmd == "MKDIR":
                    os.makedirs(self.local(t[1]), exist_ok=True)
                    self.send(s, "OK")
                elif cmd == "COPY":
                    shutil.copyfile(self.local(t[1]), self.local(t[2]))
                    self.send(s, "OK")
                elif cmd == "REPLACE":
                    with open(self.local("C:\\WINDOWS\\WININIT.INI"), "a") as o:
                        o.write("%s=%s\n" % (t[1].upper(), t[2].upper()))
                    self.send(s, "OK")
                elif cmd == "RUN":
                    marker = self.local("C:\\TRIDTEST\\RUNNING")
                    if int(t[2]) & 1:
                        open(marker, "w").close()
                    words = t[4].split()
                    t0 = time.time()
                    code = 0
                    if words[:1] == ["sleep"]:
                        limit = int(t[1]) / 1000 or 1e9
                        time.sleep(min(float(words[1]), limit))
                        if float(words[1]) > limit:
                            self.send(s, "OK", 0xDEAD, 1, int((time.time() - t0) * 1000))
                            continue
                    elif words[:1] == ["exit"]:
                        code = int(words[1])
                    elif words[:1] == ["hang"]:   # udaje zawieszenie: znacznik zostaje, brak odpowiedzi
                        return "hang"
                    if int(t[2]) & 1 and os.path.exists(marker):
                        os.remove(marker)
                    self.send(s, "OK", code, 0, int((time.time() - t0) * 1000))
                elif cmd == "MARK":
                    m = self.local("C:\\TRIDTEST\\RUNNING")
                    if t[1] == "1":
                        open(m, "w").close()
                    elif os.path.exists(m):
                        os.remove(m)
                    self.send(s, "OK")
                elif cmd == "HALMODE":
                    self.halmode(t[1])
                    self.send(s, "OK")
                elif cmd == "STATS":
                    # dwa udawane sloty: Surf.Blt i D3D3.DrawPrimitives2, liczniki rosną z czasem
                    # tryb z HAL.INI; w trybie new Blt oznaczony jako nasz (TRIDEV_ID_NEW)
                    k = self.uptime() // 100
                    try:
                        ini = open(self.local("C:\\TRIDTEST\\HAL.INI")).read().lower()
                    except OSError:
                        ini = ""
                    mode = 3 if "mode=new" in ini else 2
                    groups = sum(b for b, n in ((1, "blt"), (2, "lock"), (4, "flip"), (8, "status"))
                                 if "%s=0" % n not in ini) if mode == 3 else 0
                    hdr = struct.pack("<16I", 0x56454454, 2, 4096, 0, mode, 2, 2, self.events,
                                      0x00C5652A, 0xE1000000, 0xE0000000, 0xD0000000, groups, 0, 0, 0)
                    blt = 0x207 | (0x80000000 if groups & 1 else 0)
                    sl = struct.pack("<8I", blt, 0xB00BBD90, k, 1, 1, 90000, k * 30000, 0)
                    sl += struct.pack("<8I", 0x705, 0xB00F2140, 2 * k, 0, 0, 500000, k * 200000, 0)
                    blob = hdr + sl + bytes(64 * 32 - len(sl))
                    self.send(s, "OK", data=blob)
                elif cmd == "HALEVENTS":
                    self.events = int(t[1])
                    self.send(s, "OK")
                elif cmd == "STREAM":
                    self.send(s, "OK")
                elif cmd == "REBOOT":
                    self.send(s, "OK")
                    return True
                elif cmd == "BYE":
                    self.send(s, "OK")
                    return False
                else:
                    self.send(s, "ERR", "nieznane polecenie (blad 0)")
            except (OSError, ValueError, IndexError) as e:
                self.send(s, "ERR", "%s (blad 0)" % e)

    def apply_wininit(self):
        ini = self.local("C:\\WINDOWS\\WININIT.INI")
        if not os.path.exists(ini):
            return
        for ln in open(ini):
            dst, _, src = ln.strip().partition("=")
            if dst and src:
                os.replace(self.local(src), self.local(dst))
        os.replace(ini, self.local("C:\\WINDOWS\\WININIT.BAK"))

    def run(self):
        stop = threading.Event()
        threading.Thread(target=self.heartbeat, args=(stop,), daemon=True).start()
        while True:
            try:
                s = socket.create_connection((self.a.host, self.a.port), timeout=2)
            except OSError:
                time.sleep(0.5)
                continue
            s.settimeout(None)
            r = self.session(s)
            s.close()
            if r == "hang":
                print("fakeagent: udaję zawieszenie, potem twardy restart", flush=True)
                time.sleep(4)
                self.new_boot()
            elif r:
                print("fakeagent: restart", flush=True)
                time.sleep(2)
                self.apply_wininit()
                self.new_boot()
            else:
                time.sleep(0.3)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--root", required=True)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=7099)
    p.add_argument("--udp", type=int, default=7100)
    p.add_argument("--token", default="")
    Fake(p.parse_args()).run()


if __name__ == "__main__":
    main()
