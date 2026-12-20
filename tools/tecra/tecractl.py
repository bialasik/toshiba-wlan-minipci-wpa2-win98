#!/usr/bin/env python3
"""tecractl.py: sterowanie agentem na Tecrze (docs/03-stanowisko.md).

Agent (tools/tecra/agent, C:\\TRIDTEST\\TAGENT.EXE na Tecrze) sam łączy się z Makiem i ponawia
połączenie co sekundę. Każde wywołanie tego skryptu otwiera port TCP, czeka na agenta,
wykonuje polecenie i kończy sesję. Zdarzenia i puls przychodzą osobno po UDP ("watch").

Pierwsze kroki:
  tecractl.py init --mac-ip 192.168.1.10 [--agent-ip 192.168.1.50]
  tecractl.py serve-agent          # na Tecrze w IE: http://<mac-ip>:8000/, pobrać i uruchomić
  tecractl.py info
  tecractl.py regexport 'HKEY_LOCAL_MACHINE\\Enum\\PCMCIA' work/results/hw/pcmcia.reg
  tecractl.py deploy build/x.sys 'C:\\WINDOWS\\SYSTEM\\X.SYS'

Agent jest wspólny z projektem tecra-xp-driver (ten sam plik C:\\TRIDTEST\\TAGENT.EXE, ten sam
token w work/tecra.ini). Polecenia HALMODE, STATS i HALEVENTS agenta zostały, ale ten skrypt
z nich nie korzysta. Zmiany agenta muszą zostać zgodne wstecz (docs/03-stanowisko.md).

Konfiguracja: work/tecra.ini (ignorowany przez git). Uruchamiać przez python3 -I.

Protokół TCP (wiersze ASCII):
  wiadomość = pola rozdzielone spacją, "\\n", potem dane; ostatnie pole to długość danych.
  Pola: bajty spoza 0x21..0x7E oraz '%' jako %XX (tekst w cp1250), pusty tekst jako %00.
  Najwyżej 16 pól i 1023 znaki w wierszu.
  agent -> Mac na początku: HELLO proto token wersja bootid uptime_ms crashed nazwa 0
  Mac -> agent: polecenie; agent -> Mac: "OK pola... n" albo "ERR opis 0".
    PING 0                         -> OK uptime_ms 0
    INFO 0                         -> OK n, tekst klucz=wartość
    PUT ścieżka n + dane           -> OK 0 (zapis do ścieżka.tmp, potem zamiana)
    GET ścieżka 0                  -> OK n + dane
    LIST katalog|wzorzec 0         -> OK n, wiersze: nazwa TAB nazwa8.3 TAB rozmiar TAB atrybuty(hex)
    DEL ścieżka 0 | MKDIR ścieżka 0 | COPY źródło cel 0
    REPLACE cel źródło 0           -> wpis w WININIT.INI [rename] (pełne ścieżki 8.3)
    RUN limit_ms flagi katalog wiersz 0 -> OK kod przekroczony(0/1) czas_ms 0
                                      flagi: bit 0 = znacznik RUNNING na czas programu
    MARK 0|1 0 | STREAM 0|1 0          (HALMODE, STATS, HALEVENTS: tylko tecra-xp-driver)
    REBOOT 0                       -> OK 0, potem restart z EWX_FORCE
    BYE 0                          -> OK 0, agent połączy się znowu po chwili
Datagramy UDP: opis w tools/tecra/tridev.h.
"""
import argparse
import configparser
import datetime
import hashlib
import http.server
import os
import secrets
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WORK = os.path.join(ROOT, "work")
CONF = os.environ.get("TECRA_CONF") or os.path.join(WORK, "tecra.ini")   # TECRA_CONF: do testów
RESULTS = os.path.join(WORK, "results")
AGENT_EXE = os.path.join(ROOT, "tools", "tecra", "agent", "build", "tagent.exe")
ENC = "cp1250"                         # polski Windows 98
CFG_MARK = b"TAGENT-CONFIG-BLOCK\0"
CFG_SIZE = 256
AGENT_DIR = "C:\\TRIDTEST"                # agent wspólny z projektem tecra-xp-driver
TEST_DIR = "C:\\WIFITEST"                 # pliki tego projektu

UDP_HB = 0x42484454                    # "TDHB"
UDP_EV = 0x56454454                    # "TDEV"
EV_TYPES = {1: "MARK"}             # tools/tecra/tridev.h; dalsze typy dojdą ze sterownikiem


class AgentError(Exception):
    pass


def say(msg):
    print(msg, flush=True)


# ---------- kodowanie pól ----------

def enc_tok(v):
    b = str(v).encode(ENC)
    if not b:
        return "%00"
    return "".join(chr(c) if 0x21 <= c <= 0x7E and c != 0x25 else "%%%02X" % c for c in b)


def dec_tok(t):
    out = bytearray()
    i = 0
    while i < len(t):
        h = t[i + 1:i + 3]
        if t[i] == "%" and len(h) == 2 and all(ch in "0123456789abcdefABCDEF" for ch in h):
            out.append(int(h, 16))
            i += 3
        else:
            out.append(ord(t[i]))
            i += 1
    return bytes(out).split(b"\0")[0].decode(ENC, "replace")


# ---------- konfiguracja ----------

def load_conf(args):
    cp = configparser.ConfigParser()
    cp.read(CONF, encoding="utf-8")
    sec = cp["tecra"] if cp.has_section("tecra") else {}
    conf = {
        "mac_ip": sec.get("mac_ip", ""),
        "agent_ip": sec.get("agent_ip", ""),
        "port": int(sec.get("port", "7099")),
        "udp": int(sec.get("udp", "7100")),
        "token": sec.get("token", ""),
    }
    for k in ("agent_ip", "port", "udp"):
        v = getattr(args, k, None)
        if v not in (None, ""):
            conf[k] = v
    return conf


def cmd_init(args):
    cp = configparser.ConfigParser()
    cp.read(CONF, encoding="utf-8")
    if not cp.has_section("tecra"):
        cp.add_section("tecra")
    sec = cp["tecra"]
    sec["mac_ip"] = args.mac_ip
    if args.agent_ip is not None:
        sec["agent_ip"] = args.agent_ip
    sec.setdefault("agent_ip", "")
    sec["port"] = str(args.port or sec.get("port", "7099"))
    sec["udp"] = str(args.udp or sec.get("udp", "7100"))
    if args.new_token or not sec.get("token"):
        sec["token"] = secrets.token_hex(8)
    os.makedirs(WORK, exist_ok=True)
    with open(CONF, "w", encoding="utf-8") as f:
        f.write("; konfiguracja tools/tecra/tecractl.py (docs/03-stanowisko.md)\n")
        cp.write(f)
    say("zapisano %s: Mac %s, Tecra %s, port %s, UDP %s" % (
        CONF, sec["mac_ip"], sec["agent_ip"] or "(dowolny adres)", sec["port"], sec["udp"]))
    say("token się zmienił: pobierz agenta od nowa (serve-agent)" if args.new_token else
        "agent musi mieć ten sam token: pobierz go przez serve-agent")
    return 0


# ---------- sesja z agentem ----------

class Session:
    def __init__(self, sock, addr, hello):
        self.s = sock
        self.addr = addr
        self.hello = hello
        self.f = sock.makefile("rb")

    def _send(self, fields, data=b""):
        line = " ".join(enc_tok(x) for x in fields) + " %d\n" % len(data)
        if len(line) > 1023 or len(fields) + 1 > 16:
            raise AgentError("polecenie za długie dla agenta: %s" % line[:80])
        self.s.sendall(line.encode("ascii") + data)

    def _recv_fields(self):
        line = self.f.readline(4096)
        if not line.endswith(b"\n"):
            raise AgentError("agent zerwał połączenie")
        toks = line.decode("ascii").rstrip("\n").split(" ")
        n = int(toks[-1])
        return [dec_tok(t) for t in toks[:-1]], n

    def _read(self, n, sink=None):
        chunks = []
        left = n
        while left:
            b = self.f.read(min(left, 65536))
            if not b:
                raise AgentError("agent zerwał połączenie w trakcie danych")
            left -= len(b)
            if sink:
                sink(b)
            else:
                chunks.append(b)
        return b"".join(chunks)

    def call(self, *fields, data=b"", timeout=60):
        self.s.settimeout(timeout)
        try:
            self._send(fields, data)
            f, n = self._recv_fields()
            payload = self._read(n)
        except socket.timeout:
            raise AgentError("brak odpowiedzi agenta przez %d s" % timeout)
        if f and f[0] == "ERR":
            raise AgentError("agent: " + " ".join(f[1:]))
        if not f or f[0] != "OK":
            raise AgentError("nieoczekiwana odpowiedź: %r" % f)
        return f[1:], payload

    def info(self):
        _, text = self.call("INFO", timeout=30)
        out = {}
        for ln in text.decode(ENC, "replace").splitlines():
            k, _, v = ln.partition("=")
            out[k] = v
        return out

    def close(self, bye=True):
        try:
            if bye:
                self.call("BYE", timeout=5)
        except (AgentError, OSError):
            pass
        for x in (self.f, self.s):
            try:
                x.close()
            except OSError:
                pass


def ping_once(host):
    """Jeden ping bez czekania na wynik (proces w tle)."""
    cmd = ["ping", "-c", "1", "-t" if sys.platform == "darwin" else "-W", "1", host]
    try:
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass


def wait_agent(conf, timeout, quiet=False, t0=None):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind(("", conf["port"]))
    except OSError as e:
        raise AgentError("nie mogę otworzyć portu %d (%s): czy działa inne wywołanie?" % (conf["port"], e))
    srv.listen(2)
    srv.settimeout(1.0)
    deadline = time.time() + timeout
    next_note = (t0 + 60) if t0 else None
    nudge = time.time() + 2
    if not quiet:
        say("czekam na agenta na porcie %d (do %d s)..." % (conf["port"], timeout))
    try:
        while True:
            try:
                s, addr = srv.accept()
            except socket.timeout:
                now = time.time()
                if conf["agent_ip"] and now >= nudge:
                    # Tecra po starcie potrafi minutami nie znaleźć Maca w sieci (ARP przez
                    # Wi-Fi, docs/05), dopóki Mac sam się do niej nie odezwie. Ping co 2 s.
                    ping_once(conf["agent_ip"])
                    nudge = now + 2
                if now > deadline:
                    raise AgentError("agent nie połączył się w %d s" % timeout)
                if next_note and now >= next_note:
                    say("  +%3.0f s: czekam na agenta" % (now - t0))
                    next_note += 60
                continue
            if conf["agent_ip"] and addr[0] != conf["agent_ip"]:
                say("odrzucam połączenie z %s (oczekuję %s)" % (addr[0], conf["agent_ip"]))
                s.close()
                continue
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.settimeout(10)
            sess = Session(s, addr, None)
            try:
                f, n = sess._recv_fields()
                sess._read(n)
            except (AgentError, OSError, ValueError, socket.timeout):
                s.close()
                continue
            if len(f) < 8 or f[0] != "HELLO":
                say("odrzucam %s: zły powitalny wiersz %r" % (addr[0], f[:2]))
                s.close()
                continue
            hello = {"proto": f[1], "token": f[2], "version": f[3], "bootid": f[4],
                     "uptime_ms": int(f[5]), "crashed": f[6] == "1", "name": f[7], "ip": addr[0]}
            if conf["token"] and hello["token"] != conf["token"]:
                say("odrzucam %s: inny token (agent z innej konfiguracji?)" % addr[0])
                s.close()
                continue
            sess.hello = hello
            return sess
    finally:
        srv.close()


def describe_hello(h):
    return "agent %s na %s (%s), start %s, działa od %d s%s" % (
        h["version"], h["name"], h["ip"], h["bootid"], h["uptime_ms"] // 1000,
        ", PO ZAWIESZENIU (znacznik RUNNING z poprzedniego przebiegu)" if h["crashed"] else "")


def connect(conf, args):
    sess = wait_agent(conf, args.agent_timeout)
    say(describe_hello(sess.hello))
    return sess


# ---------- polecenia ----------

def sha(data):
    return hashlib.sha256(data).hexdigest()


def cmd_wait(conf, args):
    connect(conf, args).close()
    return 0


def cmd_ping(conf, args):
    sess = connect(conf, args)
    t = time.time()
    f, _ = sess.call("PING")
    say("PING: %.1f ms, uptime %s ms" % ((time.time() - t) * 1000, f[0]))
    sess.close()
    return 0


def cmd_info(conf, args):
    sess = connect(conf, args)
    for k, v in sess.info().items():
        say("  %s = %s" % (k, v))
    sess.close()
    return 0


def cmd_ls(conf, args):
    sess = connect(conf, args)
    _, text = sess.call("LIST", args.remote)
    for ln in text.decode(ENC, "replace").splitlines():
        name, short, size, attr = (ln.split("\t") + ["", "", "", ""])[:4]
        d = "<DIR>" if int(attr or "0", 16) & 0x10 else size
        say("  %10s  %-12s %s" % (d, short if short != "-" else "", name))
    sess.close()
    return 0


def cmd_put(conf, args):
    data = open(args.local, "rb").read()
    sess = connect(conf, args)
    sess.call("PUT", args.remote, data=data, timeout=120)
    say("PUT %s -> %s (%d B, sha256 %s)" % (args.local, args.remote, len(data), sha(data)[:16]))
    sess.close()
    return 0


def cmd_get(conf, args):
    sess = connect(conf, args)
    _, data = sess.call("GET", args.remote, timeout=120)
    with open(args.local, "wb") as f:
        f.write(data)
    say("GET %s -> %s (%d B, sha256 %s)" % (args.remote, args.local, len(data), sha(data)[:16]))
    sess.close()
    return 0


def simple(cmd, *fields):
    def run(conf, args):
        sess = connect(conf, args)
        sess.call(cmd, *[getattr(args, x) for x in fields])
        say("%s: OK" % cmd)
        sess.close()
        return 0
    return run


def cmd_stream(conf, args):
    sess = connect(conf, args)
    sess.call("STREAM", 1 if args.state == "on" else 0)
    say("strumień zdarzeń: %s" % args.state)
    sess.close()
    return 0


def cmd_run(conf, args):
    cmdline = " ".join(args.cmdline)
    sess = connect(conf, args)
    limit = int(args.timeout * 1000)
    f, _ = sess.call("RUN", limit, 1 if args.guard else 0, args.cwd or "", cmdline,
                     timeout=args.timeout + 30 if args.timeout else 24 * 3600)
    code, timed_out, ms = int(f[0]), f[1] == "1", int(f[2])
    say("RUN %s: kod %d (0x%x), %.1f s%s" % (cmdline, code, code, ms / 1000,
                                             ", PRZERWANY po limicie" if timed_out else ""))
    sess.close()
    return 124 if timed_out else (0 if code == 0 else 1)


class PingWatch(threading.Thread):
    """Co sekundę pinguje Tecrę i wypisuje zmiany stanu.

    Diagnostyka restartu: odróżnia „Tecra nie odpowiada w sieci” od „Tecra odpowiada,
    a agent się nie łączy”. Odpowiedź na ping wymaga, żeby Tecra znała adres sprzętowy
    Maca (ARP), tak samo jak połączenie agenta.
    """

    def __init__(self, host, t0):
        super().__init__(daemon=True)
        self.host, self.t0 = host, t0
        self.stop = threading.Event()
        self.up = None
        self.changes = []

    def _ping(self):
        if sys.platform == "darwin":
            cmd = ["ping", "-c", "1", "-t", "1", self.host]
        else:
            cmd = ["ping", "-c", "1", "-W", "1", self.host]
        try:
            return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  timeout=3).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return None

    def run(self):
        while not self.stop.is_set():
            t = time.time()
            ok = self._ping()
            if ok is None:
                return
            if ok != self.up and not self.stop.is_set():
                self.up = ok
                self.changes.append((t - self.t0, ok))
                say("  +%3.0f s: ping %s" % (t - self.t0, "odpowiada" if ok else "nie odpowiada"))
            self.stop.wait(max(0.0, 1.0 - (time.time() - t)))


def do_reboot(conf, args, sess):
    sess.call("REBOOT", timeout=10)
    sess.close(bye=False)
    t = time.time()
    say("restart Tecry...")
    pw = PingWatch(conf["agent_ip"], t) if conf["agent_ip"] else None
    if pw:
        pw.start()
    try:
        time.sleep(3)
        new = wait_agent(conf, args.reboot_timeout, quiet=True, t0=t)
    finally:
        if pw:
            pw.stop.set()
    dt = time.time() - t
    up_s = new.hello["uptime_ms"] / 1000
    say("agent wrócił po %.0f s: %s" % (dt, describe_hello(new.hello)))
    say("  Windows ruszył ok. +%.0f s, agent połączył się %.0f s później" % (dt - up_s, up_s))
    return new


def cmd_reboot(conf, args):
    sess = connect(conf, args)
    if args.no_wait:
        sess.call("REBOOT", timeout=10)
        sess.close(bye=False)
        say("REBOOT wysłany")
        return 0
    do_reboot(conf, args, sess).close()
    return 0


def sysdir(sess):
    d = sess.info().get("sysdir", "")
    if not d:
        raise AgentError("agent nie podał katalogu systemowego")
    return d


def remote_exists(sess, path):
    try:
        _, text = sess.call("LIST", path)
    except AgentError:
        return False                       # FindFirstFile: brak pliku
    return bool(text.strip())


def remote_sha(sess, path):
    _, data = sess.call("GET", path, timeout=120)
    return sha(data), data


def cmd_update_agent(conf, args):
    data = open(args.exe, "rb").read()
    sess = connect(conf, args)
    old = sess.hello["version"]
    new = AGENT_DIR + "\\TAGENT.NEW"
    sess.call("PUT", new, data=data, timeout=120)
    sess.call("REPLACE", AGENT_DIR + "\\TAGENT.EXE", new)
    say("wgrano %s (%d B), podmiana przy starcie" % (new, len(data)))
    if args.no_reboot:
        sess.close()
        return 0
    sess = do_reboot(conf, args, sess)
    h, _ = remote_sha(sess, AGENT_DIR + "\\TAGENT.EXE")
    sess.close()
    if h != sha(data):
        raise AgentError("TAGENT.EXE po restarcie ma inny skrót: podmiana się nie udała")
    say("agent podmieniony (wersja %s -> %s)" % (old, sess.hello["version"]))
    return 0



def cmd_deploy(conf, args):
    """Plik w użyciu (sterownik .sys/.vxd): PUT jako .NEW, wpis w WININIT.INI, restart, kontrola skrótu."""
    data = open(args.local, "rb").read()
    sess = connect(conf, args)
    dst = args.remote
    tmp = dst.rsplit(".", 1)[0] + ".NEW"
    sess.call("PUT", tmp, data=data, timeout=120)
    sess.call("REPLACE", dst, tmp)
    say("wgrano %s (%d B, sha256 %s), podmiana %s przy starcie" % (tmp, len(data), sha(data)[:16], dst))
    if args.no_reboot:
        sess.close()
        return 0
    sess = do_reboot(conf, args, sess)
    _, got = sess.call("GET", dst, timeout=120)
    sess.close()
    if sha(got) != sha(data):
        raise AgentError("po restarcie %s ma inny skrót: podmiana się nie udała" % dst)
    say("%s podmieniony" % dst)
    return 0


def cmd_regexport(conf, args):
    """Eksport gałęzi rejestru (regedit /e, tylko odczyt) i pobranie pliku na Maca."""
    sess = connect(conf, args)
    remote = TEST_DIR + "\\REGEXP.REG"
    sess.call("MKDIR", TEST_DIR) if not args.no_mkdir else None
    f, _ = sess.call("RUN", 120000, 0, "", 'REGEDIT.EXE /e %s "%s"' % (remote, args.key), timeout=150)
    _, data = sess.call("GET", remote, timeout=120)
    sess.call("DEL", remote)
    sess.close()
    if not data:
        raise AgentError("pusty eksport: zła nazwa klucza?")
    with open(args.local, "wb") as out:
        out.write(data)
    say("%s -> %s (%d B, cp1250)" % (args.key, args.local, len(data)))
    return 0


# ---------- UDP: puls i zdarzenia ----------

def cmd_watch(conf, args):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("", conf["udp"]))
    u.settimeout(1.0)
    os.makedirs(RESULTS, exist_ok=True)
    path = os.path.join(RESULTS, "udp-%s.bin" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
    out = open(path, "wb")
    say("nasłuch UDP na porcie %d, zapis do %s (Ctrl+C kończy)" % (conf["udp"], path))
    last_hb = None
    boot = None
    silent_reported = False
    events = 0
    t_end = time.time() + args.seconds if args.seconds else None
    try:
        while not t_end or time.time() < t_end:
            try:
                data, addr = u.recvfrom(65536)
            except socket.timeout:
                if last_hb and time.time() - last_hb > 3 and not silent_reported:
                    say("%s brak pulsu od %.0f s (zawieszenie albo restart?)" % (
                        time.strftime("%H:%M:%S"), time.time() - last_hb))
                    silent_reported = True
                continue
            if conf["agent_ip"] and addr[0] != conf["agent_ip"]:
                continue
            out.write(struct.pack("<dI", time.time(), len(data)) + data)
            out.flush()
            if len(data) < 16:
                continue
            magic, bootid = struct.unpack_from("<II", data)
            if bootid != boot:
                say("%s agent: start %08x" % (time.strftime("%H:%M:%S"), bootid))
                boot = bootid
            if magic == UDP_HB and len(data) >= 32:
                _, _, up, head, child, child_ms, stream, lost = struct.unpack_from("<8I", data)
                if silent_reported:
                    say("%s puls wrócił" % time.strftime("%H:%M:%S"))
                last_hb = time.time()
                silent_reported = False
                if args.verbose:
                    say("puls: uptime %d s, zdarzenia %d, program %s, zgubione %d" % (
                        up // 1000, head, "%d s" % (child_ms // 1000) if child else "-", lost))
            elif magic == UDP_EV:
                n, lost = struct.unpack_from("<II", data, 8)
                events += n
                if lost:
                    say("zgubione zdarzenia: %d" % lost)
                if args.verbose:
                    for i in range(n):
                        seq, typ, lo, hi, a, b, c, d = struct.unpack_from("<8I", data, 16 + 32 * i)
                        if True:
                            say("  #%d %s tsc=%d a=%08x b=%08x c=%08x d=%08x" % (
                                seq - 1, EV_TYPES.get(typ, typ), (hi << 32) | lo, a, b, c, d))
    except KeyboardInterrupt:
        pass
    out.close()
    say("koniec: %d zdarzeń, zapis %s" % (events, path))
    return 0


def read_udp_events(path):
    """Rekordy zdarzeń (seq, typ, tsc, a, b, c, d) z zapisu polecenia watch, po kolei."""
    d = open(path, "rb").read()
    i, out, lost = 0, [], 0
    while i + 12 <= len(d):
        _, n = struct.unpack_from("<dI", d, i)
        i += 12
        pkt = d[i:i + n]
        i += n
        if len(pkt) < 16 or struct.unpack_from("<I", pkt)[0] != UDP_EV:
            continue
        cnt, ls = struct.unpack_from("<II", pkt, 8)
        lost += ls
        for k in range(cnt):
            seq, typ, lo, hi, a, b, c, dd = struct.unpack_from("<8I", pkt, 16 + 32 * k)
            out.append((seq, typ, (hi << 32) | lo, a, b, c, dd))
    return out, lost


# ---------- pierwsze wgranie agenta przez HTTP ----------

def patched_agent(conf, exe):
    data = bytearray(open(exe, "rb").read())
    i = data.find(CFG_MARK)
    if i < 0:
        raise AgentError("w %s nie ma bloku konfiguracji" % exe)
    if not conf["mac_ip"]:
        raise AgentError("brak mac_ip: najpierw tecractl.py init --mac-ip ...")
    cfg = ("host=%s;port=%d;udp=%d;token=%s" % (conf["mac_ip"], conf["port"], conf["udp"], conf["token"])).encode()
    start = i + len(CFG_MARK)
    room = CFG_SIZE - len(CFG_MARK)
    if len(cfg) >= room:
        raise AgentError("konfiguracja za długa")
    data[start:start + room] = cfg + b"\0" * (room - len(cfg))
    return bytes(data)


def cmd_serve_agent(conf, args):
    body = patched_agent(conf, args.exe)
    page = ("<html><head><meta charset=\"windows-1250\"><title>Agent Tecry</title></head><body>"
            "<h2>Agent stanowiska testowego</h2><p><a href=\"/TAGENT.EXE\">TAGENT.EXE</a> "
            "(%d B, Mac %s:%d)</p><p>Zapisz plik na dysku i uruchom go dwukrotnym kliknięciem. "
            "Agent skopiuje się do C:\\TRIDTEST i doda do autostartu.</p></body></html>"
            % (len(body), conf["mac_ip"], conf["port"])).encode(ENC)
    allowed = conf["agent_ip"]

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if allowed and self.client_address[0] != allowed:
                self.send_error(403)
                return
            if self.path in ("/", "/index.html"):
                self._send(page, "text/html; charset=windows-1250")
            elif self.path.upper() == "/TAGENT.EXE":
                self._send(body, "application/octet-stream")
                say("wysłano agenta do %s" % self.client_address[0])
            else:
                self.send_error(404)

        def _send(self, b, ctype):
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, fmt, *a):
            pass

    class Srv(socketserver.TCPServer):
        allow_reuse_address = True       # HTTPServer pyta DNS o własną nazwę, co na macOS potrafi wisieć

    srv = Srv(("", args.http_port), H)
    say("na Tecrze w Internet Explorerze: http://%s:%d/ (Ctrl+C kończy)" % (conf["mac_ip"], args.http_port))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


# ---------- wiersz poleceń ----------

def main(argv):
    p = argparse.ArgumentParser(prog="tecractl.py", description="Sterowanie agentem na Tecrze.")
    p.add_argument("--agent-ip", help="przyjmuj połączenia tylko z tego adresu (domyślnie z konfiguracji)")
    p.add_argument("--port", type=int, help="port TCP agenta (domyślnie 7099)")
    p.add_argument("--udp", type=int, help="port UDP pulsu i zdarzeń (domyślnie 7100)")
    p.add_argument("--agent-timeout", type=int, default=30, help="ile sekund czekać na agenta")
    p.add_argument("--reboot-timeout", type=int, default=300, help="ile sekund czekać na agenta po restarcie")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="zapisz work/tecra.ini")
    s.add_argument("--mac-ip", required=True, help="adres Maca w sieci lokalnej (wpisywany do agenta)")
    s.add_argument("--agent-ip", help="adres Tecry (puste: dowolny)")
    s.add_argument("--port", type=int)
    s.add_argument("--udp", type=int)
    s.add_argument("--new-token", action="store_true", help="wylosuj nowy token")

    s = sub.add_parser("serve-agent", help="udostępnij agenta przez HTTP do pierwszej instalacji")
    s.add_argument("--exe", default=AGENT_EXE)
    s.add_argument("--http-port", type=int, default=8000)

    sub.add_parser("wait", help="poczekaj na agenta i pokaż powitanie")
    sub.add_parser("ping")
    sub.add_parser("info", help="informacje o systemie")
    s = sub.add_parser("ls", help="lista plików na Tecrze")
    s.add_argument("remote")
    s = sub.add_parser("put", help="wyślij plik")
    s.add_argument("local")
    s.add_argument("remote")
    s = sub.add_parser("get", help="pobierz plik")
    s.add_argument("remote")
    s.add_argument("local")
    s = sub.add_parser("rm")
    s.add_argument("remote")
    s = sub.add_parser("mkdir")
    s.add_argument("remote")
    s = sub.add_parser("cp", help="kopia na Tecrze")
    s.add_argument("src")
    s.add_argument("dst")
    s = sub.add_parser("replace", help="podmiana pliku przy następnym starcie (WININIT.INI)")
    s.add_argument("dst")
    s.add_argument("src")
    s = sub.add_parser("run", help="uruchom program na Tecrze i poczekaj")
    s.add_argument("--timeout", type=float, default=120, help="limit w sekundach (0: bez limitu)")
    s.add_argument("--guard", action="store_true", help="znacznik RUNNING na czas programu")
    s.add_argument("--cwd")
    s.add_argument("cmdline", nargs=argparse.REMAINDER)
    s = sub.add_parser("mark", help="ustaw (1) albo usuń (0) znacznik RUNNING")
    s.add_argument("state", choices=["0", "1"])
    s = sub.add_parser("stream", help="włącz albo wyłącz wysyłanie zdarzeń")
    s.add_argument("state", choices=["on", "off"])
    s = sub.add_parser("reboot")
    s.add_argument("--no-wait", action="store_true")
    s = sub.add_parser("deploy", help="podmień plik w użyciu przez WININIT.INI i zrestartuj")
    s.add_argument("local")
    s.add_argument("remote", help="pełna ścieżka na Tecrze, np. C:\\WINDOWS\\SYSTEM\\X.SYS")
    s.add_argument("--no-reboot", action="store_true")
    s = sub.add_parser("regexport", help="eksport gałęzi rejestru (regedit /e) na Maca")
    s.add_argument("key", help="np. HKEY_LOCAL_MACHINE\\Enum\\PCMCIA")
    s.add_argument("local")
    s.add_argument("--no-mkdir", action="store_true")
    s = sub.add_parser("update-agent", help="podmień agenta na Tecrze i zrestartuj")
    s.add_argument("--exe", default=AGENT_EXE)
    s.add_argument("--no-reboot", action="store_true")
    s = sub.add_parser("watch", help="nasłuch pulsu i zdarzeń po UDP")
    s.add_argument("--seconds", type=int, default=0)
    s.add_argument("-v", "--verbose", action="store_true")

    args = p.parse_args(argv)
    if args.cmd == "init":
        return cmd_init(args)
    conf = load_conf(args)
    if args.cmd == "run" and args.cmdline[:1] == ["--"]:
        args.cmdline = args.cmdline[1:]
    if args.cmd == "run" and not args.cmdline:
        p.error("run: brak wiersza polecenia")
    handlers = {
        "serve-agent": cmd_serve_agent, "wait": cmd_wait, "ping": cmd_ping, "info": cmd_info,
        "ls": cmd_ls, "put": cmd_put, "get": cmd_get,
        "rm": simple("DEL", "remote"), "mkdir": simple("MKDIR", "remote"),
        "cp": simple("COPY", "src", "dst"), "replace": simple("REPLACE", "dst", "src"),
        "run": cmd_run, "mark": simple("MARK", "state"), "regexport": cmd_regexport, "deploy": cmd_deploy,
        "stream": cmd_stream, "reboot": cmd_reboot, "update-agent": cmd_update_agent, "watch": cmd_watch,
    }
    try:
        return handlers[args.cmd](conf, args)
    except AgentError as e:
        say("BŁĄD: %s" % e)
        return 1
    except KeyboardInterrupt:
        say("przerwane")
        return 130


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
