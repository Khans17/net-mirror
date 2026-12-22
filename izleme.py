"""Paket yakalama (Npcap) + sağlayıcının okuyabildiği bilgileri ayrıştırma."""
import ctypes, hmac, hashlib, os, struct, threading, time
from ctypes import c_char_p, c_int, c_uint, c_long, c_void_p, c_ubyte, POINTER, Structure, byref

import psutil
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NPCAP = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap")
DNS_PORTLARI = {53, 1253}  # 1253: GoodbyeDPI'ın Yandex yönlendirmesi


class _bpf(Structure):
    _fields_ = [("len", c_uint), ("insns", c_void_p)]


class _timeval(Structure):
    _fields_ = [("s", c_long), ("us", c_long)]


class _hdr(Structure):
    _fields_ = [("ts", _timeval), ("caplen", c_uint), ("len", c_uint)]


_dll = None


def npcap():
    global _dll
    if _dll is None:
        if not os.path.exists(os.path.join(NPCAP, "wpcap.dll")):
            raise RuntimeError("Npcap kurulu değil (canlı izleme için gerekli).")
        os.add_dll_directory(NPCAP)
        d = ctypes.CDLL(os.path.join(NPCAP, "wpcap.dll"))
        d.pcap_open_live.restype = c_void_p
        d.pcap_open_live.argtypes = [c_char_p, c_int, c_int, c_int, c_char_p]
        for f in ("pcap_datalink", "pcap_close", "pcap_geterr"):
            getattr(d, f).argtypes = [c_void_p]
        d.pcap_geterr.restype = c_char_p
        d.pcap_compile.argtypes = [c_void_p, POINTER(_bpf), c_char_p, c_int, c_uint]
        d.pcap_setfilter.argtypes = [c_void_p, POINTER(_bpf)]
        d.pcap_next_ex.argtypes = [c_void_p, POINTER(POINTER(_hdr)), POINTER(POINTER(c_ubyte))]
        _dll = d
    return _dll


class Yakalayici:
    def __init__(self, guid, filtre):
        w = npcap()
        err = ctypes.create_string_buffer(512)
        self.w = w
        self.h = w.pcap_open_live(("\\Device\\NPF_" + guid).encode(), 65535, 0, 100, err)
        if not self.h:
            raise RuntimeError("Ağ arayüzü açılamadı: " + err.value.decode(errors="replace"))
        self.dlt = w.pcap_datalink(self.h)
        prog = _bpf()
        if w.pcap_compile(self.h, byref(prog), filtre.encode(), 1, 0xFFFFFFFF) != 0 or \
                w.pcap_setfilter(self.h, byref(prog)) != 0:
            raise RuntimeError("Filtre hatası: " + w.pcap_geterr(self.h).decode(errors="replace"))

    def oku(self, dur):
        """dur() True olana kadar ayrıştırılmış IP paketlerini döndürür."""
        hdr, data = POINTER(_hdr)(), POINTER(c_ubyte)()
        while not dur():
            r = self.w.pcap_next_ex(self.h, byref(hdr), byref(data))
            if r == 1:
                p = ip_coz(ctypes.string_at(data, hdr.contents.caplen), self.dlt)
                if p:
                    yield p
            elif r < 0:
                break

    def kapat(self):
        if self.h:
            self.w.pcap_close(self.h)
            self.h = None


# ---------- IP / TCP / UDP ----------
def ip_coz(b, dlt):
    if dlt == 1:  # Ethernet
        et, i = b[12:14], 14
        if et == b"\x81\x00":
            et, i = b[16:18], 18
    elif dlt == 0:  # NULL/loopback
        i, et = 4, b"\x08\x00" if b[4] >> 4 == 4 else b"\x86\xdd"
    elif dlt in (12, 101):  # raw IP (tünel)
        i, et = 0, b"\x08\x00" if b[0] >> 4 == 4 else b"\x86\xdd"
    else:
        return None
    if et == b"\x08\x00":
        ihl = (b[i] & 15) * 4
        proto, ttl = b[i + 9], b[i + 8]
        src, dst = ".".join(map(str, b[i + 12:i + 16])), ".".join(map(str, b[i + 16:i + 20]))
        ip_son = i + int.from_bytes(b[i + 2:i + 4], "big")
        i += ihl
    elif et == b"\x86\xdd":
        import ipaddress
        proto, ttl = b[i + 6], b[i + 7]
        src = str(ipaddress.IPv6Address(b[i + 8:i + 24]))
        dst = str(ipaddress.IPv6Address(b[i + 24:i + 40]))
        ip_son = i + 40 + int.from_bytes(b[i + 4:i + 6], "big")
        i += 40
    else:
        return None
    if proto == 6 and len(b) >= i + 20:
        off = (b[i + 12] >> 4) * 4
        return dict(proto="tcp", src=src, dst=dst, ttl=ttl, sport=int.from_bytes(b[i:i + 2], "big"),
                    dport=int.from_bytes(b[i + 2:i + 4], "big"), seq=int.from_bytes(b[i + 4:i + 8], "big"),
                    flags=b[i + 13], veri=b[i + off:ip_son])
    if proto == 17 and len(b) >= i + 8:
        return dict(proto="udp", src=src, dst=dst, ttl=ttl, sport=int.from_bytes(b[i:i + 2], "big"),
                    dport=int.from_bytes(b[i + 2:i + 4], "big"), veri=b[i + 8:ip_son])
    return None


# ---------- DNS ----------
def _dns_ad(p, i, derinlik=0):
    parca = []
    while i < len(p):
        n = p[i]
        if n == 0:
            return ".".join(parca), i + 1
        if n & 0xC0 == 0xC0:
            if derinlik > 10:
                return None, i
            ad, _ = _dns_ad(p, ((n & 0x3F) << 8) | p[i + 1], derinlik + 1)
            return (".".join(parca + [ad]) if ad else None), i + 2
        parca.append(p[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    return None, i


def dns_coz(p):
    """(yanit_mi, sorgu_adi, [ip...]) ya da None."""
    try:
        if len(p) < 17:
            return None
        flags, qd, an = struct.unpack(">HHH", p[2:8])
        if qd != 1 or flags & 0x7800:  # tek soru, standart sorgu
            return None
        ad, i = _dns_ad(p, 12)
        if not ad:
            return None
        i += 4
        ipler = []
        for _ in range(an if flags & 0x8000 else 0):
            _, i = _dns_ad(p, i)
            tip, _, _, ln = struct.unpack(">HHIH", p[i:i + 10])
            i += 10
            if tip == 1 and ln == 4:
                ipler.append(".".join(map(str, p[i:i + 4])))
            elif tip == 28 and ln == 16:
                import ipaddress
                ipler.append(str(ipaddress.IPv6Address(p[i:i + 16])))
            i += ln
        return bool(flags & 0x8000), ad.lower(), ipler
    except Exception:
        return None


# ---------- TLS ClientHello ----------
def client_hello_sni(hs):
    """hs: handshake mesajı. Dönüş: (durum, sni, ech) durum: 'tamam' | 'eksik' | 'degil'."""
    if len(hs) < 4:
        return "eksik", None, False
    if hs[0] != 1:
        return "degil", None, False
    if len(hs) < 4 + int.from_bytes(hs[1:4], "big"):
        return "eksik", None, False
    try:
        i = 4 + 2 + 32
        i += 1 + hs[i]
        i += 2 + int.from_bytes(hs[i:i + 2], "big")
        i += 1 + hs[i]
        son = i + 2 + int.from_bytes(hs[i:i + 2], "big")
        i += 2
        sni, ech = None, False
        while i + 4 <= son:
            tip, ln = struct.unpack(">HH", hs[i:i + 4])
            if tip == 0:
                n = int.from_bytes(hs[i + 7:i + 9], "big")
                sni = hs[i + 9:i + 9 + n].decode("ascii", "replace").lower()
            elif tip == 0xFE0D:
                ech = True
            i += 4 + ln
        return "tamam", sni, ech
    except Exception:
        return "degil", None, False


def tls_kayit_sni(veri):
    if len(veri) < 6 or veri[0] != 0x16 or veri[1] != 3:
        return "degil", None, False
    hs, i = b"", 0
    while i + 5 <= len(veri) and veri[i] == 0x16:
        ln = int.from_bytes(veri[i + 3:i + 5], "big")
        hs += veri[i + 5:i + 5 + ln]
        i += 5 + ln
    return client_hello_sni(hs)


# ---------- HTTP ----------
SATIR = bytes([13, 10])
_METOTLAR = (b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"CONNECT")


def _http_coz(veri):
    """(host, yol) | 'eksik' | 'degil'"""
    ilk = veri.split(b" ", 1)[0]
    if ilk not in _METOTLAR:
        return "eksik" if any(m.startswith(ilk) for m in _METOTLAR) else "degil"
    if SATIR + SATIR not in veri and len(veri) < 4000:
        return "eksik"
    satirlar = veri.split(SATIR)
    parca = satirlar[0].split(b" ")
    yol = parca[1].decode("ascii", "replace") if len(parca) > 1 else "/"
    host = next((x.split(b":", 1)[1].strip().decode("ascii", "replace") for x in satirlar[1:]
                 if x.lower().startswith(b"host:")), "")
    return (host, yol) if host else "degil"


# ---------- QUIC Initial (v1) ----------
_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")


def _etiket(secret, label, n):
    full = b"tls13 " + label
    info = struct.pack(">H", n) + bytes([len(full)]) + full + b"\x00"
    return hmac.new(secret, info + b"\x01", hashlib.sha256).digest()[:n]


def _varint(p, i):
    l = 1 << (p[i] >> 6)
    v = p[i] & 0x3F
    for k in range(1, l):
        v = (v << 8) | p[i + k]
    return v, i + l


def quic_crypto(p):
    """İstemci Initial paketini çözer: (dcid, [(offset, veri)]) ya da None."""
    try:
        if len(p) < 30 or not p[0] & 0x80 or p[1:5] != b"\x00\x00\x00\x01" or (p[0] >> 4) & 3 != 0:
            return None
        i = 5
        dcid = p[i + 1:i + 1 + p[i]]
        i += 1 + p[i]
        i += 1 + p[i]
        tl, i = _varint(p, i)
        i += tl
        ln, i = _varint(p, i)
        sec = _etiket(hmac.new(_SALT, dcid, hashlib.sha256).digest(), b"client in", 32)
        key, iv, hp = _etiket(sec, b"quic key", 16), _etiket(sec, b"quic iv", 12), _etiket(sec, b"quic hp", 16)
        enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
        mask = enc.update(p[i + 4:i + 20]) + enc.finalize()
        b0 = p[0] ^ (mask[0] & 0x0F)
        pnl = (b0 & 3) + 1
        pnb = bytes(x ^ y for x, y in zip(p[i:i + pnl], mask[1:1 + pnl]))
        baslik = bytes([b0]) + p[1:i] + pnb
        nonce = bytes(a ^ b for a, b in zip(iv, int.from_bytes(pnb, "big").to_bytes(12, "big")))
        acik = AESGCM(key).decrypt(nonce, p[i + pnl:i + ln], baslik)
    except Exception:
        return None
    parcalar, j = [], 0
    try:
        while j < len(acik):
            t = acik[j]
            if t in (0, 1):
                j += 1
            elif t == 6:
                off, j = _varint(acik, j + 1)
                n, j = _varint(acik, j)
                parcalar.append((off, acik[j:j + n]))
                j += n
            elif t in (2, 3):
                _, j = _varint(acik, j + 1)
                _, j = _varint(acik, j)
                cnt, j = _varint(acik, j)
                _, j = _varint(acik, j)
                for _ in range(cnt * 2 + (3 if t == 3 else 0)):
                    _, j = _varint(acik, j)
            else:
                break
    except Exception:
        pass
    return dcid, parcalar


def _birlestir(parcalar):
    """{offset: veri} → 0'dan başlayan kesintisiz bayt dizisi."""
    out = b""
    while True:
        ek = None
        for off, v in parcalar.items():
            if off <= len(out) < off + len(v):
                ek = v[len(out) - off:]
                break
        if not ek:
            return out
        out += ek


# ---------- Port → program ----------
class PortHaritasi:
    def __init__(self):
        self.harita, self.adlar, self.son = {}, {}, 0
        self.kilit = threading.Lock()

    def _yenile(self):
        h = {}
        try:
            for c in psutil.net_connections("inet"):
                if c.laddr and c.pid:
                    h[c.laddr.port] = c.pid
        except Exception:
            pass
        self.harita, self.son = h, time.time()

    def bul(self, port):
        with self.kilit:
            pid = self.harita.get(port)
            if pid is None and time.time() - self.son > 0.03:
                self._yenile()
                pid = self.harita.get(port)
        if not pid:
            return "?"
        if pid not in self.adlar:
            try:
                ad = psutil.Process(pid).name()
            except Exception:
                ad = "?"
            if ad.lower() == "svchost.exe":
                ad = "Windows (svchost)"
            self.adlar[pid] = ad
        return self.adlar[pid]


# ---------- Canlı izleyici ----------
FILTRE = "udp or (tcp and (port 80 or port 443 or port 53))"
YOK_SAY = (".in-addr.arpa", ".ip6.arpa", ".local", ".lan")


class Izleyici:
    def __init__(self, guid):
        self.guid = guid
        self.calisiyor = False
        self.hata = None
        self.satirlar = {}
        self.ip_ad = {}
        self.kilit = threading.Lock()
        self.portlar = PortHaritasi()
        self._tcp, self._quic = {}, {}

    def baslat(self):
        if self.calisiyor:
            return
        self.hata, self.calisiyor = None, True
        threading.Thread(target=self._dongu, daemon=True).start()

    def durdur(self):
        self.calisiyor = False

    def temizle(self):
        with self.kilit:
            self.satirlar.clear()

    def _ekle(self, program, site, yontem, hedef, yedek=False):
        if not site or site.endswith(YOK_SAY):
            return
        k = (program, site, yontem)
        simdi = time.strftime("%H:%M:%S")
        with self.kilit:
            if yedek and any(a[0] == program and a[1] == site for a in self.satirlar):
                return
            s = self.satirlar.get(k)
            if s:
                s["adet"] += 1
                s["son"] = simdi
            else:
                self.satirlar[k] = dict(ilk=simdi, son=simdi, program=program, site=site,
                                        yontem=yontem, hedef=hedef, adet=1)

    def durum(self):
        with self.kilit:
            satir = sorted(self.satirlar.values(), key=lambda s: s["son"], reverse=True)
        return dict(calisiyor=self.calisiyor, hata=self.hata, satirlar=satir[:500],
                    site_sayisi=len({s["site"] for s in satir}),
                    dns=len({s["site"] for s in satir if s["yontem"].startswith("DNS")}),
                    http=len({s["site"] for s in satir if s["yontem"] == "HTTP"}))

    def _dongu(self):
        try:
            y = Yakalayici(self.guid, FILTRE)
        except Exception as e:
            self.hata, self.calisiyor = str(e), False
            return
        try:
            for p in y.oku(lambda: not self.calisiyor):
                try:
                    self._isle(p)
                except Exception:
                    pass
        finally:
            y.kapat()
            self.calisiyor = False

    def _isle(self, p):
        v, sp, dp = p["veri"], p["sport"], p["dport"]
        if p["proto"] == "udp":
            if dp in DNS_PORTLARI or sp in DNS_PORTLARI:
                d = dns_coz(v)
                if not d:
                    return
                yanit, ad, ipler = d
                if yanit:
                    for ip in ipler:
                        self.ip_ad[ip] = ad
                else:
                    self._ekle(self._dns_program(sp), ad, "DNS (şifresiz)", f"{p['dst']}:{dp}")
            elif dp == 443:
                self._quic_isle(p)
            return
        # TCP
        if dp == 53:
            d = dns_coz(v[2:])
            if d and not d[0]:
                self._ekle(self._dns_program(sp), d[1], "DNS (şifresiz)", f"{p['dst']}:53")
        elif dp in (80, 443):
            self._tcp_isle(p)

    def _dns_program(self, port):
        ad = self.portlar.bul(port)  # Windows DNS hizmeti her sorguda kısa ömürlü port açar; eşleme çoğu zaman yetişmez
        return "Windows DNS" if ad in ("?", "Windows (svchost)") else ad

    def _tcp_isle(self, p):
        if p["ttl"] < 20:  # GoodbyeDPI sahte paketleri (düşük TTL) gerçek trafik değil
            return
        k = (p["src"], p["sport"], p["dst"], p["dport"])
        st = self._tcp.get(k)
        if p["flags"] & 0x02:  # SYN: program adını bağlantı kurulurken al (kısa ömürlü süreçler için)
            self._tcp[k] = dict(bas=(p["seq"] + 1) & 0xFFFFFFFF, seg={}, t=time.time(), bitti=False,
                                program=self.portlar.bul(p["sport"]))
            self._temizlik()
            return
        if not p["veri"]:
            return
        if st is None:
            st = self._tcp[k] = dict(bas=None, seg={}, t=time.time(), bitti=False, program=None)
        if st["bitti"]:
            return
        st["seg"][p["seq"]] = p["veri"]
        bas = st["bas"] if st["bas"] is not None else min(st["seg"])
        veri = _birlestir({(s - bas) & 0xFFFFFFFF: d for s, d in st["seg"].items()})
        program = st["program"] if st["program"] not in (None, "?") else self.portlar.bul(p["sport"])
        if p["dport"] == 80:
            durum = _http_coz(veri)
            if durum == "eksik" and len(st["seg"]) <= 15:
                return
            st["bitti"] = True
            if isinstance(durum, tuple):
                host, yol = durum
                self._ekle(program, host.lower(), "HTTP", "http://" + host + yol[:80])
            return
        durum, sni, ech = tls_kayit_sni(veri)
        if durum == "eksik" and len(st["seg"]) <= 15:
            return
        st["bitti"] = True
        if durum == "tamam" and sni:
            self.ip_ad[p["dst"]] = sni
            self._ekle(program, sni, "HTTPS adı (SNI)" + (" · ECH" if ech else ""), p["dst"])
        elif self.ip_ad.get(p["dst"]):  # ClientHello görülmedi (izlemeden önce açılmış), ad önceki DNS'ten
            self._ekle(program, self.ip_ad[p["dst"]], "IP → DNS'ten", p["dst"], yedek=True)

    def _quic_isle(self, p):
        r = quic_crypto(p["veri"])
        if not r:
            return
        dcid, parcalar = r
        k = (p["src"], p["sport"], dcid)
        st = self._quic.setdefault(k, dict(seg={}, t=time.time(), bitti=False))
        if st["bitti"]:
            return
        for off, d in parcalar:
            st["seg"][off] = d
        durum, sni, ech = client_hello_sni(_birlestir(st["seg"]))
        if durum == "tamam" or len(st["seg"]) > 30:
            st["bitti"] = True
            ad = sni or self.ip_ad.get(p["dst"])
            if sni:
                self.ip_ad[p["dst"]] = sni
            if ad:
                self._ekle(self.portlar.bul(p["sport"]), ad, "QUIC adı (SNI)" + (" · ECH" if ech else ""), p["dst"])
        self._temizlik()

    def _temizlik(self):
        if len(self._tcp) + len(self._quic) < 3000:
            return
        sinir = time.time() - 30
        for d in (self._tcp, self._quic):
            for k in [k for k, v in d.items() if v["t"] < sinir]:
                del d[k]
