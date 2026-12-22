"""Tek seferlik tarama: bu PC'de sağlayıcının neleri görebildiğini 9 kontrolle bulur. Hiçbir ayarı değiştirmez."""
import glob, ipaddress, json, os, random, re, shlex, socket, ssl, string, subprocess, threading, time, urllib.request, winreg

import psutil

import izleme

YESIL, SARI, KIRMIZI, BILGI = "yesil", "sari", "kirmizi", "bilgi"

BILINEN_DNS = {
    "1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "2606:4700:4700::1111": "Cloudflare", "2606:4700:4700::1001": "Cloudflare",
    "8.8.8.8": "Google", "8.8.4.4": "Google", "2001:4860:4860::8888": "Google", "2001:4860:4860::8844": "Google",
    "9.9.9.9": "Quad9", "149.112.112.112": "Quad9", "77.88.8.8": "Yandex", "77.88.8.1": "Yandex",
    "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS", "94.140.14.14": "AdGuard", "94.140.15.15": "AdGuard",
    "100.100.100.100": "Tailscale",
}
VPN_ANAHTAR = re.compile(r"tap|tun|wireguard|wintun|tailscale|openvpn|nordlynx|proton|mullvad|warp|zerotier|vpn|fortinet|cisco anyconnect", re.I)

PS = r"""
$ErrorActionPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$ad = @(Get-NetAdapter)
function Get-Adp($i){ $a = $ad | ? ifIndex -eq $i; [ordered]@{ifIndex=$i; ad=$a.Name; guid=[string]$a.InterfaceGuid; aciklama=$a.InterfaceDescription; donanim=[bool]$a.HardwareInterface} }
function Get-Rota($p,$f){ @(Get-NetRoute -DestinationPrefix $p | % { $m = (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily $f).InterfaceMetric; $x = Get-Adp $_.ifIndex; $x.metrik = [int]$_.RouteMetric + [int]$m; $x } | Sort-Object { $_.metrik }) }
$o = [ordered]@{}
$o.rota4 = Get-Rota '0.0.0.0/0' 'IPv4'
$o.rota6 = Get-Rota '::/0' 'IPv6'
$o.acik = @($ad | ? Status -eq 'Up' | % { Get-Adp $_.ifIndex })
$o.dns = @(Get-DnsClientServerAddress | ? { $_.ServerAddresses } | % { [ordered]@{ad=$_.InterfaceAlias; ifIndex=$_.InterfaceIndex; aile=[int]$_.AddressFamily; sunucular=@($_.ServerAddresses)} })
$o.doh = @(Get-DnsClientDohServerAddress | % { [ordered]@{ip=$_.ServerAddress; sablon=$_.DohTemplate; otomatik=[bool]$_.AutoUpgrade; udp_izin=[bool]$_.AllowFallbackToUdp} })
$o.ipv6_genel = @(Get-NetIPAddress -AddressFamily IPv6 | ? { $_.PrefixOrigin -in 'RouterAdvertisement','Dhcp' -and $_.AddressState -eq 'Preferred' } | % { $_.IPAddress })
$o.gdpi = @(Get-CimInstance Win32_Service | ? { $_.PathName -like '*goodbyedpi*' } | % { [ordered]@{ad=$_.Name; durum=$_.State; komut=$_.PathName} })
$o.gdpi_surec = @(Get-CimInstance Win32_Process -Filter "Name='goodbyedpi.exe'" | % { $_.CommandLine })
$o | ConvertTo-Json -Depth 5 -Compress
"""


def _ps():
    r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", PS],
                       capture_output=True, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
    v = json.loads(r.stdout.decode("utf-8", "replace").strip() or "{}")
    for k in ("rota4", "rota6", "acik", "dns", "doh", "ipv6_genel", "gdpi", "gdpi_surec"):
        x = v.get(k) or []
        v[k] = x if isinstance(x, list) else [x]
    for d in v["dns"]:
        s = d.get("sunucular")
        s = s if isinstance(s, list) else [s]
        # fec0:0:0:ffff::1-3 Windows'un içi boş yer tutucusu, gerçek sunucu değil
        d["sunucular"] = [x for x in dict.fromkeys(s) if x and not x.lower().startswith("fec0:0:0:ffff::")]
    return v


def _reg(kok, yol, ad, varsayilan=None):
    try:
        with winreg.OpenKey(kok, yol) as k:
            return winreg.QueryValueEx(k, ad)[0]
    except OSError:
        return varsayilan


def _alt_anahtarlar(kok, yol):
    try:
        with winreg.OpenKey(kok, yol) as k:
            return [winreg.EnumKey(k, i) for i in range(winreg.QueryInfoKey(k)[0])]
    except OSError:
        return []


def dns_kimin(ip):
    if ip in BILINEN_DNS:
        return BILINEN_DNS[ip]
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
        if a.is_private or a.is_link_local:
            return "modem (yerel ağ)"
    except ValueError:
        pass
    return "sağlayıcı / bilinmeyen"


def _vpn_mu(a):
    return bool(a) and not a.get("donanim") and bool(VPN_ANAHTAR.search((a.get("aciklama") or "") + " " + (a.get("ad") or "")))


def _k(no, baslik, durum, ozet, saglayici, ayrinti=(), oneri=""):
    return dict(no=no, baslik=baslik, durum=durum, ozet=ozet, saglayici=saglayici, ayrinti=list(ayrinti), oneri=oneri)


# ---------- 2) Windows DoH ----------
def _doh_etkin(guid, sunucu, doh):
    """Bu adaptörde bu sunucu için Windows şifreli DNS gerçekten devrede mi?"""
    temel = r"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\{%s}" % guid.strip("{}")
    for bolum in ("DohInterfaceSettings", "DohProfileSettings"):
        for aile in ("Doh", "Doh6"):
            yol = rf"{temel}\{bolum}\{aile}\{sunucu}"
            if _reg(winreg.HKEY_LOCAL_MACHINE, yol, "DohFlags", 0):
                return True
    oto = _reg(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters", "EnableAutoDoh", 0)
    return oto == 2 and any(d["ip"] == sunucu and d["otomatik"] for d in doh)


# ---------- 3) Tarayıcılar ----------
TARAYICILAR = [
    ("Chrome", r"Google\Chrome\User Data", r"SOFTWARE\Policies\Google\Chrome"),
    ("Edge", r"Microsoft\Edge\User Data", r"SOFTWARE\Policies\Microsoft\Edge"),
    ("Brave", r"BraveSoftware\Brave-Browser\User Data", r"SOFTWARE\Policies\BraveSoftware\Brave"),
]


def tarayici_dns():
    sonuc = []
    yerel = os.environ.get("LOCALAPPDATA", "")
    for ad, klasor, politika in TARAYICILAR:
        ls = os.path.join(yerel, klasor, "Local State")
        if not os.path.exists(ls):
            continue
        mod, kaynak = "automatic", "varsayılan"
        try:
            j = json.load(open(ls, encoding="utf-8"))
            m = (j.get("dns_over_https") or {}).get("mode")
            if m:
                mod, kaynak = m, "ayar"
        except Exception:
            pass
        for kok in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            p = _reg(kok, politika, "DnsOverHttpsMode")
            if p:
                mod, kaynak = p, "kurum politikası"
        sonuc.append((ad, mod, kaynak))
    for prefs in glob.glob(os.path.join(os.environ.get("APPDATA", ""), r"Mozilla\Firefox\Profiles\*\prefs.js")):
        m = re.search(r'user_pref\("network\.trr\.mode",\s*(\d)\)', open(prefs, encoding="utf-8", errors="replace").read())
        trr = int(m.group(1)) if m else 0
        sonuc.append(("Firefox", {2: "automatic", 3: "secure"}.get(trr, "off"), "ayar" if m else "varsayılan"))
        break
    return sonuc


# ---------- 4-5) Canlı test ----------
def canli_test(guid):
    """Rastgele bir adı sorgulatır ve TLS bağlantısı açar; yakalamada ne açık göründüğünü döndürür."""
    rastgele = "ag-aynasi-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=10)) + ".example.com"
    iz = izleme.Izleyici(guid)
    iz.baslat()
    time.sleep(0.8)
    if iz.hata:
        return None, iz.hata

    def dns():
        try:
            socket.getaddrinfo(rastgele, 80)
        except OSError:
            pass

    threading.Thread(target=dns, daemon=True).start()
    try:
        with socket.create_connection(("www.wikipedia.org", 443), timeout=5) as s:
            with ssl.create_default_context().wrap_socket(s, server_hostname="www.wikipedia.org"):
                pass
    except OSError:
        pass
    time.sleep(2)
    iz.durdur()
    time.sleep(0.4)
    d = iz.durum()
    dns_satir = [s for s in d["satirlar"] if s["site"] == rastgele]
    sni_satir = [s for s in d["satirlar"] if s["site"] == "www.wikipedia.org" and "SNI" in s["yontem"]]
    return dict(ad=rastgele, dns=dns_satir, sni=sni_satir), d["hata"]


def _gdpi_dns(komut):
    try:
        a = shlex.split(komut, posix=False)
    except ValueError:
        a = komut.split()
    def deger(anahtar):
        return a[a.index(anahtar) + 1] if anahtar in a and a.index(anahtar) + 1 < len(a) else None
    return deger("--dns-addr"), deger("--dns-port"), ("--blacklist" in a)


# ---------- Ana tarama ----------
def tara(ilerleme=lambda metin: None):
    kontroller = []
    ilerleme("Ağ ayarları okunuyor…")
    v = _ps()
    rota4 = v["rota4"]
    varsayilan = rota4[0] if rota4 else None
    vpn_rota = _vpn_mu(varsayilan)
    fiziksel = next((r for r in rota4 if r.get("donanim")), varsayilan)  # sağlayıcıya giden gerçek kablo/Wi-Fi
    gdpi = next((g for g in v["gdpi"] if g.get("durum") == "Running"), None)
    gdpi_komut = gdpi["komut"] if gdpi else (v["gdpi_surec"][0] if v["gdpi_surec"] else None)
    gdpi_addr, gdpi_port, gdpi_liste = _gdpi_dns(gdpi_komut) if gdpi_komut else (None, None, False)

    # 1-2) DNS sunucuları + Windows DoH
    acik_idx = {a["ifIndex"] for a in v["acik"]}
    satirlar, varsayilan_sunucular, sifreli, sifresiz = [], [], [], []
    for d in v["dns"]:
        if d["ifIndex"] not in acik_idx:
            continue
        guid = next((a["guid"] for a in v["acik"] if a["ifIndex"] == d["ifIndex"]), "")
        for s in d["sunucular"]:
            etkin = _doh_etkin(guid, s, v["doh"])
            (sifreli if etkin else sifresiz).append(s)
            satirlar.append(f"{d['ad']}: {s} → {dns_kimin(s)}" + (" (şifreli)" if etkin else ""))
            if varsayilan and d["ifIndex"] == varsayilan["ifIndex"]:
                varsayilan_sunucular.append(s)
    kimler = {dns_kimin(s) for s in varsayilan_sunucular}
    yerel_var = any(k in ("modem (yerel ağ)", "sağlayıcı / bilinmeyen") for k in kimler)
    tum_sifreli = varsayilan_sunucular and all(s in sifreli for s in varsayilan_sunucular)
    if gdpi_addr:
        satirlar.append(f"GoodbyeDPI tüm sorguları {gdpi_addr}:{gdpi_port} ({dns_kimin(gdpi_addr)}) adresine yönlendiriyor")
    if tum_sifreli:
        k1 = _k(1, "DNS sunucuları", YESIL, "İnternet bağlantının DNS sunucuları şifreli kullanılıyor.",
                "Sağlayıcı hangi DNS sunucusuna bağlandığını görür ama sorduğun site adlarını göremez.", satirlar)
    elif yerel_var:
        k1 = _k(1, "DNS sunucuları", KIRMIZI, "DNS sorguları modeme / sağlayıcıya gidiyor.",
                "Modem sorguları sağlayıcının DNS'ine iletir: sağlayıcı açtığın her sitenin adını görür, kaydedebilir ve engelleyebilir.",
                satirlar, "DNS'i Cloudflare/Google gibi şifreli DNS destekleyen bir sunucuya çevirip şifrelemeyi açmak.")
    else:
        k1 = _k(1, "DNS sunucuları", SARI, "Genel bir DNS kullanılıyor ama şifresiz.",
                "Kaydı başka şirket tutar, fakat sorgular şifresiz gittiği için sağlayıcı yine site adlarını okuyabilir.",
                satirlar, "Windows'ta bu sunucu için şifreli DNS'i (DoH) açmak.")
    if gdpi_addr and not tum_sifreli:
        k1["ayrinti"].append("Not: Windows modeme sorduğunu sanıyor; gerçekte sorgular GoodbyeDPI üzerinden Yandex'e şifresiz gidiyor (canlı test kanıtlar).")
    kontroller.append(k1)

    oto = _reg(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters", "EnableAutoDoh", 0)
    ayr2 = [f"Tanımlı şifreli DNS şablonu: {len(v['doh'])} adet",
            "Otomatik yükseltme (EnableAutoDoh): " + ("açık" if oto == 2 else "kapalı")]
    ayr2 += [f"Şifreli kullanılan: {s}" for s in sifreli]
    if sifreli and tum_sifreli:
        k2 = _k(2, "Windows şifreli DNS (DoH)", YESIL, "Windows DNS'i şifreli gönderiyor.",
                "Sağlayıcı DNS içeriğini göremez.", ayr2)
    elif sifreli:
        k2 = _k(2, "Windows şifreli DNS (DoH)", SARI, "Şifreli DNS yalnız bazı sunucularda açık.",
                "Şifresiz kalan sunuculara giden sorguları sağlayıcı okuyabilir.", ayr2,
                "Tüm DNS sunucularında şifrelemeyi açmak ya da şifresizleri kaldırmak.")
    else:
        k2 = _k(2, "Windows şifreli DNS (DoH)", KIRMIZI, "Windows DNS'i şifresiz gönderiyor.",
                "Windows'un ve tarayıcı dışındaki tüm programların (oyunlar, Discord, Steam…) sorduğu her ad düz metin gider.",
                ayr2, "Ayarlar > Ağ > DNS: Cloudflare/Google + 'Şifreli (yalnızca HTTPS üzerinden DNS)'.")
    kontroller.append(k2)

    # 3) Tarayıcılar
    ilerleme("Tarayıcı ayarları okunuyor…")
    tar = tarayici_dns()
    bilinen_saglayici = varsayilan_sunucular and all(s in BILINEN_DNS for s in varsayilan_sunucular)
    ayr3, notlar = [], {"secure": "güvenli (her zaman şifreli)", "automatic": "otomatik", "off": "kapalı"}
    for ad, mod, kaynak in tar:
        ayr3.append(f"{ad}: {notlar.get(mod, mod)} ({kaynak})")
    if not tar:
        k3 = _k(3, "Tarayıcı şifreli DNS", BILGI, "Desteklenen tarayıcı bulunamadı.", "—")
    elif all(m == "secure" for _, m, _ in tar):
        k3 = _k(3, "Tarayıcı şifreli DNS", YESIL, "Tarayıcılar DNS'i kendileri şifreliyor.",
                "Tarayıcıda açtığın sitelerin DNS sorgusunu sağlayıcı göremez.", ayr3)
    elif any(m == "off" for _, m, _ in tar) or not bilinen_saglayici:
        if not bilinen_saglayici:
            ayr3.append("'Otomatik' yalnız Windows DNS'i Cloudflare/Google gibi tanınan bir sunucuysa şifreler; "
                        "şu an DNS modem olduğu için otomatik mod şifreleme YAPMIYOR.")
        k3 = _k(3, "Tarayıcı şifreli DNS", KIRMIZI, "Tarayıcı DNS'i fiilen şifresiz.",
                "Tarayıcıda açtığın sitelerin adları DNS'te düz metin görünür.", ayr3,
                "Tarayıcı ayarı > Güvenlik > 'Güvenli DNS kullan' → Cloudflare gibi bir sağlayıcı seçmek.")
    else:
        k3 = _k(3, "Tarayıcı şifreli DNS", SARI, "Otomatik modda: büyük ihtimalle şifreli.",
                "Tanınan DNS kullanıldığı için tarayıcı şifreliyor olabilir; garanti değil.", ayr3,
                "Otomatik yerine 'güvenli' modu seçmek.")
    kontroller.append(k3)

    # 4-5) Canlı test (sağlayıcıya giden fiziksel bağlantıda yakalama)
    ilerleme("Canlı sızıntı testi yapılıyor…")
    test, hata = (None, "Bağlantı bulunamadı") if not fiziksel else canli_test(fiziksel["guid"])
    if test is None:
        neden = "Npcap kurulu değil veya yakalama açılamadı" + (f": {hata}" if hata else "")
        kontroller.append(_k(4, "Canlı DNS sızıntı testi", BILGI, "Test yapılamadı.", neden))
        kontroller.append(_k(5, "Site adı görünürlüğü (SNI)", BILGI, "Test yapılamadı.", neden))
    else:
        if test["dns"]:
            hedefler = ", ".join(sorted({s["hedef"] for s in test["dns"]}))
            kontroller.append(_k(4, "Canlı DNS sızıntı testi", KIRMIZI, "Test sorgusu ağdan düz metin çıktı.",
                                 f"Uydurma '{test['ad']}' adını sorduk; kablodan şifresiz gittiği görüldü → sağlayıcı da görür.",
                                 [f"Gittiği yer: {hedefler}"], "DNS'i şifrelemek (madde 2-3) veya VPN."))
        else:
            kontroller.append(_k(4, "Canlı DNS sızıntı testi", YESIL, "Test sorgusu ağda düz metin görülmedi.",
                                 "DNS şifreli ya da VPN içinden gidiyor; sağlayıcı sorguyu okuyamaz.", [f"Test adı: {test['ad']}"]))
        if test["sni"]:
            kontroller.append(_k(5, "Site adı görünürlüğü (SNI)", KIRMIZI, "HTTPS'te bile site adı açık gidiyor.",
                                 "Şifreli bağlantının ilk paketinde site adı (SNI) düz metin: sağlayıcı DNS şifreli olsa bile "
                                 "hangi siteye girdiğini görür. Sayfa içeriğini, şifreleri, aramaları ise göremez.",
                                 ["Test: www.wikipedia.org → adı paketten okunabildi",
                                  "Bazı siteler (Cloudflare arkasındakiler) ECH ile adı gizleyebilir; canlı izlemede '· ECH' olarak görünür."],
                                 "Site adlarını tamamen gizlemenin tek yolu VPN."))
        else:
            kontroller.append(_k(5, "Site adı görünürlüğü (SNI)", YESIL, "Test bağlantısında site adı görülmedi.",
                                 "Trafik büyük ihtimalle VPN tünelinden gidiyor; sağlayıcı yalnız VPN sunucusunu görür."))

    # 6) Şifresiz HTTP
    ilerleme("Açık bağlantılar inceleniyor…")
    http = []
    for c in psutil.net_connections("inet"):
        if c.raddr and c.raddr.port == 80 and c.status == psutil.CONN_ESTABLISHED:
            try:
                ad = psutil.Process(c.pid).name() if c.pid else "?"
            except Exception:
                ad = "?"
            http.append(f"{ad} → {c.raddr.ip}")
    http = sorted(set(http))
    if http:
        kontroller.append(_k(6, "Şifresiz HTTP bağlantıları", KIRMIZI, f"{len(http)} şifresiz bağlantı açık.",
                             "Bu bağlantılarda sağlayıcı tam adresi ve içeriği (sayfa, indirilen dosya) okuyabilir.", http,
                             "Hangi programın olduğuna bakıp gerekiyorsa HTTPS'li sürümünü kullanmak."))
    else:
        kontroller.append(_k(6, "Şifresiz HTTP bağlantıları", YESIL, "Şu an şifresiz (HTTP) bağlantı yok.",
                             "Açık bağlantıların hepsi şifreli; içerik okunamaz."))

    # 7) VPN / GoodbyeDPI / proxy
    vpnler = [a for a in v["acik"] if _vpn_mu(a)]
    ayr7 = [f"VPN bağdaştırıcısı: {a['ad']} ({a['aciklama']})" for a in vpnler]
    if varsayilan:
        ayr7.append(f"İnternet trafiği şuradan çıkıyor: {varsayilan['ad']}")
    if gdpi_komut:
        ayr7.append("GoodbyeDPI çalışıyor" + (f": DNS → {gdpi_addr}:{gdpi_port} ({dns_kimin(gdpi_addr)}), şifresiz" if gdpi_addr else ""))
        ayr7.append("GoodbyeDPI engelleri aşmak için paketleri böler; gizlilik sağlamaz, sağlayıcı site adını yine görebilir"
                    + (" (yalnız kara listedeki sitelerde devrede)." if gdpi_liste else "."))
    if _reg(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", "ProxyEnable", 0):
        ayr7.append("Sistem proxy'si: " + str(_reg(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", "ProxyServer", "")))
    pac = _reg(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", "AutoConfigURL")
    if pac:
        ayr7.append(f"Otomatik proxy betiği: {pac}")
    if vpn_rota:
        k7 = _k(7, "VPN / GoodbyeDPI / proxy", YESIL, "İnternet trafiği VPN'den geçiyor.",
                "Sağlayıcı yalnız VPN sunucusuna şifreli veri gittiğini görür; siteleri göremez (VPN şirketi görebilir).", ayr7)
    elif vpnler:
        k7 = _k(7, "VPN / GoodbyeDPI / proxy", SARI, "VPN açık ama internet trafiğini taşımıyor.",
                "VPN yalnız kendi cihazların arasında kullanılıyor; internete giden her şey sağlayıcıdan doğrudan geçer.", ayr7,
                "Gizlilik isteniyorsa VPN'in 'tüm trafiği yönlendir' (exit node) seçeneği.")
    else:
        k7 = _k(7, "VPN / GoodbyeDPI / proxy", KIRMIZI, "VPN yok.",
                "Sağlayıcı bağlandığın tüm IP adreslerini ve site adlarını görür.", ayr7, "VPN kullanmak.")
    kontroller.append(k7)

    # 8) IPv6
    ayr8 = [f"Genel IPv6 adresi: {len(v['ipv6_genel'])} adet", f"IPv6 internet rotası: {'var' if v['rota6'] else 'yok'}"]
    v6dns = [s for d in v["dns"] if d["aile"] == 23 and d["ifIndex"] in acik_idx for s in d["sunucular"]]
    if v6dns:
        ayr8.append("IPv6 DNS: " + ", ".join(v6dns))
    if not v["rota6"]:
        k8 = _k(8, "IPv6 sızıntısı", YESIL, "IPv6 interneti yok.", "IPv6 üzerinden ayrıca bir sızıntı olamaz.", ayr8)
    elif vpn_rota and not _vpn_mu(v["rota6"][0]):
        k8 = _k(8, "IPv6 sızıntısı", KIRMIZI, "VPN'e rağmen IPv6 trafiği doğrudan çıkıyor.",
                "IPv6 destekleyen siteler VPN'i atlayıp sağlayıcıdan doğrudan açılır.", ayr8,
                "VPN'de IPv6 korumasını açmak ya da IPv6'yı kapatmak.")
    else:
        k8 = _k(8, "IPv6 sızıntısı", BILGI, "IPv6 açık, IPv4 ile aynı yoldan gidiyor.",
                "Ek bir sızıntı yok; IPv4 için geçerli olan her şey IPv6 için de geçerli.", ayr8)
    kontroller.append(k8)

    # 9) Genel IP / sağlayıcı
    ilerleme("Genel IP ve sağlayıcı soruluyor…")
    try:
        req = urllib.request.Request("https://ipinfo.io/json", headers={"User-Agent": "AgAynasi"})
        j = json.load(urllib.request.urlopen(req, timeout=6))
        org = re.sub(r"^AS\d+\s+", "", j.get("org", "?"))
        kontroller.append(_k(9, "Genel IP ve sağlayıcı", BILGI, f"{org} — {j.get('city', '?')}",
                             "Girdiğin siteler seni bu IP ile, bu sağlayıcıdan ve bu şehirden geliyor olarak görür.",
                             [f"Genel IP: {j.get('ip', '?')}", f"Ağ: {j.get('org', '?')}"]))
    except Exception as e:
        kontroller.append(_k(9, "Genel IP ve sağlayıcı", BILGI, "Öğrenilemedi.", f"ipinfo.io yanıt vermedi ({e.__class__.__name__})."))

    kirmizi = sum(k["durum"] == KIRMIZI for k in kontroller)
    sari = sum(k["durum"] == SARI for k in kontroller)
    puan = max(0, 100 - 15 * kirmizi - 6 * sari)
    seviye = "Yüksek" if kirmizi >= 3 else "Orta" if kirmizi or sari else "Düşük"
    return dict(zaman=time.strftime("%d.%m.%Y %H:%M"), puan=puan, seviye=seviye, kontroller=kontroller,
                yakalama_guid=(fiziksel or {}).get("guid"))


def rapor_metni(sonuc):
    isaret = {YESIL: "[İYİ]", SARI: "[DİKKAT]", KIRMIZI: "[AÇIK]", BILGI: "[BİLGİ]"}
    s = [f"Ağ Aynası raporu — {sonuc['zaman']}", f"Gizlilik puanı: {sonuc['puan']}/100 · Sağlayıcının görebildikleri: {sonuc['seviye']}", ""]
    for k in sonuc["kontroller"]:
        s.append(f"{k['no']}. {isaret[k['durum']]} {k['baslik']}: {k['ozet']}")
        s.append(f"   Sağlayıcı: {k['saglayici']}")
        s += [f"   - {a}" for a in k["ayrinti"]]
        if k["oneri"]:
            s.append(f"   Ne yapılabilir: {k['oneri']}")
    return "\n".join(s)


if __name__ == "__main__":
    print(rapor_metni(tara(print)))
