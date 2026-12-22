"""Ağ Aynası — internet sağlayıcısının bu PC'den neleri görebildiğini gösterir. Hiçbir ayarı değiştirmez."""
import os, subprocess, sys, threading

import webview

import izleme
import tarama

KLASOR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))


class Api:
    def __init__(self):
        self.sonuc = None
        self.ilerleme = ""
        self.izleyici = None
        self.guid = None
        self.kilit = threading.Lock()

    def tara(self):
        if not self.kilit.acquire(blocking=False):
            return None
        try:
            self.sonuc = tarama.tara(lambda m: setattr(self, "ilerleme", m))
            self.guid = self.sonuc.get("yakalama_guid") or self.guid
            return self.sonuc
        except Exception as e:
            return dict(hata=f"Tarama başarısız: {e}")
        finally:
            self.ilerleme = ""
            self.kilit.release()

    def canli_baslat(self):
        if not self.guid:
            r = tarama._ps().get("rota4") or []
            g = next((x for x in r if x.get("donanim")), r[0] if r else None)
            self.guid = g and g.get("guid")
        if not self.guid:
            return "İnternete bağlı bir ağ bağdaştırıcısı bulunamadı."
        if self.izleyici is None:
            self.izleyici = izleme.Izleyici(self.guid)
        self.izleyici.baslat()
        return ""

    def canli_durdur(self):
        if self.izleyici:
            self.izleyici.durdur()

    def temizle(self):
        if self.izleyici:
            self.izleyici.temizle()

    def canli_durum(self):
        d = self.izleyici.durum() if self.izleyici else dict(calisiyor=False, hata=None, satirlar=[], site_sayisi=0, dns=0, http=0)
        d["ilerleme"] = self.ilerleme
        return d

    def rapor_kopyala(self):
        metin = tarama.rapor_metni(self.sonuc) if self.sonuc else "Ağ Aynası: henüz tarama yapılmadı."
        if self.izleyici:
            d = self.izleyici.durum()
            if d["satirlar"]:
                metin += (f"\n\nCanlı izleme: {d['site_sayisi']} farklı site, {d['dns']} tanesi şifresiz DNS'te, "
                          f"{d['http']} tanesi şifresiz HTTP'de görüldü.\n")
                metin += "\n".join(f"- {s['son']} {s['program']} → {s['site']} ({s['yontem']}, {s['adet']}x)" for s in d["satirlar"][:60])
        subprocess.run(["powershell", "-NoProfile", "-Command",
                        "[Console]::InputEncoding=[Text.Encoding]::UTF8; Set-Clipboard -Value ([Console]::In.ReadToEnd())"],
                       input=metin.encode("utf-8"), creationflags=subprocess.CREATE_NO_WINDOW)
        return True


if __name__ == "__main__":
    api = Api()
    webview.create_window("Ağ Aynası", os.path.join(KLASOR, "arayuz.html"), js_api=api, width=1180, height=800,
                          min_size=(900, 600), background_color="#0d1117")
    webview.start()
    if api.izleyici:
        api.izleyici.durdur()
