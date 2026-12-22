# Net Mirror (Ağ Aynası)

**See what your internet provider can see.** A Windows desktop app that checks how much of your browsing leaks in plain sight, then shows it live, packet by packet.

![Platform](https://img.shields.io/badge/platform-Windows-0078D4) ![Python](https://img.shields.io/badge/python-3-3776AB) ![License](https://img.shields.io/badge/license-MIT-green)

## What it does

**Nine-point scan**

1. DNS servers in use
2. Windows encrypted DNS (DoH)
3. Browser encrypted DNS
4. Live DNS leak test
5. Site name visibility (SNI)
6. Unencrypted HTTP connections
7. VPN / GoodbyeDPI / proxy
8. IPv6 leaks
9. Public IP and provider

**Live view** of every site name readable on the wire, with the program that asked for it: plain DNS, TLS SNI, HTTP and QUIC.

It is read-only: the app never changes a system setting.

## How it works

- Packets are captured through Npcap with `ctypes`; there is no Wireshark or Scapy dependency.
- QUIC Initial packets are decrypted with the public keys defined in RFC 9001 to read the server name, just as an on-path observer could.
- The leak test looks up a random name, opens a TLS connection to Wikipedia, and checks what was visible in the capture.
- The only third-party API is `ipinfo.io`, used for the public IP check.

## Run

Requires Windows, Python 3 and [Npcap](https://npcap.com/) for live capture.

```powershell
pip install -r requirements.txt
python ag_aynasi.py
```

To build a single `.exe`: `pip install pyinstaller`, then run `derle.bat`.

The interface is in Turkish. Only use it on your own computer and network.

## Türkçe

İnternet sağlayıcının bu bilgisayardan neleri görebildiğini gösteren Windows uygulaması: 9 kontrollü tarama ve canlı izleme (DNS, SNI, HTTP, QUIC). Hiçbir ayarı değiştirmez. Canlı izleme için Npcap gerekir.

## License

[MIT](LICENSE)
