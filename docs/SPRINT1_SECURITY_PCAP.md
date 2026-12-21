# DEDEKTİF X — Sprint 1: HTTP güvenliği ve PCAP inceleme

## Neler yapıldı?

Bu geliştirme, mevcut `net_monitor.py` uygulaması ve genel bakış ekranına eklenmiştir. Bağımsız bir laboratuvar ürünü değildir.

### Yerel web arayüzü koruması

- Varsayılan `127.0.0.1:8080` çalışması korunur.
- Web sunucusu `--host 0.0.0.0` gibi dış ağ arayüzlerine bağlanmayı kabul etmez.
- Gelen HTTP isteklerinde `Host` başlığı ve istemcinin loopback IP'si kontrol edilir.
- JSON POST işlemlerinde `Origin` / `Sec-Fetch-Site` kontrolleri, `Content-Type` ve 64 KiB boyut limiti uygulanır.
- Bu **hesap oturumu, parola veya RBAC yerine geçmez**. Bilgisayar üzerinde yerel erişimi olan başka süreçler hâlâ uygulamayla konuşabilir. Bu nedenle ağ üzerinden erişime açmayın. Kalıcı güvenlik için kimlik doğrulama, oturum yönetimi, CSRF token, ayrıcalıklı eylem kapsamı ve işlem kayıtları sonraki zorunlu aşamadır.

### PCAP dosyasından gerçek inceleme

- `dedektifx_pcap.py` klasik Ethernet PCAP dosyalarını okur; IPv4 için TCP, UDP, ICMP ve diğer protokol istatistiklerini çıkartır.
- Üst IP uç noktaları ve kaynak→hedef akışları özetlenir; her paketin içeriği, DNS sorgu metinleri, parolalar ve TLS gövdeleri raporlanmaz.
- En fazla 25 MiB dosya ve 100.000 paket işlenir; hata ve eksik kayıtlar açıkça bildirilir.
- **PCAPNG, 802.11 Radiotap ve diğer link tipleri henüz desteklenmiyor.** Bunlar için TShark uyumlu bir dönüştürme/analiz modülü ayrıca gerekecek.
- Dosya yolu HTTP isteğinden alınmaz; yerel operatör ortam değişkeninden ayarlar. Böylece API üzerinden rastgele sunucu dosyası okutulamaz.

## Windows üzerinde kullanım

PowerShell'de PCAP yolunu uygulama başlamadan önce ayarla:

```powershell
$env:DEDEKTIFX_PCAP_PATH = "C:\\captures\\my-owned-network.pcap"
python net_monitor.py
```

Tarayıcıda `http://127.0.0.1:8080` aç ve ana sayfadaki **PCAP İnceleme** panelini kontrol et. Dosya yoksa veya desteklenmiyorsa panel bunu açıkça söyler.

Sadece kendi cihazınızın veya açıkça yetkilendirilmiş ağın paket kayıtlarını kullanın. Bir PCAP dosyasının kendisi üçüncü kişilere ait hassas veri içerebilir; kişisel kayıtları GitHub'a commit etmeyin.

## Testler

```powershell
python -m unittest discover -s tests -v
```

`tests/test_http_security.py` ve `tests/test_pcap.py` testleri eklenmiştir. GitHub Actions ayrıca Python derleme testlerini çalıştırır. Bunlar bir Windows uçtan uca kabul testi yerine geçmez.

## Sonraki iş sırası

1. **P0:** Kimlik doğrulama/RBAC ve gerçek işlem audit'i; mevcut korumalar yalnızca ara katmandır.
2. **P0:** PCAPNG ve TShark ile daha kapsamlı protokol analizi.
3. **P0:** Suricata kayıtlarını kalıcı SQLite olay deposuna bağlama.
4. **P1:** Kablosuz yönetim çerçevesi ve PMF durumunun, uyumlu adaptörle gerçek doğrulanması.
5. **P0:** Windows 11 üzerinde fiziksel kabul testleri: hotspot, adaptör, firewall, API ve UI.
