# DEDEKTİF X — Ürün teslim planı (21 Aralık 2026)

## Ürün tanımı

Mevcut `net_monitor.py` arayüzü merkez olmak üzere tek bir Windows ağ güvenliği ürünü. Bu çalışma planı **tamamlanmış bir ürün iddiası değildir**. Nihai doğrulama gerçek Windows donanımında yapılmalıdır.

## Mevcut, kodu görülen özellikler

- Aktif/pasif ağ keşfi, cihaz geçmişi, Wi-Fi keşfi, IDS ve trafik görünümü.
- `FakeWifiManager` ile Windows hotspot oluşturma/durdurma kodu.
- `netguard_inspector.py` içinde mevcut ağ yönlendirme/MITM ve deauth ile ilgili kod yolları; gerçek güvenlik, uyumluluk ve donanım testi yapılmadan hazır sayılmaz.
- Suricata EVE alarm okuma ve genel bakış paneli, ZAP JSON bulgu içe alma.
- Bağımsız, yerel yönetici tarafından başlatılan Nmap TCP incelemesi; yerel Windows Defender Firewall üzerinden IP engelleme/geri alma.
- Küresel sağlayıcı kaynaklı tehdit haritası.
- Yeni `dedektifx_hotspot_monitor.py`: uygulamanın kendi hotspot sanal adaptöründeki arayüz sayaçlarını okur. Gerçek paket gövdesini, kullanıcı kimlik bilgilerini, TLS verisini toplamaz ve yönlendirme yapmaz. `GET /api/hotspot_traffic` mevcut genel bakış ekranında bunları gösterir.

## En yüksek öncelikli teknik borç

1. **Ayrıcalıklı HTTP uç noktaları:** `/api/deauth`, `/api/fake_wifi`, `/api/device_mode`, `/api/term_exec` dahil tüm komut çalıştıran istekler için kimlik doğrulama, RBAC, oturum, CSRF, hedef kapsamı, audit ve geri alma denetimleri. Şu anda yetkisiz bir tarayıcı/ağ istemcisi tarafından erişilme riskini açıklığa kavuşturmak gerekir. Bu bitmeden uygulamayı LAN üzerinde erişilebilir servis olarak yayımlama.
2. **Gerçek özellik ile UI iddiasını eşleştirme:** Hotspot sayaçlarının, Suricata olaylarının, ZAP bulgularının, Nmap ve firewall eylemlerinin bağlantı testleri ve hata mesajları.
3. **Gizli veri temizliği:** Mevcut `devices.json` ve `events.log` public repoda takip edilmiş; gizlilik ve Git history analizi yapılmalı. `.gitignore` tek başına eski geçmişten silmez.
4. **Mimari:** Büyük `net_monitor.py` içindeki HTML/CSS/JS, HTTP ve iş mantığını aşamalı olarak ayır. Mevcut sayfaları ve kullanım akışını koru.
5. **Windows fiziksel testleri:** Npcap/Scapy, Wi-Fi adaptör capability, Wi-Fi Direct hotspot, yönetici yetkileri, firewall rollback ve bağlantı kesilmesi deneyleri.
6. **Olay deposu:** SQLite WAL, migrasyonlar, kanıt hash'leri, olay zaman çizelgesi ve güvenli rapor dışa aktarma.

## Aşamalar ve kabul ölçütleri

| Aşama | İş | Teslim koşulu |
|---|---|---|
| 0 | Mevcut uygulama regresyon ve güvenlik envanteri | Kritik HTTP eylemleri listelenmiş, smoke ve CI testleri geçmiş |
| 1 | Tek ürün mimarisi ve güvenli erişim | Kontrol paneli işlevini kaybetmeden auth + müdahale audit'i |
| 2 | Kablosuz güvenlik ve hotspot görünürlüğü | Gerçek sanal arayüzde ölçüm; cihazın sahipliği ve yakalama sınırı açık |
| 3 | IDS/SIEM bağlantıları | Suricata alarmı olay deposuna ve cihaz kimliğine bağlanmış |
| 4 | Yetkili güvenlik ölçümü | Scope'a bağlı Nmap; bağlantı doğrulaması; rapor |
| 5 | Kendi bilgisayarı savunması | Firewall kuralı Windows'tan doğrulanmış, geri alma çalışıyor |
| 6 | Adli analiz | Kanıt bütünlüğü, zaman çizelgesi, karşılaştırmalı sınav raporu |
| 7 | UI, performans, stabilite | E2E testleri ve fiziksel Windows acceptance |
| 8 | Sunum ve ürün teslimi | Aynı test birden fazla kez tekrarlanabiliyor, hata raporu yok |

## Repo uyumluluk değerlendirmesi

- [Suricata](https://github.com/OISF/suricata): EVE JSON üzerinden gerçek alarm kaydı alma **entegre**.
- [Nmap](https://github.com/nmap/nmap): onaylı kapsamda kısıtlı TCP inceleme **yerel araçla kodlandı**.
- [ZAP](https://github.com/zaproxy/zaproxy): JSON bulguları alma **entegre**.
- [Wireshark/TShark](https://github.com/wireshark/wireshark): PCAP/PCAPNG analizine yönelik **aday**, henüz gerçek otomasyon yok.
- [Kismet](https://github.com/kismetwireless/kismet): kablosuz saldırı tespiti için **aday**.
- [mitmproxy](https://github.com/mitmproxy/mitmproxy): **yalnızca kullanıcı tarafından açıkça yapılandırılmış istemciler** üzerinde proxy testleri için aday; kurulum, sertifika müdahalesi, içerik kaydı ve yeniden yönlendirme bu geliştirmede etkin değil.
- [Zeek](https://github.com/zeek/zeek): protokol metadata analizi için aday.
- [Wazuh](https://github.com/wazuh/wazuh): uç nokta telemetrisi için aday.
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) ve [Apache CALDERA](https://github.com/apache/caldera): savunma doğrulama senaryoları için araştırma; mevcut uygulama otomatik çalıştırmaz.

Depoların listelenmesi veya entegrasyon noktasının oluşturulması, ilgili upstream aracın kurulmuş/çalışıyor olduğunu göstermez. Her üçüncü taraf ürünün lisans, güncellik ve donanım gereksinimleri sürüm bazında denetlenmelidir.

## Hotspot ve trafik incelemesinin sınırları

DEDEKTİF X'in mevcut kodunda hotspot ve MITM ile ilgili yollar görülüyor; bunlar üretime hazır kabul edilmez. Yeni monitör yalnızca **yerel adaptör sayaçlarını** izler. Başkalarının kimlik bilgilerini ele geçiren, gizli TLS kesmesi veya router sahibi olmadan rastgele istemcilerin trafiğini saptıran bir uygulama eklenmemiştir.

Açık onaylı kendi istemcilerinin HTTP debugging/araştırması için ayrı ve izole edilmiş explicit-proxy senaryosu değerlendirilebilir. Paket analizinde kişisel veri, gizlilik ve sınav etiği göz önünde tutulmalıdır.

## Doğrulama

GitHub Actions: `.github/workflows/python-checks.yml`.
```powershell
python -m unittest discover -s tests -v
```

Yazılımın kusursuzluğu garanti edilemez. Her sürüm için kalan riskler, doğrulanmamış platform özellikleri ve başarısız testler dürüstçe raporlanmalıdır.
