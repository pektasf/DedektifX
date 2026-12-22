# DEDEKTİF X — Kullanım Kılavuzu

> **Uygulama içinden erişim:** Sol menü → **Kullanım Kılavuzu**. Bu dosya aynı yönergelerin geliştirici ve kullanıcı için saklanan sürümüdür.

## 1. Gereksinimler ve ilk çalıştırma

- Windows 11, Python 3.9+, çalışır ağ bağlantısı.
- Desteklenen işlevlere göre Npcap, uygun Wi-Fi adaptörü ve yönetici yetkileri.
- Ek entegrasyonlara göre Nmap, Suricata ve OWASP ZAP ayrı kurulabilir.

ZIP'i geliştirme dalından indirip ayıklayın:
[feature/cyber-defense-lab-sprint0](https://github.com/pektasf/DedektifX/tree/feature/cyber-defense-lab-sprint0)

Windows Explorer'da `baslat.bat` dosyasını çalıştırın; alternatif PowerShell:

```powershell
python -m pip install -r requirements.txt
python net_monitor.py
```

Paneli `http://127.0.0.1:8080` üzerinden açın. Port kullanımda ise `python net_monitor.py --port 8081` kullanın. Panel yerel loopback üzerinde çalışacak biçimde sınırlandırılmıştır.

## 2. Ana modüller

| Bölüm | Görev | Kontrol |
|---|---|---|
| Genel Bakış | Ağ, bant genişliği, gecikme, dünya haritası, harici alarm ve PCAP özetleri | Gerçek kaynak yoksa boş veya yapılandırılmadı |
| Cihazlar & Kontrol | IP/MAC/cihaz listesi, tarama ve cihaz durumları | Gözlemler erişime ve donanıma bağlıdır |
| Cihaz Odak | Belirli cihazın port, servis ve diğer analizleri | Yetkili hedeflerle sınırlı |
| Gelen Ping & IDS | Gözlemlenen anomali ve alarm kayıtları | Alarm kesin saldırı kanıtı değildir |
| Olay Günlüğü | Cihaz ve işlem kayıtları | Kaynak ve zamanını doğrulayın |
| Tüm Cihazlar & Excel | Desteklenen raporların dışa aktarılması | Dosyayı açıp veri tutarlılığını kontrol edin |
| Terminal | Tanı komutları | Yerel ve ayrıcalıklı işlem; dikkatle kullanın |
| Kullanım Kılavuzu | Kurulum, modüller, savunma ve hata giderme | Çevrimdışı erişilebilir |

## 3. Suricata: gerçek IDS alarm kaydı

Suricata sensörü ayrıca kurulu ve çalışır durumda olmalı. Windows PowerShell'de DEDEKTİF X'i başlatmadan önce:

```powershell
$env:DEDEKTIFX_SURICATA_EVE_PATH = "C:\\suricata\\log\\eve.json"
$env:DEDEKTIFX_EVENT_DB_PATH = "logs\\security_events.sqlite3"
python net_monitor.py
```

`/api/ids_external` son EVE alarmlarını SQLite veritabanına ekler; aynı alarm tekrar alındığında çoğaltılmaz. Paneldeki **Harici IDS · Suricata** alanı en son olayları gösterir. Bu akış yalnızca yapılandırılan yerel sensörden veri okur.

## 4. PCAP dosyasını inceleme

```powershell
$env:DEDEKTIFX_PCAP_PATH = "C:\\captures\\test.pcap"
python net_monitor.py
```

Ana sayfadaki **PCAP İnceleme** kutusu paket sayısı, TCP/UDP/ICMP istatistikleri ve en yoğun IP akışlarını gösterir. Şimdilik klasik Ethernet/IPv4 PCAP desteklenir; PCAPNG ve Radiotap desteklenmez. Paket içerikleri, parolalar ve TLS verileri rapora yazılmaz.

## 5. Sahte Wi-Fi / hotspot ve trafik ölçümü

Kendi Windows hotspot'unuzun durumu ve uyumlu sanal adaptör üzerinden alınan/gönderilen bayt/paket sayaçları ana sayfadaki **Hotspot Trafik İzleme** alanında görünür. Cihazda Wi-Fi Direct desteği yoksa işlev çalışmayabilir. Trafik hızını gösteren sayaç, ağdaki diğer cihazların tüm trafiğinin yakalandığı anlamına gelmez.

## 6. Yetkili güvenlik değerlendirmesi

Nmap'i ayrıca kurun. İzin verdiğiniz ağ kapsamını PowerShell'de tanımlayın:

```powershell
$env:DEDEKTIFX_APPROVED_CIDRS = "192.168.10.0/24"
python dedektifx_assessment.py --target 192.168.10.15 --approve
```

Windows Defender Firewall ile yalnızca kendi bilgisayarınızın seçili özel IP ile iletişimini engelleme/geri açma:

```powershell
python dedektifx_defense.py --target 192.168.10.15 --action block --approve
python dedektifx_defense.py --target 192.168.10.15 --action release --approve
```

Bu komutlar hedefi Wi-Fi erişim noktasından çıkarmaz. Ağa bağlı herkesin hizmetini kesebilen işlevler ortak ağlarda çalıştırılmamalıdır.

## 7. Hata giderme

- **Panel açılmıyor:** Python paketleri, terminal hataları, port ve loopback adresini kontrol edin.
- **Cihaz yok:** Adaptör, Npcap, ağ izolasyonu, güvenlik duvarı ve yönetici yetkisini kontrol edin.
- **Harici alarm yok:** Suricata EVE JSON dosyası, okuma izinleri ve sensör kurallarını kontrol edin.
- **PCAP açılamıyor:** Formatın klasik Ethernet PCAP olduğundan ve dosyanın 25 MiB altında bulunduğundan emin olun.
- **Hotspot ölçümü yok:** Wi-Fi Direct durumunu ve Windows'un sanal adaptör adını kontrol edin.
- **Savunma işlemi başarısız:** Windows yönetici izni, yerel firewall durumu ve geri almanın gerçekten uygulandığını doğrulayın.

## 8. Güvenli kapatma ve veri gizliliği

Aktif müdahaleler varsa önce kendi ortamınızda geri alındığını doğrulayın. Uygulamayı terminalden kapatın. `logs/`, EVE, PCAP ve SQLite kayıtları hassas ağ bilgisi içerebilir; GitHub'a yüklemeyin.

## 9. Profesöre sunum kontrol listesi

1. Windows ortamında programı aç; gerçek adaptör ve ağ durumunu göster.
2. İzinli cihazda keşif ve servis incelemesi yap.
3. Önceden üretilmiş gerçek Suricata alarmını cihaz ve zamanıyla ilişkilendir.
4. PCAP dosyası ile ölçümü bağımsız olarak doğrula.
5. Kendi bilgisayarında firewall kuralı uygulayıp kaldır ve sistem durumunu göster.
6. Harici küresel harita verisini yerel ağ alarmlarından ayır.
7. Çıktı, sınırlama ve başarısız denemeleri de akademik rapora ekle.

> Otomatik testler çalışan sürümü değerlendirmek için başlangıçtır; fiziksel Windows adaptörü, hotspot ve ağ güvenlik işlemlerinin kullanıcı bilgisayarında ayrıca doğrulanması gerekir.
