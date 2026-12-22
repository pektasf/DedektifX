<div align="center">

# 🕵️ DedektifX — NetGuard SOC

**Windows ağ izleme ve güvenlik laboratuvarı • Cihaz keşfi • IDS • Trafik analizi • Raporlama**

![Python](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows-0078D6?logo=windows&logoColor=white)
![Interface](https://img.shields.io/badge/Aray%C3%BCz-CLI%20%2B%20Web%20Panel-success)
![Use](https://img.shields.io/badge/Kullan%C4%B1m-Laboratuvar%20%2F%20E%C4%9Fitim-orange)

</div>

---

DedektifX (NetGuard SOC); yerel ağınızdaki (LAN) ve sahte Wi-Fi (`192.168.137.x`) ağınızdaki cihazları izlemek, bant genişliği ve gecikme metriklerini takip etmek, ziyaret edilen web sitelerini sadeleştirerek analiz etmek, port/servis/sürüm/banner ve **seri numarası** tespiti yapmak, bilinen CVE açıklarını **NIST NVD** üzerinden sorgulamak, oturum boyu ağa giren/çıkan tüm cihazları tek butonla tarayıp **Excel (`.xlsx`)** olarak aktarmak, kendi makinenizi ağda gizlemek, hibrit yöntemlerle (ARP zehirleme + TCP RST + 802.11 deauth) cihazları ağdan atmak ve laboratuvar ortamında erişim kontrolü uygulamak için geliştirilmiş bir Python izleme ve kontrol merkezidir. Hem **terminal arayüzü (CLI)** hem de tek dosyalı, bağımsız (framework'süz) **canlı web paneli** sunar.

## 📑 İçindekiler

- [Ne İşe Yarar?](#-ne-işe-yarar)
- [Temel Modüller ve Özellikler](#-temel-modüller-ve-özellikler)
- [Gereksinimler](#-gereksinimler)
- [Kurulum](#️-kurulum)
- [Çalıştırma](#-çalıştırma)
- [Panel Terminali Komutları](#-panel-terminali-komutları)
- [API Uç Noktaları](#-api-uç-noktaları)
- [Log Dosyaları ve GitHub Güvenliği](#-log-dosyaları-ve-github-güvenliği)
- [Sorumlu Kullanım Uyarısı](#️-sorumlu-kullanım-uyarısı)

---

## 🎯 Ne İşe Yarar?

| Yetenek | Açıklama |
|---|---|
| 📈 **Canlı Ağ ve Trafik Gözlemi** | İndirme/yükleme hızlarını (Mbps), oturum toplam verisini, açık bağlantı sayısını ve modem/internet gecikmelerini (ping/ms) anlık grafiklerle izler. |
| 🖥️ **Cihaz Keşfi ve Envanter** | Ağdaki cihazları IP, MAC, üretici (OUI), hostname ve tahmini cihaz türüyle listeler; kalıcı özel isim (alias) ve cihaz türü atamanıza olanak tanır. |
| 🌐 **Ziyaret Edilen Siteler (DPI)** | DNS sorgularını, TLS SNI ve HTTP Host başlıklarını analiz eder; alt alan adlarını ve CDN gürültüsünü temizleyerek kullanıcıların hangi sitelere gittiğini eşleştirir. |
| 🔍 **Derin Port, Sürüm, Banner, Seri No ve CVE Analizi** | Seçilen IP için `nmap -sV` (kuruluysa) veya dahili **Active Probe** motoruyla port/durum/servis/sürüm/banner bilgisi toplar; **UPnP/SSDP cihaz XML'leri ve yaygın HTTP bilgi uç noktaları (ör. `/device.xml`, `/api/status`) üzerinden cihazın seri numarasını** otomatik tespit etmeye çalışır; tespit edilen sürüm veya servis adına göre NIST NVD API üzerinden CVE kayıtlarını panelde gösterir ve yama takibi (`logs/vulnerabilities.json`) yapmanıza yardımcı olur. |
| 🧩 **Hibrit Cihaz Modları** | Her cihaz için **İzle (watch)**, **Yavaşlat (throttle)**, **Ağdan At (block)** veya **Normal** moduna geçiş; engelleme ARP zehirleme + TCP RST ile, kablosuz istemcilerde ayrıca 802.11 deauth paketleriyle desteklenir. |
| 📡 **Sahte Wi-Fi ve Müdahale Laboratuvarı** | Bağlı istemci izleme (**Sahte Wi-Fi**) ve yayın yapılandırma (**Sahte Wi-Fi Yayını**) sekmeleri, hedef cihaz odak paneli, DNS sinkhole ile site engelleme, hız sınırlama, ağ bağlantısı kesme ve panel içi tanı terminali sunar. |
| 📊 **Tüm Cihazlar Denetimi & Excel Çıktısı** | Sistem açıldığı andan itibaren ağa girip çıkan tüm cihazları tek butonla (**Tara**) sıralı şekilde derin tarar; seri numarası dahil tüm bulgularla **Özet**, **Tüm Cihazlar**, **Ziyaret Edilen Siteler** ve **Zafiyet ve Yama** sekmeli, grafikli Excel (`.xlsx`) raporu olarak indirir. Tarama durumu artık `logs/full_audit_state.json` içine kalıcı olarak kaydedilir; program yeniden başlatılsa bile en son tamamlanan tarama sonuçları ve zaman damgası korunur. |
| 🕶️ **Ağda Gizlenme & MAC Maskeleme** | Üst menüdeki **Ağda Gizlen** butonu, Windows Güvenlik Duvarı'nda geçici kurallarla ICMP (ping) yanıtlarını engeller; isteğe bağlı **MAC Maskele** seçeneği ile birlikte NetBIOS yayınını kapatır ve kapatıldığında/çıkışta tüm ayarları otomatik geri yükler. |
| ⚡ **Wake-on-LAN** | Kayıtlı MAC adresine sihirli paket (magic packet) göndererek uyuyan cihazları uzaktan uyandırır. |

---

## 🧩 Temel Modüller ve Özellikler

### 📊 Genel Bakış
- 5 dakikalık canlı bant genişliği ve ping gecikme grafikleri.
- Trafik doluluğu, ping başarı oranı, en çok veri harcayan cihazlar ve en çok ziyaret edilen platformlar.

### 🖧 Cihazlar & Kontrol
- Arama ve durum filtreleri: **Tümü**, **Sadece Aktifler**, **İzlenen / Kısıtlananlar**.
- Cihaz bazlı **İzle**, **Yavaşlat**, **Ağdan At**, **Tara**, **Uyandır (WoL)** işlemleri ve özel isim/tür atama.
- CSV dışa aktarma: `/api/export_devices.csv`

### 🎯 Cihaz Odak & Derin Analiz
- Tek cihaz için 90 saniyelik trafik grafiği, aktivite zaman tüneli, bağlanılan harici IP'ler ve cihaz bazlı site engelleme (DNS sinkhole).
- **Derin Port, Sürüm ve Banner Analizi** ile `PORT | STATE | SERVICE | VERSION` tablosu ve **CVE Ara** entegrasyonu (NIST NVD).
- **Seri Numarası Tespiti:** UPnP/SSDP (M-SEARCH, 1900/UDP) ve HTTP cihaz bilgi uç noktaları (80/8080/5000) taranarak, bulunabiliyorsa cihazın seri numarası otomatik olarak çıkarılır ve cihaz kartında gösterilir.
- **Cihaz Zafiyet & Yama Takibi:** CVE/risk kaydı ekleme, durum güncelleme, *Yamalandı* olarak işaretleme, kayıt silme ve CSV rapor indirme (`/api/export_vulns.csv`).

### 📶 Sahte Wi-Fi
- Yalnızca sahte Wi-Fi (`192.168.137.x`) ağına bağlı istemcilerin IP, MAC, cihaz türü, anlık hız, toplam veri ve ziyaret ettikleri sitelerin izole görünümü.
- Bağlı cihazlar için **Odak**, **At / Geri Al** ve toplu müdahale butonları.

### ⚙️ Sahte Wi-Fi Yayını
- Sahte Wi-Fi adı (SSID) ve şifre belirleyerek yayın başlatma/durdurma.
- Sanal ağ geçidi (`192.168.137.1`) ve yayın durumu takibi.

### 🔗 Ziyaret Edilen Siteler
- Cihaz eşleştirmeli site akışı, akış duraklatma, arka plan telemetri (CDN/analytics) filtresi.
- CSV dışa aktarma: `/api/export_dns.csv`

### 🗺️ Canlı Ağ Haritası
- **Canlı Sinir Ağı**, **Hiyerarşi** ve **500+ Matris** görünümleri.
- Yakınlaştırma/kaydırma, 500 cihaz önizleme modu ve sağ tarafta hızlı müdahale paneli.

### 📝 Olay Günlüğü
- Yeni cihaz katılımları, çevrimdışı/çevrimiçi durumları ve sistem/uyarı kayıtları (`logs/events.log`).

### 📋 Tüm Cihazlar & Excel
- Oturum boyunca ağa giren ve çıkan tüm cihazların şu bilgilerle tek tek taranması (**Tara**): `IP`, `MAC`, cihaz adı/türü, üretici, `hostname`, **seri numarası**, ağ bölgesi, giriş-çıkış geçmişi, açık portlar, servis sürümleri, izleme/odak modu, hız/veri, siteler, harici IP'ler, engelli alan adları ve açık CVE sayısı.
- **Tümü**, **Aktif Ağda**, **Ayrılanlar**, **Sahte Wi-Fi** ve **Açık CVE'li** filtreleri, canlı arama ve tek tıkla kopyalama (`📋`).
- Taramayı durdurma desteği; tarama ilerlemesi ve son tamamlanan sonuçlar `logs/full_audit_state.json` dosyasında **kalıcı** olarak saklanır (panel/program yeniden açıldığında kaybolmaz).
- Tek tıkla çok sekmeli, grafikli Excel indirme (**Excel İndir** → `/api/export_session_audit.xlsx`, `openpyxl` gerektirir); Excel çıktısındaki *Tüm Cihazlar* sekmesine **Seri No** sütunu eklendi.

### 🕶️ Ağda Gizlenme
- Üst menüden tek tıkla **ICMP ping engelleme** (Windows Güvenlik Duvarı kuralı) ve isteğe bağlı **MAC maskeleme**.
- Program kapatıldığında veya durdurulduğunda eklenen güvenlik duvarı kuralları otomatik kaldırılır.

### 💻 Panel Terminali
- Tanı komutlarını doğrudan panel içinden, sınırlı ve güvenli bir komut kümesiyle çalıştırma ([komut listesi](#-panel-terminali-komutları)); çalışan komutu iptal etme desteği.

---

## 📋 Gereksinimler

- **Python 3.9+**
- **Python paketleri:**
  - `psutil` *(zorunlu)*
  - `scapy` *(ARP/DNS/802.11 işlemleri, paket yakalama ve hibrit ağdan atma için gereklidir; yoksa ilgili özellikler devre dışı kalır)*
  - `mac-vendor-lookup` *(cihaz üretici/OUI tespiti için; yoksa üretici bilgisi boş geçilir)*
  - `openpyxl` *(çok sekmeli, grafikli `.xlsx` Excel raporu için; yoksa yalnızca CSV dışa aktarımları çalışır)*
- **Npcap** *(Önerilir)*: Windows üzerinde paket dinleme (`AsyncSniffer`) ve katman-2 ağ müdahaleleri için gereklidir.
- **Nmap** *(İsteğe bağlı)*: Kuruluysa derin tarama otomatik olarak `nmap -sV` kullanır; kurulu değilse dahili **Active Probe** motoru devreye girer.

> 🪟 Betik `os.name == "nt"` kontrolüyle Windows'a göre tasarlanmıştır (Sahte Wi-Fi, Windows Güvenlik Duvarı tabanlı gizlenme vb. özellikler Windows'a özgüdür).
>
> ℹ️ Seri numarası tespiti yalnızca cihazın UPnP/SSDP yanıtı veya ilgili HTTP uç noktalarından biri açıksa çalışır; bulunamazsa alan `-` olarak gösterilir. Bu, ek bir bağımlılık gerektirmez (yalnızca yerleşik `socket`/`urllib` kullanılır).

---

## ⚙️ Kurulum

**1. Repoyu klonlayın:**

```bash
git clone https://github.com/pektasf/DedektifX.git
cd DedektifX
```

**2. Bağımlılıkları kurun:**

```bash
pip install psutil scapy mac-vendor-lookup openpyxl
```

> `requirements.txt` mevcutsa: `pip install -r requirements.txt`

**3. Npcap'i kurun (Windows):**

Npcap kurulumunu tamamlayın. Gerekli senaryolarda *WinPcap API uyumluluk* seçeneğini işaretleyebilirsiniz.

---

## 🚀 Çalıştırma

> ⚠️ Paket yakalama, sahte Wi-Fi, hibrit ağdan atma, ağda gizlenme ve ağ müdahale özelliklerinin tam çalışması için terminali veya komut istemini **Yönetici olarak çalıştır (Run as administrator)** ile açmanız önerilir.

### Varsayılan başlatma

```bash
python net_monitor.py
```

Web paneli varsayılan olarak **http://127.0.0.1:8080** adresinde açılır.

### Faydalı komut satırı seçenekleri

```bash
# Belirli bir ağ arayüzü ve alt ağ ile başlatma
python net_monitor.py --iface "Wi-Fi" --subnet 192.168.1.0/24

# Modem/gateway IP'sini manuel belirtme ve internet ping hedefini değiştirme
python net_monitor.py --gateway 192.168.1.1 --target 1.1.1.1

# Tarama aralığını ve devices.json yolunu özelleştirme
python net_monitor.py --scan-interval 10 --json logs/devices.json

# Farklı port veya dinleme adresi ile başlatma
python net_monitor.py --host 127.0.0.1 --port 8080

# Web panelini kapatıp yalnızca terminal arayüzünü kullanma
python net_monitor.py --no-web
```

| Seçenek | Açıklama |
|---|---|
| `--iface` | Kullanılacak ağ arayüzü adı (örn. `"Wi-Fi"`); boş bırakılırsa otomatik seçilir |
| `--gateway` | Modem/gateway IP adresi; boş bırakılırsa otomatik tespit edilir |
| `--subnet` | Taranacak alt ağ (örn. `192.168.1.0/24`) |
| `--target` | İnternet gecikmesi için ping atılacak hedef (varsayılan: `8.8.8.8`) |
| `--scan-interval` | Ağ tarama aralığı, saniye (varsayılan: `6`) |
| `--json` | Cihaz envanterinin kaydedileceği JSON dosya yolu (varsayılan: `logs/devices.json`) |
| `--host` | Web panelinin dinleme adresi (varsayılan: `127.0.0.1`) |
| `--port` | Web panelinin portu (varsayılan: `8080`) |
| `--no-web` | Web panelini kapatır, yalnızca CLI çalışır |

Çıkmak ve aktif izleme/ARP/yönlendirme/gizlenme ayarlarını temizlemek için terminalde **`Ctrl + C`** tuşlarına basın.

---

## 💻 Panel Terminali Komutları

| Komut | Açıklama |
|---|---|
| `help` | Kullanılabilir komutları listeler |
| `ipconfig` / `ifconfig` | Ağ arayüzü bilgilerini gösterir |
| `arp -a` | ARP tablosunu gösterir |
| `netstat -ano` | Aktif bağlantıları ve PID bilgilerini gösterir |
| `ping` | Hedefe ping atar |
| `nmap -sV` | Port ve sürüm taraması yapar |
| `nmap --script vuln` | Zafiyet betiklerini çalıştırır |
| `systeminfo` | Sistem bilgilerini gösterir |

> Terminal yalnızca izin verilen tanı komutlarını çalıştırır; çalışan bir komut `/api/term_cancel` ile iptal edilebilir.

---

## 🔌 API Uç Noktaları

### GET

| Uç Nokta | Açıklama |
|---|---|
| `/` | Web panelinin ana sayfasını (tek sayfalık arayüz) döner |
| `/api/data` | Canlı trafik, cihaz ve ping metriklerini JSON olarak döner |
| `/api/session_audit` | Oturum boyu cihaz envanterini (seri no dahil) ve tarama ilerleme durumunu JSON olarak döner |
| `/api/export_session_audit.xlsx` | Çok sekmeli, grafikli Excel (`.xlsx`) tam denetim raporunu indirir (artık *Seri No* sütunu dahil) |
| `/api/export_devices.csv` | Cihaz envanterini CSV olarak indirir |
| `/api/export_dns.csv` | Ziyaret edilen siteler (DNS/DPI) kayıtlarını CSV olarak indirir |
| `/api/export_vulns.csv` | Zafiyet ve yama takip raporunu CSV olarak indirir |

### POST

| Uç Nokta | Açıklama |
|---|---|
| `/api/device_mode` | Cihaz modunu değiştirir: `normal`, `watch` (izle), `throttle` (yavaşlat), `block` (ağdan at) |
| `/api/deauth` | Hedef kablosuz istemciye 802.11 deauth paket patlaması gönderir |
| `/api/deep_scan` | Seçilen IP için derin port/servis/sürüm/banner ve seri numarası taraması başlatır |
| `/api/domain_block` | Cihaz bazlı alan adı engelleme ekler/kaldırır (DNS sinkhole) |
| `/api/fake_wifi` | Sahte Wi-Fi yayınını `start` / `stop` eder veya durumunu döner |
| `/api/device_alias` | Cihaza kalıcı özel isim (alias) atar |
| `/api/device_type` | Cihaza kalıcı cihaz türü atar |
| `/api/wol` | Belirtilen MAC adresine Wake-on-LAN (magic packet) paketi gönderir |
| `/api/cve_search` | Sorgu metnine göre NIST NVD üzerinden CVE arar |
| `/api/vulns` | Zafiyet kaydı `add` (ekle), `status` (durum güncelle) veya `delete` (sil) işlemleri |
| `/api/term_exec` | Panel terminalinde izinli bir tanı komutunu çalıştırır |
| `/api/term_cancel` | Çalışmakta olan terminal komutunu iptal eder |
| `/api/session_audit/scan` | Tüm kayıtlı cihazlar için sıralı tam oturum derin taramasını (seri no dahil) başlatır |
| `/api/session_audit/stop` | Devam eden tam oturum taramasını durdurur |
| `/api/stealth` | Ağda gizlenme ve isteğe bağlı MAC maskeleme durumunu açar/kapatır |
| `/api/scan_now` | Anlık ağ keşif taramasını tetikler |

---

## 🔒 Log Dosyaları ve GitHub Güvenliği

`logs/` klasörü ağınıza ait hassas veriler barındırır:

| Dosya | İçerik |
|---|---|
| `devices.json` | Cihazların IP/MAC adresleri |
| `session_devices.json` | Ağa girip çıkan tüm cihazların kalıcı oturum ve tarama kaydı |
| `full_audit_state.json` | Tam oturum taramasının son tamamlanma zamanı ve sonuçlarının kalıcı önbelleği (yeniden başlatmalar arasında korunur) |
| `aliases.json` | Özel cihaz isimleri |
| `vulnerabilities.json` | Zafiyet ve yama kayıtları |
| `traffic_log.csv` | Trafik ölçümleri |
| `events.log` | Olay günlükleri |

Kişisel ve ağ verilerinin repoya sızmaması için `logs/`, kök dizindeki `devices.json` / `events.log` dosyaları ve dışa aktarılan raporlar `.gitignore` ile hariç tutulur. Yalnızca sentetik örnek veri paylaşın; gerçek IP, MAC, hostname, trafik kaydı veya kullanıcı bilgisi eklemeyin.

```gitignore
logs/
devices.json
events.log
*.log
*.py[cod]
__pycache__/
*.pcap
*.pcapng
*.csv
*.xlsx
```

---

## ⚠️ Sorumlu Kullanım Uyarısı

Bu araç; **ağ yönetimi, eğitim, laboratuvar denemeleri** ve **kendi sorumluluğunuzdaki ağ/cihazlarda** güvenlik değerlendirmesi ve yama takibi amacıyla tasarlanmıştır.

**İzinsiz veya yetkiniz dışında bulunan ağlarda ve cihazlarda kullanılmamalıdır.** Aracın yasa dışı kullanımından doğacak tüm sorumluluk kullanıcıya aittir.


> **Git geçmişi notu:** Bir dosya daha önce commit edildiyse `.gitignore` eklemek geçmişteki kopyalarını kaldırmaz. Gerçek ağ verisi yanlışlıkla yayımlandıysa Git geçmişi ayrıca temizlenmeli ve gerekiyorsa ilgili ağ kimlik bilgileri/anahtarları yenilenmelidir.

## Web paneli güvenlik sınırı

Web paneli varsayılan olarak yalnızca `127.0.0.1` üzerinde çalışır. Güvenlik nedeniyle `--host 0.0.0.0`, LAN IP'si veya genel ağ arayüzünde dinleme desteklenmez. GET istekleri loopback Host başlığıyla sınırlandırılır; POST API istekleri ayrıca aynı-origin `Origin` başlığı gerektirir. Bu korumalar uzaktan erişim veya kimlik doğrulama çözümünün yerine geçmez. Paneli ters proxy ile internete açmayın.


## Lisans

DedektifX, Scapy bağımlılığının GPL-2.0-only lisansı ile uyumlu olması amacıyla GNU General Public License v2.0 altında yayımlanır. Ayrıntılar için [LICENSE](LICENSE) dosyasına bakın. Bağımlılıkların kendi lisansları ayrıca geçerlidir; Scapy'nin lisans bilgisi için [Scapy projesine](https://github.com/secdev/scapy) bakın.

## Katkı ve güvenlik

Katkı göndermeden önce [CONTRIBUTING.md](CONTRIBUTING.md) ve [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) dosyalarını okuyun. Güvenlik açıkları için [SECURITY.md](SECURITY.md) yönergelerini izleyin. Gerçek ağ envanteri, MAC/IP listesi, paket yakalama dosyası, log, parola veya kişisel veri paylaşmayın; yalnızca sentetik örnek kullanın.


## DEDEKTİF X geliştirme laboratuvarı

Panel içindeki **Kullanım Kılavuzu** sekmesine ve [çevrimdışı kullanım kılavuzuna](docs/KULLANIM_KILAVUZU.md) bakın. [Ürün teslim planı](docs/PRODUCT_COMPLETION_PLAN.md) doğrulama sınırlarını açıklar. Ayrıcalıklı ağ eylemleri üretim ortamına hazır sayılmaz; gerçek Windows donanım testi gereklidir.
