<div align="center">

# 🛡️ NetGuard SOC v5.0

**Sahte Wi-Fi (Rogue AP) • DPI • Port/Sürüm Analizi • NVD CVE Sorgulama • Oturum Denetimi (Excel) • Ağda Gizlenme**

![Python](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows-0078D6?logo=windows&logoColor=white)
![Interface](https://img.shields.io/badge/Aray%C3%BCz-CLI%20%2B%20Web%20Panel-success)
![Use](https://img.shields.io/badge/Kullan%C4%B1m-Laboratuvar%20%2F%20E%C4%9Fitim-orange)

</div>

---

NetGuard SOC v5.0; yerel ağınızdaki (LAN) ve sahte Wi-Fi (`192.168.137.x`) ağınızdaki cihazları izlemek, bant genişliği ve gecikme metriklerini takip etmek, ziyaret edilen web sitelerini sadeleştirerek analiz etmek, port/servis/sürüm tespiti yapmak, bilinen CVE açıklarını **NIST NVD** üzerinden sorgulamak, oturum boyu ağa giren/çıkan tüm cihazları tek butonla tarayıp **Excel (`.xlsx`)** olarak aktarmak, kendi makinenizi ağda gizlemek ve laboratuvar ortamında erişim kontrolü uygulamak için geliştirilmiş bir Python izleme ve kontrol merkezidir. Hem **terminal arayüzü (CLI)** hem de **canlı web paneli** sunar.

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
| 🖥️ **Cihaz Keşfi ve Envanter** | Ağdaki cihazları IP, MAC, üretici (OUI), hostname ve tahmini cihaz türüyle listeler; kalıcı özel isim ve cihaz türü atamanıza olanak tanır. |
| 🌐 **Ziyaret Edilen Siteler (DPI)** | DNS sorgularını, TLS SNI ve HTTP Host başlıklarını analiz eder; alt alan adlarını ve CDN gürültüsünü temizleyerek kullanıcıların hangi sitelere gittiğini eşleştirir. |
| 🔍 **Derin Port, Sürüm ve CVE Analizi** | Seçilen IP için `nmap -sV` (kuruluysa) veya dahili **Active Probe** motoruyla port/durum/servis/sürüm bilgisi toplar; tespit edilen sürüm veya servis adına göre NIST NVD API üzerinden CVE kayıtlarını panelde gösterir ve yama takibi (`logs/vulnerabilities.json`) yapmanıza yardımcı olur. |
| 📡 **Sahte Wi-Fi ve Müdahale Laboratuvarı** | Bağlı istemci izleme (**Sahte Wi-Fi**) ve yayın yapılandırma (**Sahte Wi-Fi Yayını**) sekmeleri, hedef cihaz odak paneli, DNS sinkhole ile site engelleme, hız sınırlama, ağ bağlantısı kesme ve panel içi tanı terminali sunar. |
| 📊 **Tüm Cihazlar Denetimi & Excel Çıktısı** | Sistem açıldığı andan itibaren ağa girip çıkan tüm cihazları tek butonla (**Tara**) tarar; **Özet**, **Tüm Cihazlar**, **Ziyaret Edilen Siteler** ve **Zafiyet ve Yama** sekmeli Excel (`.xlsx`) raporu olarak indirir. |
| 🕶️ **Ağda Gizlenme & MAC Maskeleme** | Üst menüdeki **Ağda Gizlen** butonu ve isteğe bağlı **MAC Maskele** seçeneği ile ICMP ping yanıtlarını engeller, NetBIOS yayınını kapatır; kapatıldığında/çıkışta ayarları otomatik geri yükler. |

---

## 🧩 Temel Modüller ve Özellikler

### 📊 Genel Bakış
- 5 dakikalık canlı bant genişliği ve ping gecikme grafikleri.
- Trafik doluluğu, ping başarı oranı, en çok veri harcayan cihazlar ve en çok ziyaret edilen platformlar.

### 🖧 Cihazlar & Kontrol
- Arama ve durum filtreleri: **Tümü**, **Sadece Aktifler**, **İzlenen / Kısıtlananlar**.
- Cihaz bazlı **İzle**, **Yavaşlat**, **Ağdan At**, **Tara**, **Uyandır (WoL)** işlemleri.
- CSV dışa aktarma: `/api/export_devices.csv`

### 🎯 Cihaz Odak & Derin Analiz
- Tek cihaz için 90 saniyelik trafik grafiği, aktivite zaman tüneli, bağlanılan harici IP'ler ve cihaz bazlı site engelleme.
- **Derin Port, Sürüm ve Banner Analizi** ile `PORT | STATE | SERVICE | VERSION` tablosu ve **CVE Ara** entegrasyonu.
- **Cihaz Zafiyet & Yama Takibi:** CVE/risk kaydı ekleme, *Yamalandı* olarak işaretleme ve CSV rapor indirme (`/api/export_vulns.csv`).

### 📶 Sahte Wi-Fi
- Yalnızca sahte Wi-Fi (`192.168.137.x`) ağına bağlı istemcilerin IP, MAC, cihaz türü, anlık hız, toplam veri ve ziyaret ettikleri sitelerin izole görünümü.
- Bağlı cihazlar için **Odak**, **At / Geri Al** ve toplu müdahale butonları.

### ⚙️ Sahte Wi-Fi Yayını
- Sahte Wi-Fi adı (SSID) ve şifre belirleyerek yayın başlatma/durdurma.
- Sanal ağ geçidi (`192.168.137.1`) ve yayın durumu takibi.

### 🔗 Ziyaret Edilen Siteler
- Cihaz eşleştirmeli site akışı, akış duraklatma, arka plan telemetri filtresi.
- CSV dışa aktarma: `/api/export_dns.csv`

### 🗺️ Canlı Ağ Haritası
- **Canlı Sinir Ağı**, **Hiyerarşi** ve **500+ Matris** görünümleri.
- Yakınlaştırma/kaydırma, 500 cihaz önizleme modu ve sağ tarafta hızlı müdahale paneli.

### 📝 Olay Günlüğü
- Yeni cihaz katılımları, çevrimdışı/çevrimiçi durumları ve sistem/uyarı kayıtları (`logs/events.log`).

### 📋 Tüm Cihazlar & Excel
- Oturum boyunca ağa giren ve çıkan tüm cihazların şu bilgilerle tek tek taranması (**Tara**): `IP`, `MAC`, cihaz adı/türü, üretici, `hostname`, ağ bölgesi, giriş-çıkış geçmişi, açık portlar, servis sürümleri, izleme/odak modu, hız/veri, siteler, harici IP'ler, engelli alan adları ve açık CVE sayısı.
- **Tümü**, **Aktif Ağda**, **Ayrılanlar**, **Sahte Wi-Fi** ve **Açık CVE'li** filtreleri, canlı arama ve tek tıkla kopyalama (`📋`).
- Tek tıkla çok sekmeli Excel indirme (**Excel İndir** → `/api/export_session_audit.xlsx`).

### 💻 Panel Terminali
- Tanı komutlarını doğrudan panel içinden çalıştırma ([komut listesi](#-panel-terminali-komutları)).

---

## 📋 Gereksinimler

- **Python 3.9+**
- **Python paketleri:**
  - `psutil`
  - `scapy`
  - `mac-vendor-lookup`
  - `openpyxl` *(çok sekmeli `.xlsx` Excel raporu için önerilir)*
- **Npcap** *(Önerilir)*: Windows üzerinde paket dinleme (`AsyncSniffer`) ve katman-2 ağ müdahaleleri için gereklidir.
- **Nmap** *(İsteğe bağlı)*: Kuruluysa derin tarama otomatik olarak `nmap -sV` kullanır; kurulu değilse dahili **Active Probe** motoru devreye girer.

---

## ⚙️ Kurulum

**1. Repoyu klonlayın:**

```bash
git clone https://github.com/KULLANICI_ADIN/REPO_ADIN.git
cd REPO_ADIN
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

> ⚠️ Paket yakalama, sahte Wi-Fi, ağda gizlenme ve ağ müdahale özelliklerinin tam çalışması için terminali veya komut istemini **Yönetici olarak çalıştır (Run as administrator)** ile açmanız önerilir.

### Varsayılan başlatma

```bash
python net_monitor.py
```

Web paneli varsayılan olarak **http://127.0.0.1:8080** adresinde açılır.

### Faydalı komut satırı seçenekleri

```bash
# Belirli bir ağ arayüzü ve alt ağ ile başlatma
python net_monitor.py --iface "Wi-Fi" --subnet 192.168.1.0/24

# Farklı port veya dinleme adresi ile başlatma
python net_monitor.py --host 127.0.0.1 --port 8080

# Web panelini kapatıp yalnızca terminal arayüzünü kullanma
python net_monitor.py --no-web
```

| Seçenek | Açıklama |
|---|---|
| `--iface` | Kullanılacak ağ arayüzü (örn. `"Wi-Fi"`) |
| `--subnet` | Taranacak alt ağ (örn. `192.168.1.0/24`) |
| `--host` | Web panelinin dinleme adresi |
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

---

## 🔌 API Uç Noktaları

| Uç Nokta | Yöntem | Açıklama |
|---|---|---|
| `/api/session_audit` | GET | Oturum boyu cihaz envanteri ve tarama ilerleme durumunu JSON olarak döner |
| `/api/session_audit/scan` | POST | Tüm kayıtlı cihazlar için sıralı derin taramayı başlatır |
| `/api/export_session_audit.xlsx` | GET | Çok sekmeli Excel (`.xlsx`) tam denetim raporunu indirir |
| `/api/stealth` | POST | Ağda gizlenme ve isteğe bağlı MAC maskeleme durumunu değiştirir |
| `/api/export_devices.csv` | GET | Cihaz envanterini CSV olarak indirir |
| `/api/export_dns.csv` | GET | Ziyaret edilen siteler (DNS/DPI) kayıtlarını CSV olarak indirir |
| `/api/export_vulns.csv` | GET | Zafiyet ve yama takip raporunu CSV olarak indirir |

---

## 🔒 Log Dosyaları ve GitHub Güvenliği

`logs/` klasörü ağınıza ait hassas veriler barındırır:

| Dosya | İçerik |
|---|---|
| `devices.json` | Cihazların IP/MAC adresleri |
| `session_devices.json` | Ağa girip çıkan tüm cihazların kalıcı oturum ve tarama kaydı |
| `aliases.json` | Özel cihaz isimleri |
| `vulnerabilities.json` | Zafiyet ve yama kayıtları |
| `traffic_log.csv` | Trafik ölçümleri |
| `events.log` | Olay günlükleri |

Kişisel ve ağ verilerinin repoya sızmaması için `logs/` klasörünü **`.gitignore`** ile hariç tutun:

```gitignore
# NetGuard SOC log ve veri dosyaları
logs/
__pycache__/
*.pyc
```

---

## ⚠️ Sorumlu Kullanım Uyarısı

Bu araç; **ağ yönetimi, eğitim, laboratuvar denemeleri** ve **kendi sorumluluğunuzdaki ağ/cihazlarda** güvenlik değerlendirmesi ve yama takibi amacıyla tasarlanmıştır.

**İzinsiz veya yetkiniz dışında bulunan ağlarda ve cihazlarda kullanılmamalıdır.** Aracın yasa dışı kullanımından doğacak tüm sorumluluk kullanıcıya aittir.
