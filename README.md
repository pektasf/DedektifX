<div align="center">

# 🛡️ NetGuard SOC v5.0

**Sahte Wi-Fi (Rogue AP) • DPI • Port/Sürüm Analizi • NVD CVE Sorgulama • Yerel Ağ Kontrol Merkezi**

![Python](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows-0078D6?logo=windows&logoColor=white)
![Interface](https://img.shields.io/badge/Aray%C3%BCz-CLI%20%2B%20Web%20Panel-success)
![Use](https://img.shields.io/badge/Kullan%C4%B1m-Laboratuvar%20%2F%20E%C4%9Fitim-orange)

</div>

---

NetGuard SOC v5.0; yerel ağınızdaki (LAN) cihazları izlemek, bant genişliği ve gecikme metriklerini takip etmek, ziyaret edilen web sitelerini sadeleştirerek analiz etmek, port/servis/sürüm tespiti yapmak, bilinen CVE açıklarını **NIST NVD** üzerinden sorgulamak ve laboratuvar ortamında ağ erişim kontrolü uygulamak için geliştirilmiş bir Python izleme ve kontrol merkezidir. Hem **terminal arayüzü (CLI)** hem de **canlı web paneli** sunar.

## 📑 İçindekiler

- [Ne İşe Yarar?](#-ne-işe-yarar)
- [Temel Modüller ve Özellikler](#-temel-modüller-ve-özellikler)
- [Gereksinimler](#-gereksinimler)
- [Kurulum](#-kurulum)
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
| 📡 **Sahte Wi-Fi (Rogue AP) ve Müdahale Laboratuvarı** | Windows Hotspot üzerinden erişim noktası yönetimi, hedef cihaz odak paneli, DNS sinkhole ile site engelleme, hız sınırlama, ağ bağlantısı kesme ve sınırlı tanı komutları çalıştıran panel içi terminal sunar. |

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
- SSID ve şifre belirleyerek yayın başlatma/durdurma.
- Sanal ağ (`192.168.137.x`) trafiğini izleme.

### 🔗 Ziyaret Edilen Siteler
- Cihaz eşleştirmeli site akışı, akış duraklatma, arka plan telemetri filtresi.
- CSV dışa aktarma: `/api/export_dns.csv`

### 🗺️ Canlı Ağ Haritası
- **Canlı Sinir Ağı**, **Hiyerarşi** ve **500+ Matris** görünümleri.
- Yakınlaştırma/kaydırma, 500 cihaz önizleme modu ve sağ tarafta hızlı müdahale paneli.

### 📝 Olay Günlüğü
- Yeni cihaz katılımları, çevrimdışı/çevrimiçi durumları ve sistem/uyarı kayıtları (`logs/events.log`).

### 💻 Panel Terminali
- Tanı komutlarını doğrudan panel içinden çalıştırma ([komut listesi](#-panel-terminali-komutları)).

---

## 📋 Gereksinimler

- **Python 3.9+**
- **Python paketleri:**
  - `psutil`
  - `scapy`
  - `mac-vendor-lookup`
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
pip install psutil scapy mac-vendor-lookup
```

> `requirements.txt` mevcutsa: `pip install -r requirements.txt`

**3. Npcap'i kurun (Windows):**

Npcap kurulumunu tamamlayın. Gerekli senaryolarda *WinPcap API uyumluluk* seçeneğini işaretleyebilirsiniz.

---

## 🚀 Çalıştırma

> ⚠️ Paket yakalama ve ağ müdahale özelliklerinin tam çalışması için terminali veya komut istemini **Yönetici olarak çalıştır (Run as administrator)** ile açmanız önerilir.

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

Çıkmak ve aktif izleme/ARP/yönlendirme ayarlarını temizlemek için terminalde **`Ctrl + C`** tuşlarına basın.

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

| Uç Nokta | Açıklama |
|---|---|
| `/api/export_devices.csv` | Cihaz envanterini CSV olarak indirir |
| `/api/export_dns.csv` | Ziyaret edilen siteler (DNS/DPI) kayıtlarını CSV olarak indirir |
| `/api/export_vulns.csv` | Zafiyet ve yama takip raporunu CSV olarak indirir |

---

## 🔒 Log Dosyaları ve GitHub Güvenliği

`logs/` klasörü ağınıza ait hassas veriler barındırır:

| Dosya | İçerik |
|---|---|
| `devices.json` | Cihazların IP/MAC adresleri |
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
