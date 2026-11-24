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

**1. Repoyu
