# NetGuard SOC v5.0 — Sahte Wi-Fi, Derin Cihaz Analizi & Ağ Kontrol Merkezi

## Kurulum ve Çalıştırma
1. Windows kullanıyorsanız **Npcap** sürücüsünün (`Install Npcap in WinPcap API-compatible Mode` seçeneği işaretli olarak) kurulu olduğundan emin olun.
2. `baslat.bat` dosyasına çift tıklayın. Otomatik olarak Yönetici izni isteyecek, kütüphaneleri kuracak ve tarayıcıda **http://127.0.0.1:8080** panelini açacaktır.

## v5.0 Yenilikleri
- **Sahte Wi-Fi (Rogue AP / Hotspot):** Panelden SSID ve şifre belirleyerek sahte erişim noktası başlatma. Bağlanan cihazlar otomatik olarak `192.168.137.x` alt ağında yakalanır ve tüm trafikleri doğrudan izlenir.
- **Derin IP & Port Analizi:** Hedef IP üzerindeki 25 kritik portu ve servis banner bilgilerini tek tıkla tarama.
- **Hız Sınırlama (QoS) & Hibrit Ağdan Atma:** ARP Spoofing + Firewall + TCP RST ve Monitor Mode destekli adaptörler için 802.11 Deauthentication desteği.
