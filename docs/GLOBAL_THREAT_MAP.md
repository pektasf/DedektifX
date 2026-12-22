# DEDEKTIF X — Küresel Siber Tehdit Haritası

## Entegrasyon

Mevcut `net_monitor.py` içindeki **genel bakış** arayüzüne, ayrı ürün veya laboratuvar ekranı yaratmadan resmi Kaspersky Cyberthreat Live Map widget'ı eklendi.

- Resmi kaynak: https://cybermap.kaspersky.com/en/
- Sağlayıcı widget belgesi: https://cybermap.kaspersky.com/en/widget/
- Gömülen adres: https://cybermap.kaspersky.com/en/widget/dynamic/dark
- Harita, yalnızca sayfa internete erişebildiğinde yüklenir ve sağlayıcının gözlemlerini gösterir.
- İnternet olmadığında mevcut yerel paneller (cihazlar, olay günlüğü, Suricata entegrasyonu) çalışmaya devam eder.
- Harita, dünya genelindeki tüm saldırıların eksiksiz kaydı **değildir**. Saldırı kaynak/varış coğrafyasını veya zamanını bağımsız olarak doğrulayamayız.
- Harita iframe ile sağlayıcıdan yüklenir; kullanıcının tarayıcısı sağlayıcıya bağlanır. Uygulama yerel ağ verilerini iframe'e aktarmıyor. Kurumun internet/çerez politikaları ayrıca dikkate alınmalıdır.
- Sağlayıcı erişime izin vermezse harita yerine resmi kaynak sayfası açılabilir.

## Sınav sunumunda kontrol listesi

1. DEDEKTIF X'i Windows üzerinde başlat.
2. Mevcut cihaz keşif ve olay ekranının çalıştığını doğrula.
3. Ana sayfada `Dünya Siber Tehdit Haritası` panelini kontrol et.
4. Harita boşsa interneti, tarayıcı güvenlik politikalarını ve sağlayıcı erişimini kontrol et; gösterim başarılı gibi sunma.
5. Haritayı **harici veri** diye açıkça tanıt. Yerel IDS alarmlarının verileriyle karıştırma.
6. `python -m unittest discover -s tests -v` ile statik arayüz sözleşmelerini ve veri bağdaştırıcı testlerini çalıştır.

## Gelecek iyileştirmeler

Harici küresel telemetri için sağlayıcı izin verdiğinde API tabanlı son-güncelleme zaman damgası, veri kapsamı ve ölçüm metadatası gösterilebilir. Cloudflare Radar API alternatifidir; API token ve veri lisansı dikkatle değerlendirilmelidir.
