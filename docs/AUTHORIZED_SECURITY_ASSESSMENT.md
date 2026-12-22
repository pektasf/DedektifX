# DEDEKTIF X — Yetkili Güvenlik Test Araçları

Bu ürünün gerçek güvenlik değerlendirme bileşeni `dedektifx_assessment.py`, kurulu Nmap yazılımını güvenli ve sınırlandırılmış parametrelerle çağırır. **Bağımsız bir demo uygulaması değildir:** mevcut DEDEKTIF X deposunun araç katmanıdır. Henüz mevcut web API'sine bağlanmamıştır; kimlik doğrulama ve rol yetkileri tamamlanmadan uzaktan çağrılabilir bir uç nokta açılmaz.

## Kullanım (yalnızca yönettiğiniz veya yazılı izin aldığınız ağda)

Önce [Nmap](https://nmap.org/) kurulu olmalıdır. Windows PowerShell'de sadece izinli alt ağı belirtin:

```powershell
$env:DEDEKTIFX_APPROVED_CIDRS = "192.168.10.0/24"
python dedektifx_assessment.py --target 192.168.10.15 --approve
```

Önemli sınırlamalar:

- Sadece tek bir IP kabul edilir; hostname, CIDR hedefi ve kullanıcı tarafından verilen Nmap bayrakları kabul edilmez.
- İzinli hedef aralığı ortam değişkeninden okunur ve her izinli CIDR en fazla 256 adres içerebilir.
- Açık `--approve` onayı gereklidir.
- Sadece sınırlı TCP portları için `-sT -Pn -T2 --max-retries 1 --host-timeout 25s` kullanılır; komut `shell=False` ile yürütülür.
- Paket enjeksiyonu, brute-force, exploit, ARP sahteciliği, deauthentication ve hizmet kesintisi özellikleri bu modülde bulunmaz.
- İşlemin makinedeki gerçek yetkisi operatör sorumluluğundadır; yalnızca uygulama içindeki onay ve IP izin listesi tek başına hukuki veya kurumsal izin sağlamaz.
- Tarama sonuçları JSON olarak standart çıktıya aktarılır. Kalıcı kayıt ve panel iş akışı sonraki entegrasyon adımlarıdır.
- Nmap'in bulunmaması veya taramanın başarısız olması gerçek hata olarak raporlanır.

## Diğer açık kaynak araçlar

`GET /api/security_tools` ve mevcut kontrol panelindeki araç kataloğu Nmap, Suricata, Zeek, ZAP, Atomic Red Team ve CALDERA projelerini listeler. Bunların yalnızca listelenmesi kurulu oldukları veya icra entegrasyonunun mevcut olduğu anlamına gelmez. Suricata EVE günlük adaptörü zaten entegredir. Atomic Red Team ve CALDERA otomatik yürütme bağlantıları **henüz eklenmemiştir**.

## Doğrulama

```powershell
python -m unittest discover -s tests -v
```

Bu testler gerçek ağda paket göndermez: onay, hedef kapsamı, XML ayrıştırma ve komut parametrelerinin sabitlenmesini sahte süreç nesneleriyle kontrol eder. Gerçek ağ çalışması ayrı ve izinli test gerektirir.
