# DEDEKTİF X — Gerçek Windows Koruma ve Erişim Kontrolü

## Uygulanan: Windows Defender Firewall kontrolü

`dedektifx_defense.py` modülü gerçek Windows Defender Firewall kurallarıyla **DEDEKTİF X'in çalıştığı bilgisayara gelen ve bu bilgisayardan çıkan** trafiği seçilen özel IPv4 adresine göre engeller ve geri açar.

Yönetici hakları ve her işlem için `--approve` gerekir. Firewall komutu başarısızsa veya kurallar sistemden tekrar okunarak doğrulanamazsa işlemi başarılı olarak göstermez.

### Gerçek kullanım (Windows PowerShell, Yönetici)

```powershell
python dedektifx_defense.py --target 192.168.1.25 --action block --approve
python dedektifx_defense.py --target 192.168.1.25 --action release --approve
```

**Önemli kapsam ayrımı:** Bu modül hedef cihazın router/AP bağlantısını koparmaz, internetini kesmez. Yalnızca **bu Windows bilgisayarı ile hedef arasındaki bağlantıyı** kısıtlar. Ağ genelindeki cihaz erişimini kesmek için yönetim yetkisine sahip olunan router/AP'nin desteklediği erişim kontrol API'si gerekir. Cihaz marka/modeli doğrulanmadan evrensel Wi-Fi cihaz atma başarısı vaat edilemez.

Mevcut DEDEKTİF X web sunucusunda merkezi kimlik doğrulama henüz doğrulanmadığı için bu ayrıcalıklı kontrol **web endpoint'ine bağlanmadı**. Komut doğrudan yöneticinin yerel terminalinden çalışır. Bu durum, yetkisiz web istemcilerinin firewall kuralı değiştirmesini engeller.

## Testler

```powershell
python -m unittest discover -s tests -v
```

CI testlerinde Windows komutları gerçekte çalıştırılmaz; subprocess mock kullanılır. Windows'ta yönetici yetkisiyle gerçek entegrasyon testi ayrıca gereklidir.
