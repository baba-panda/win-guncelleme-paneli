# Windows Acil Güncellemeler Paneli

Windows 10, Windows 11 ve Windows Server için acil güncellemeleri gösteren, ücretsiz ve sunucusuz bir panel.
Saatte bir MSRC ve CISA KEV verisini çeker, yeni acil kayıt çıkarsa e-posta atar.

**Acil sayılan kayıt** (biri yeterli):
- MSRC "Exploited:Yes" diyorsa (aktif istismar)
- CVE, CISA KEV listesindeyse
- CVSS temel puanı 9.0 ve üzerindeyse

Takip edilen ürünler: Windows 10, Windows 11 ve tüm Windows Server sürümleri (2012, 2012 R2, 2016, 2019, 2022, 23H2, 2025 vb.).
Son 3 ayın MSRC belgeleri taranır.

## Kurulum (yaklaşık 10 dakika)

1. GitHub'da **public** bir repo oluştur (ücretsiz hesapta Pages için public gerekir; veri zaten herkese açık kaynaklardan geliyor) ve bu klasörün içeriğini yükle.
2. **Settings → Pages**: Source = "Deploy from a branch", Branch = `main`, klasör = `/docs`. Panelin adresi `https://KULLANICI.github.io/REPO/` olur.
3. **Settings → Secrets and variables → Actions → Secrets** bölümüne şunları ekle:
   - `SMTP_HOST` (Gmail için `smtp.gmail.com`)
   - `SMTP_PORT` (`587`)
   - `SMTP_USER` (e-posta adresin)
   - `SMTP_PASS` (Gmail'de normal şifre değil, **uygulama şifresi**; hesapta 2 adımlı doğrulama açık olmalı)
   - `MAIL_TO` (bildirimin gideceği adres)
   - `MAIL_FROM` (isteğe bağlı)
4. Aynı sayfada **Variables** sekmesine `PANEL_URL` ekle (panelin adresi, mailde "Paneli aç" linki olur). İsteğe bağlı.
5. **Actions → update → Run workflow**, "test maili" kutusunu işaretle. Mail gelirse SMTP ayarları doğrudur.
6. Workflow bir kez çalıştıktan sonra panel dolar. Sonrası otomatik, saatte bir.

## Bilmen gerekenler

- **İlk çalıştırmada mail gelmez.** Mevcut kayıtlar sessizce "görüldü" sayılır; yalnızca sonradan çıkanlar için mail atılır.
- Bir CVE'ye sonradan istismar işareti gelirse veya yeni bir KB çıkarsa aynı CVE için yeniden mail atılır.
- **Plan dışı (out-of-band, OOB) güncellemeler:** `config/feeds.json` içindeki Microsoft Support RSS beslemeleri taranır. Başlığında "Out-of-band" geçen ve son 60 günde yayınlanan kayıtlar panelde ayrı bir kutuda görünür, yenisi çıkınca mail gelir.
  - Varsayılan olarak yalnızca **Windows 10** beslemesi tanımlı. Windows 11 ve Server için: support.microsoft.com'da ilgili sürümün "update history" sayfasını aç, sayfadaki RSS bağlantısının adresini kopyala ve `feeds.json`'a ekle (`name`, `url`, `families` alanları; `families` panel filtresindeki adlarla aynı olmalı, ör. `["Windows 11"]` veya `["Server 2022"]`).
  - Bir besleme okunamazsa o beslemenin önceki kayıtları korunur, çalıştırma başarısız olmaz.
  - Besleme adreslerini ve "Out-of-band" başlık kalıbını canlı ortamdan doğrulayamadım; ilk çalıştırmadan sonra Actions günlüğünde "UYARI" satırı var mı diye bak.
- GitHub zamanlanmış çalışmaları birkaç dakika geciktirebilir. Depoda uzun süre hiç hareket olmazsa GitHub zamanlanmış workflow'u durdurabilir; Actions sekmesinden yeniden etkinleştirebilirsin.
- Microsoft veya CISA'ya ulaşılamazsa o çalıştırma hata verir, önceki veri korunur ve bir sonraki saatte tekrar denenir.

## Yerelde test

```
python3 -m unittest discover -s tests -v
```

Testler gerçek API yerine sentetik (uydurma CVE-2099-xxxx) veriyle çalışır.
