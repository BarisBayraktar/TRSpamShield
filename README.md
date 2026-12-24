# TRSpamShield

**Türkçe** | [English](README.en.md)

[![Get it on Obtainium](assets/badge_obtainium.svg)](https://apps.obtainium.imranr.dev/redirect?r=obtainium://app/%7B%22id%22%3A%22com.privacy.trspamshield%22%2C%22url%22%3A%22https%3A%2F%2Fcodefloe.com%2FBarisBayraktar%2FTRSpamShield%22%2C%22author%22%3A%22BarisBayraktar%22%2C%22name%22%3A%22TRSpamShield%22%2C%22overrideSource%22%3A%22Codeberg%22%7D) [![Get it on Barış' F-Droid Repo](assets/badge_fdroid.svg)](https://barisbayraktar.codefloe.page/fdroid-repo/)

Türkiye'deki GSM operatörleri (**Türk Telekom, Turkcell, Vodafone**), TV ve internet sağlayıcıları (**Digiturk, D-Smart, Superonline, Millenicom, Türksat Kablonet, TurkNet**), **0850 / 444 / 0800 / 0900** hatları, isteğe bağlı **VoIP/bayi çağrı merkezi engellemeleri**, gizli numaralar ve yurt dışı aramalarını yerel öncelikli olarak engelleyen; isteğe bağlı çevrimiçi yedek sorgu ve yerel önbellek destekli, gizlilik odaklı bir Android uygulaması.

## Özellikler
- **Operatör & TV/ISP Filtreleri:** Bilinen pazarlama ve dış arama hatlarını engeller.
- **Önek Kuralları:** `0850`, `444`, `0800 / 0900` hatları ve gizli numaralar için ayrı anahtarlar.
- **İsteğe Bağlı VoIP / Bayi Blokları:** `0212 9xx/70x`, `0216 2xx/8xx/9xx`, `0312 5xx/9xx` engellemeleri geniş kapsamlı olduğu için (hastane, belediye, işletme hatları da bu aralıklarda bulunabilir) varsayılan olarak kapalı gelir; istenirse açılabilir.
- **Beyaz Liste & Rehber Koruması:** Bankanız, kargonuz veya rehberinizdeki kişiler için öncelikli izin verir. Engellenen aramalar listesinden tek tıkla beyaz listeye eklenebilir.
- **Sadece Rehber Modu (Nükleer Mod):** Rehber izni verildiğinde, rehber ve beyaz listede olmayan tüm aramaları engeller. Rehber izni yoksa, güvenlik amacıyla geçici olarak devre dışı kalır.
- **İsteğe Bağlı Çevrimiçi Yedek Sorgu:** Yerel kurallarda ve yerel TTL önbelleğinde (istenmeyen 7 gün / temiz 24 saat) eşleşmeyen bilinmeyen TR numaraları için etkin kaynakları sabit sırayla (**1. NoSorgulama → 2. KiminTelefonu → 3. Şikayetvar**, toplam `<= 3,8 sn`, çağrı tarafında *fail-open*) yalnızca SOCKS5h üzerinden sırayla sorgular; istenmeyen tespiti yapıldığında sonraki sağlayıcılara numara gönderilmeden durur. Kayıtlı kişilerin dış servislere gönderilmemesi için **Rehber İzni (`READ_CONTACTS`)** ve açık gizlilik onayı gereklidir; izin yoksa otomatik olarak askıya alınır.
- **Yalnızca Tor / Orbot SOCKS5h (Doğrudan Bağlantı Yok, Fail-Closed):** Otomatik çevrimiçi sorgular için doğrudan (proxy'siz) internet bağlantısı yolu bulunmaz. Varsayılan olarak **Orbot / Tor (`127.0.0.1:9050` SOCKS5h)** kullanılır (ileri düzey kullanıcılar için ayrı bir "Gelişmiş: Özel SOCKS5h Proxy" seçeneği sunulur). Orbot modunda **RFC 1929** (`<torS0X>0` + her sorguda taze 128-bit rastgele belirteç) ile **ayrı Tor akış/devre izolasyonu (`IsolateSOCKSAuth`)** zorunludur (`NO AUTH` kabul edilmez), hedef alan adları `ATYP=0x03` ile yalnızca Tor tarafından çözülür (yerel DNS'e sorulmaz) ve Orbot erişilemezse **asla doğrudan bağlantıya düşülmez**.
- **Tek Dokunuşla Tarayıcı Sorgusu (`ACTION_VIEW`):** Çevrimiçi sorgu kapalıyken bile Numara Test aracından ve Son Engellenen Aramalar listesinden **NoSorgulama, KiminTelefonu, Şikayetvar ve Truecaller** üzerinde tek dokunuşla tarayıcı araması açılabilir *(Truecaller herkese açık ücretsiz bir sorgu API'si sunmadığından yalnızca tarayıcı kısayolu ile desteklenir)*.
- **Özel Regex Kuralları & Numara Test Aracı:** Kendi kurallarınızı doğrulamalı olarak ekleyebilir ve herhangi bir numarayı canlı olarak (yerel + isteğe bağlı çevrimiçi) test edebilirsiniz.
- **İsteğe Bağlı Biyometrik / PIN veya 30 Haneli AES Parolalı Yedekleme:** Kullanıcı ister doğrudan **30 haneli rastgele parola** (Signal benzeri **PBKDF2-HMAC-SHA256 250.000 iterasyon + AES-256-GCM + AAD**) ile `.trsb` yedeği alabilir, ister **Biyometrik / Cihaz PIN'i** seçeneğini açarak anahtarı cihazdaki **Android Keystore** (cihaz destekliyorsa donanım destekli) içinde saklayıp tek dokunuşta yedekleyip geri yükleyebilir (panoya kopyalanan kurtarma kodu 60 sn sonra otomatik temizlenir; arama geçmişi daima cihazda kalır).
- Sistem temasına ve dinamik Material You renklerine uyum sağlar.

## Gizlilik Garantisi
- **İsteğe Bağlı Ağ Özelliği (`INTERNET`) & Minimum Ağ İzi:** Android çalışma zamanı `INTERNET` izni sunmadığı için bu izin kurulum sırasında verilir; ancak TRSpamShield **varsayılan olarak kapalı** gelen "Çevrimiçi Yedek Sorgu" anahtarı açıkça onaylanıp etkinleştirilmedikçe **hiçbir ağ isteği başlatmaz** (%100 çevrimdışı modda hiçbir üçüncü partiye telefon numarası gönderilmez). Özellik etkinleştirildiğinde (ve `READ_CONTACTS` izni mevcutken), otomatik sorgular **doğrudan internet bağlantısı kullanmadan** yalnızca fail-closed Tor/Orbot SOCKS5h (`ATYP=0x03` remote DNS + zorunlu RFC 1929 akış/devre izolasyonu) üzerinden ve HTTPS ile (`usesCleartextTraffic="false"` + `network_security_config.xml`, katı alan adı beyaz listesi, yönlendirme takibi kapalı) yapılır. Uygulama adı/sürümü, cihaz kimliği, kalıcı tanımlayıcı, çerez, `Referer`, `Origin` veya `Accept-Language` gönderilmez; TLS oturum yeniden kullanımını önlemek için her sorgudan sonra oturum geçersiz kılınır. Sorgulanan bilinmeyen telefon numarasının kendisi zorunlu olarak ilgili sorgu sağlayıcısına iletilir. Rehberdeki kişiler (`READ_CONTACTS` olmadan özellik askıdadır), beyaz liste, kısa kodlar (112 vb.) ve yurt dışı numaralar asla çevrimiçi olarak sorgulanmaz.
- **Yerel Öncelikli İşleme & Cihaz İçi Veri Ayrımı:** Bulut yedekleme (`allowBackup="false"`) tamamen devre dışıdır. Son 100 engelleme kaydı (`tr_spam_shield_logs`), cihaz bazlı 256-bit tuzlanmış SHA-256 anahtarlı yerel sorgu önbelleği (`tr_spam_shield_cache` — düz metin numara saklamaz) ve Keystore kasası (`tr_spam_shield_vault`) cihazdan cihaza aktarımın dahi dışındadır. Yalnızca ayar dosyası (`tr_spam_shield_prefs.xml`, kullanıcının eklediği beyaz liste ve özel regex kuralları dahil) Android cihazdan cihaza aktarım için uygundur. 30 haneli kurtarma kodu görüntülenirken `FLAG_SECURE` uygulanır ve panoya kopyalanan kod 60 sn sonra otomatik olarak temizlenir.
- **Minimum İzinler:** Yalnızca isteğe bağlı `READ_CONTACTS` (rehber koruması, Sadece Rehber Modu ve çevrimiçi sorguda rehber sızıntısını önlemek için), kurulum zamanlı `INTERNET` (yalnızca isteğe bağlı çevrimiçi yedek sorgu açıldığında kullanılır) ve Android `ROLE_CALL_SCREENING` rolü kullanılır.

### Orbot (Tor) Olmadan Ne Olur?
- **Orbot kurulu veya çalışır durumda değilse IP'niz korumasız kalmaz:** Çevrimiçi yedek sorgu açık olsa dahi TRSpamShield'de doğrudan internet bağlantısı yolu yoktur. Uygulama yalnızca cihaz içi yerel `127.0.0.1:9050` portunu dener, bağlantı reddedilince (`ECONNREFUSED`) işlemi sonlandırır; **dışarı tek bir paket, IP adresi, DNS sorgusu veya telefon numarası çıkmaz**. Yerel engelleme kuralları normal çalışmaya devam eder ve bilinmeyen çağrılar çalar.
- **Orbot ile kullanmak için (VPN çakışması olmadan):** **Orbot** uygulamasını (F-Droid / Guardian Project / Obtainium) kurun ve şu iki ayarı yapın:
  1. **Orbot Settings → General → Power User Mode** seçeneğini açın *(bu sayede Orbot Android'in VPN yuvasını almaz; **BlockAds**, **Blokada** gibi yerel VPN tabanlı reklam engelleyicilerle aynı anda sorunsuz çalışır)*.
  2. **Orbot Settings → Debug** (veya *Connectivity*) altında **Tor SOCKS** portunu **`9050`** yapın *(varsayılan `auto` gelirse `9050` olarak sabitleyin veya Orbot'un `More` sekmesinde gösterdiği portu "Gelişmiş: Özel SOCKS5h Proxy" alanına girin)*.
  3. Ana sekmeden **Start / Bağlan** deyin; reklam engelleyiciniz Tor bağlantısını engellerse **Orbot**'u hariç tutulan (*Bypass / Split-Routing*) uygulamalara ekleyin.
- **GrapheneOS / CalyxOS / LineageOS notu:** Bu sistemlerde **Ağ (Network)** izni uygulama bazında kapatılabilir. Çevrimiçi sorguyu kullanmayacaksanız Ağ iznini kapalı tutabilirsiniz; Orbot ile kullanırken `EPERM` hatası görürseniz *Uygulama Bilgileri → İzinler → Ağ* iznini açın.

## Kurulum
- **Barış' F-Droid Repo (F-Droid / Droid-ify / Neo Store):** [Kurulum sayfası & QR kod](https://barisbayraktar.codefloe.page/fdroid-repo/) veya doğrudan depo adresi:
  - Depo URL: `https://barisbayraktar.codefloe.page/fdroid-repo/repo`
  - Parmak İzi (SHA-256): `C2:67:0C:2F:59:25:EA:99:7F:4C:24:81:1F:58:CD:C9:78:DE:7D:1E:4B:9E:23:10:40:08:4F:BC:64:91:FF:19`
- **Obtainium:** Yukarıdaki *Get it on Obtainium* rozetine dokunarak doğrudan Codefloe sürümlerini takip edebilirsiniz.
- **Doğrudan APK:** [Codefloe Sürümler](https://codefloe.com/BarisBayraktar/TRSpamShield/releases) sayfasından imzalı `.apk` dosyasını indirebilirsiniz.

## APK İmza Doğrulama
Resmi CodeFloe sürümleri aşağıdaki sabit sertifika (RSA-4096, `CN=TRSpamShield, O=BarisBayraktar, C=TR`) ile imzalanır:

- **Sertifika SHA-256 Parmak İzi:**
  `27:1D:B2:0C:2A:BD:39:8C:06:C5:CF:E7:0B:B0:24:5F:8E:41:50:DA:7E:B5:B4:EA:A9:E0:C2:E9:D8:9C:86:19`

İndirdiğiniz APK'nın imzasını doğrulamak için:
```bash
apksigner verify --print-certs app-release.apk
```

## Gereksinimler
- **Android:** 10 (API 29) ve üzeri
- **Derleme Ortamı:** JDK 17, Gradle 8.7+, Android SDK 35

## Derleme ve Test
```bash
gradle testDebugUnitTest
gradle lintDebug
gradle assembleDebug
gradle assembleRelease # R8 kod ve kaynak küçültmeli sürüm
```

## Yapay Zekâ (AI) Bildirimi
Bu proje, kişisel olarak karşılaştığım ve çözüp başkalarıyla paylaşmak istediğim gerçek sorunlardan doğdu. Daha önce Android uygulama geliştirme deneyimi olmayan bir astrofizik öğrencisiyim; bu nedenle TRSpamShield, benim yönlendirmem, testlerim, incelemem ve yinelemelerim altında önemli ölçüde yapay zekâ desteğiyle geliştirildi.

Şeffaflık amacıyla yapay zekâ destekli yazılım projelerimi Codeberg yerine CodeFloe üzerinde (ve uygun olduğunda bir GitHub yansısıyla birlikte) barındırıyorum. Codeberg hesabımı ise yapay zekâ desteği olmadan veya yalnızca hafif yapay zekâ desteğiyle geliştirilen araştırma ve yazılımlar için ayırıyorum.

TRSpamShield özgür yazılım olarak kalmaya devam eder: kaynak kodu açıktır, yapay zekâ desteğinin kullanımı açıkça belirtilir ve topluluk incelemesi ile katkıları memnuniyetle karşılanır.

## Lisans
Bu proje [GNU AGPLv3](LICENSE) lisansı altında lisanslanmıştır.
