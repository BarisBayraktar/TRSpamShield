# TRSpamShield

**Türkçe** | [English](README.en.md)

[![Get it on Obtainium](assets/badge_obtainium.svg)](https://apps.obtainium.imranr.dev/redirect?r=obtainium://app/%7B%22id%22%3A%22com.privacy.trspamshield%22%2C%22url%22%3A%22https%3A%2F%2Fcodefloe.com%2FBarisBayraktar%2FTRSpamShield%22%2C%22author%22%3A%22BarisBayraktar%22%2C%22name%22%3A%22TRSpamShield%22%2C%22overrideSource%22%3A%22Codeberg%22%7D)

Türkiye'deki GSM operatörleri (**Türk Telekom, Turkcell, Vodafone**), TV ve internet sağlayıcıları (**Digiturk, D-Smart, Superonline, Millenicom, Türksat Kablonet, TurkNet**), **0850 / 444 / 0800 / 0900** hatları, isteğe bağlı **VoIP/bayi çağrı merkezi blokları**, gizli numaralar ve yurt dışı aramalarını yerel öncelikli olarak engelleyen; isteğe bağlı (**varsayılan kapalı / opt-in**) çevrimiçi yedek sorgu ve yerel önbellek destekli gizlilik odaklı bir Android uygulaması.

## Özellikler
- **Operatör & TV/ISP Filtreleri:** Bilinen pazarlama ve dış arama hatlarını engeller.
- **Önek Kuralları:** `0850`, `444`, `0800 / 0900` hatları ve gizli numaralar için ayrı anahtarlar.
- **İsteğe Bağlı VoIP / Bayi Blokları:** `0212 9xx/70x`, `0216 2xx/9xx`, `0312 5xx/9xx` blokları geniş kapsamlı olduğu için (hastane, belediye, işletme hatları da bu aralıklarda bulunabilir) varsayılan olarak kapalı gelir; istenirse açılabilir.
- **Beyaz Liste & Rehber Koruması:** Bankanız, kargonuz veya rehberinizdeki kişiler için öncelikli izin verir. Engellenen aramalar listesinden tek tıkla beyaz listeye eklenebilir.
- **Sadece Rehber Modu (Nükleer Mod):** Rehber izni verildiğinde, rehber ve beyaz listede olmayan tüm aramaları engeller. Rehber izni yoksa, güvenlik amacıyla geçici olarak devre dışı kalır.
- **İsteğe Bağlı Çevrimiçi Yedek Sorgu (Varsayılan Kapalı / Opt-in):** Yerel kurallarda ve yerel TTL önbelleğinde (spam 7 gün / temiz 24 saat) eşleşmeyen bilinmeyen TR numaraları için **NoSorgulama.com**, **KiminTelefonu.com** ve **Şikayetvar.com** kaynaklarını paralel olarak (`<= 2,5 sn`, proxy/Orbot ile `<= 3,8 sn` toplam zaman aşımı, *fail-open*) sorgular. Kayıtlı kişilerin dış servislere gönderilmemesi için **Rehber İzni (`READ_CONTACTS`)** gerektirir; izin yoksa otomatik olarak askıya alınır.
- **IP Gizleme — Orbot (Tor) & Özel Proxy (SOCKS5h / HTTP CONNECT, Varsayılan Fail-Closed):** Çevrimiçi sorgu açıldığında varsayılan olarak **Orbot / Tor** (`127.0.0.1:9050` SOCKS5h) seçilidir; istenirse Orbot HTTP (`8118`) veya özel SOCKS5h/HTTP proxy seçilebilir. Hedef alan adları yerel DNS'e sorulmaz (**DNS sızıntısız**), Tor'da her sorgu RFC 1929 geçici kimlikle **ayrı devre ve çıkış IP'si** (`IsolateSOCKSAuth`) kullanır, TLS oturumları paylaşılmaz, çerez/uygulama parmak izi gönderilmez ve proxy/Orbot kapalıysa **asla doğrudan bağlantıya düşmez** (*fail-closed* IP koruması).
- **Tek Dokunuşla Tarayıcı Sorgusu (`ACTION_VIEW`):** Çevrimiçi sorgu kapalıyken bile Numara Test aracından ve Son Engellenen Aramalar listesinden **NoSorgulama, KiminTelefonu, Şikayetvar ve Truecaller** üzerinde tek dokunuşla tarayıcı araması açılabilir *(Truecaller herkese açık ücretsiz bir sorgu API'si sunmadığından yalnızca tarayıcı kısayolu ile desteklenir)*.
- **Özel Regex Kuralları & Numara Test Aracı:** Kendi kurallarınızı doğrulamalı olarak ekleyebilir ve herhangi bir numarayı canlı olarak (yerel + isteğe bağlı çevrimiçi) test edebilirsiniz.
- **İsteğe Bağlı Biyometrik / PIN veya 30 Haneli AES Parolalı Yedekleme:** Kullanıcı ister doğrudan **30 haneli rastgele parola** (Signal benzeri **PBKDF2-HMAC-SHA256 250.000 iterasyon + AES-256-GCM + AAD**) ile `.trsb` yedeği alabilir, ister **Biyometrik / Cihaz PIN'i** seçeneğini açarak anahtarı cihazdaki **Android Keystore** (cihaz destekliyorsa donanım destekli) içinde saklayıp tek dokunuşta yedekleyip geri yükleyebilir (panoya kopyalanan kurtarma kodu 60 sn sonra otomatik temizlenir; arama geçmişi daima cihazda kalır).
- Sistem temasına ve dinamik Material You renklerine uyum sağlar.

## Gizlilik Garantisi
- **İsteğe Bağlı Ağ Özelliği (`INTERNET`) & IP Gizleme:** Android çalışma zamanı `INTERNET` izni sunmadığı için bu izin kurulum sırasında verilir; ancak TRSpamShield **varsayılan olarak kapalı** gelen "Çevrimiçi Yedek Sorgu" anahtarı açıkça etkinleştirilmedikçe **hiçbir ağ isteği başlatmaz**. Özellik etkinleştirildiğinde (ve `READ_CONTACTS` izni mevcutken), yerel kurallar/beyaz liste/rehber/yerel önbellekte eşleşmeyen bilinmeyen TR numaralarının **gerçek telefon numarası** (özetlenmeden) yalnızca izinli alan adlarına HTTPS üzerinden (`usesCleartextTraffic="false"` + `network_security_config.xml`) gönderilir. Doğrudan modda bu servisler IP adresinizi görebilir; **Orbot (Tor) veya özel SOCKS5h / HTTP CONNECT proxy** seçildiğinde gerçek IP gizlenir, hedef alan adları yerel DNS'ten sızmaz ve proxy kapalıysa doğrudan bağlantıya düşülmez (*fail-closed*). Rehberdeki kişiler (izin verilmeden çevrimiçi sorgu zaten devre dışıdır), beyaz liste, kısa kodlar (112 vb.) ve yurt dışı numaralar asla dışarı gönderilmez.
- **Yerel Öncelikli İşleme & Cihaz İçi Veri Ayrımı:** Bulut yedekleme (`allowBackup="false"`) tamamen kapalıdır. Son 100 engelleme kaydı (`tr_spam_shield_logs`), cihaz bazlı 256-bit tuzlanmış SHA-256 anahtarlı yerel sorgu önbelleği (`tr_spam_shield_cache` — düz metin numara saklamaz) ve Keystore kasası (`tr_spam_shield_vault`) cihazdan cihaza aktarımın dahi dışındadır. Yalnızca ayar dosyası (`tr_spam_shield_prefs.xml`, kullanıcının eklediği beyaz liste ve özel regex kuralları dahil) Android cihazdan cihaza aktarıma uygundur. 30 haneli kurtarma kodu görüntülenirken `FLAG_SECURE` uygulanır ve panoya kopyalanan kod 60 sn sonra otomatik temizlenir.
- **Minimum İzinler:** Yalnızca isteğe bağlı `READ_CONTACTS` (rehber koruması, Sadece Rehber Modu ve çevrimiçi sorguda rehber sızıntısını önlemek için), kurulum zamanlı `INTERNET` (yalnızca isteğe bağlı çevrimiçi yedek sorgu açıldığında kullanılır) ve Android `ROLE_CALL_SCREENING` rolü kullanılır.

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

## Lisans
Bu proje [GNU AGPLv3](LICENSE) lisansı altında lisanslanmıştır.
