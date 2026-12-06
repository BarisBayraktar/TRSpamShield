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
- **İsteğe Bağlı Çevrimiçi Yedek Sorgu (Varsayılan Kapalı / Opt-in):** Yerel kurallarda ve yerel TTL önbelleğinde (spam 7 gün / temiz 24 saat) eşleşmeyen bilinmeyen TR numaraları için **NoSorgulama.com**, **KiminTelefonu.com** ve **Şikayetvar.com** kaynaklarını paralel olarak (`<= 2,5 sn` toplam zaman aşımı, *fail-open*) sorgular.
- **Tek Dokunuşla Tarayıcı Sorgusu (`ACTION_VIEW`):** Çevrimiçi sorgu kapalıyken bile Numara Test aracından ve Son Engellenen Aramalar listesinden **NoSorgulama, KiminTelefonu, Şikayetvar ve Truecaller** üzerinde tek dokunuşla tarayıcı araması açılabilir *(Truecaller herkese açık ücretsiz bir sorgu API'si sunmadığından yalnızca tarayıcı kısayolu ile desteklenir)*.
- **Özel Regex Kuralları & Numara Test Aracı:** Kendi kurallarınızı doğrulamalı olarak ekleyebilir ve herhangi bir numarayı canlı olarak (yerel + isteğe bağlı çevrimiçi) test edebilirsiniz.
- **İsteğe Bağlı Biyometrik / PIN veya 30 Haneli AES Parolalı Yedekleme:** Kullanıcı ister doğrudan **30 haneli rastgele parola** (Signal benzeri **PBKDF2-HMAC-SHA256 250.000 iterasyon + AES-256-GCM + AAD**) ile `.trsb` yedeği alabilir, ister **Biyometrik / Cihaz PIN'i** seçeneğini açarak anahtarı cihazdaki **Android Keystore** içinde saklayıp tek dokunuşta yedekleyip geri yükleyebilir (yeni cihaz için kurtarma kodu istenirse biyometrik/PIN ile görüntülenir; arama geçmişi daima cihazda kalır).
- Sistem temasına ve dinamik Material You renklerine uyum sağlar.

## Gizlilik Garantisi
- **Şeffaf Opt-in & `INTERNET` İzni:** Tek APK içinde tanımlanan `INTERNET` izni **varsayılan olarak kapalı** gelen "Çevrimiçi Yedek Sorgu" anahtarı açıkça etkinleştirilmedikçe **hiçbir ağ isteği yapmaz**. Özellik açıldığında dahi yalnızca izinli alan adlarına HTTPS üzerinden (`usesCleartextTraffic="false"` + `network_security_config.xml`), beyaz liste/rehber/yerel kural/yerel önbellekte bulunamayan bilinmeyen TR numaraları sorgulanır; rehberdeki kişiler (Rehber Koruması kapalı olsa dahi), kısa kodlar (112 vb.) ve yurt dışı numaralar asla dışarı gönderilmez.
- **Yerel Öncelikli İşleme & Tuzlanmış Önbellek:** Numara kontrolü, son 100 engelleme kaydı (`tr_spam_shield_logs`) ve cihaz bazlı 256-bit tuzlanmış SHA-256 anahtarlı yerel sorgu önbelleği (`tr_spam_shield_cache` — düz metin numara saklamaz) yalnızca cihazınızda tutulur; bulut yedekleme ve cihaz aktarımına dahil edilmez. 30 haneli kurtarma kodu görüntülenirken ekran görüntüsü/kayıt koruması (`FLAG_SECURE`) uygulanır.
- **Minimum İzinler:** Yalnızca isteğe bağlı `READ_CONTACTS` (rehber koruması), opt-in `INTERNET` (yalnızca çevrimiçi yedek sorgu açıldığında) ve Android `ROLE_CALL_SCREENING` (varsayılan çağrı tarama uygulaması rolü) kullanılır.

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
