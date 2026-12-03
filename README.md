# TRSpamShield

Türkiye'deki GSM operatörleri (**Türk Telekom, Turkcell, Vodafone**), TV ve internet sağlayıcıları (**Digiturk, D-Smart, Superonline, Millenicom, Türksat Kablonet, TurkNet**), **0850 / 444 / 0800 / 0900** hatları, isteğe bağlı **VoIP/bayi çağrı merkezi blokları**, gizli numaralar ve yurt dışı aramaları tamamen çevrimdışı engelleyen gizlilik odaklı Android uygulaması.

## Özellikler
- **Operatör & TV/ISP Filtreleri:** Bilinen pazarlama ve dış arama hatlarını engeller.
- **Önek Kuralları:** `0850`, `444`, `0800 / 0900` hatları ve gizli numaralar için ayrı anahtarlar.
- **İsteğe Bağlı VoIP / Bayi Blokları:** `0212 9xx/70x`, `0216 2xx/9xx`, `0312 5xx/9xx` blokları geniş kapsamlı olduğu için (hastane, belediye, işletme hatları da bu aralıklarda bulunabilir) varsayılan olarak kapalı gelir; istenirse açılabilir.
- **Beyaz Liste & Rehber Koruması:** Bankanız, kargonuz veya rehberinizdeki kişiler öncelikli olarak izin alır. Engellenen aramalar listesinden tek tıkla beyaz listeye ekleme yapılabilir.
- **Sadece Rehber Modu (Nükleer Mod):** Rehber izni verildiğinde rehber ve beyaz liste dışındaki tüm aramaları engeller. Rehber izni yoksa güvenlik amacıyla geçici olarak devre dışı kalır.
- **Özel Regex Kuralları & Numara Test Aracı:** Kendi kurallarınızı doğrulamalı olarak ekleyebilir ve herhangi bir numarayı canlı test edebilirsiniz.
- **Biyometrik / Cihaz PIN'i ile Şifreli Yedekleme & Geri Yükleme:** Bulut yedekleme (`cloud-backup`) tamamen kapalıdır. Ayarlar, özel regex kuralları ve beyaz liste **parmak izi veya cihaz PIN'i** ile tek dokunuşta **PBKDF2-HMAC-SHA256 (250.000 iterasyon) + AES-256-GCM (AAD doğrulamalı)** `.trsb` dosyası olarak yedeklenip geri yüklenebilir. 30 haneli kurtarma anahtarı cihazdaki **Android Keystore** içinde biyometrik/PIN korumalı saklanır; yeni bir cihaza geçerken istenirse biyometrik/PIN doğrulamasıyla görüntülenebilir. (Arama geçmişi daima cihazda kalır.)
- **Android 15 (Edge-to-Edge) & Karanlık Tema Desteği:** Sistem temasına ve dinamik Material You renklerine uyum sağlar.

## Gizlilik Garantisi
- **Sıfır İnternet İzni & Bulut Yedeği Yok:** `AndroidManifest.xml` dosyasında `INTERNET` izni yoktur; `allowBackup="false"` ve `<cloud-backup>` kaldırıldığı için hiçbir veri buluta gönderilmez.
- **%100 Yerel İşleme:** Numara kontrolü ve son 100 engelleme kaydı yalnızca cihazınızda (`tr_spam_shield_logs`) tutulur; cihaz aktarımında dahi dışarı çıkarılmaz.
- **Minimum İzinler:** Yalnızca `READ_CONTACTS` (rehber koruması için isteğe bağlı) ve Android `ROLE_CALL_SCREENING` (varsayılan çağrı tarama uygulaması rolü) kullanılır.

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
Bu proje [GNU AGPLv3](LICENSE) ile lisanslanmıştır.
