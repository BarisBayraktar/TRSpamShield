# Yol Haritası / Gelecek Sürüm Notları

## Planlanan Özellikler

### 1. Bilinmeyen Numaralar İçin Çevrimiçi Yedek Sorgu (Fallback Lookup)
Uygulama gelen aramayı **kendi yerel kural/veritabanında bulamazsa** (beyaz liste, rehber, yerel spam kuralları ve yerel önbellek eşleşmezse) aşağıdaki kaynaklarda spam kontrolü yapılması:
- `https://www.kimintelefonu.com/`
- `https://www.nosorgulama.com/`
- `https://www.sikayetvar.com/`
- Truecaller

#### Hedeflenen Karar Akışı
1. **Yerel Öncelik (Anında):** Beyaz Liste → Rehber → Sadece Rehber Modu → Yerel kurallar (operatör, TV/ISP, 0850/444/0800/0900, VoIP, özel regex) → Yerel spam önbelleği (daha önce sorgulanmış numaralar).
2. **Çevrimiçi Fallback (Yerelde bulunamazsa):**
   - Yalnızca kullanıcı bu özelliği etkinleştirdiyse (veya `online` sürüm varyantında) devreye girer.
   - Kaynaklar paralel olarak kısa zaman aşımıyla (toplam `<= 2.5–3 sn`) sorgulanır.
   - Spam/şikayet eşiği aşılırsa çağrı engellenir; sonuç (spam/temiz + zaman damgası) yerel önbelleğe kaydedilir.
   - Ağ yavaşsa veya zaman aşımına uğrarsa çağrı kaçırılmaması için izin verilir (*fail-open*).

#### Uygulama Aşamasında Dikkat Edilecek Teknik & Gizlilik Noktaları
- **Android 5 Saniye Limiti:** `CallScreeningService.onScreenCall()` katı zaman aşımına sahip olduğundan paralel istek, kısa bağlantı/okuma zaman aşımı ve yerel TTL önbellekleme şarttır.
- **`INTERNET` İzni ve Gizlilik Ayrımı:** Canlı sorgu `INTERNET` izni gerektirdiğinden, mevcut "%100 çevrimdışı / sıfır internet izni" garantisini korumak için iki ayrı derleme varyantı (`offline` ve `online` product flavor) veya açık opt-in uyarı tasarımı düşünülmeli.
- **Kaynak Erişim & Anti-Bot / API Kısıtları:**
  - `kimintelefonu.com`, `nosorgulama.com` ve `sikayetvar.com` sayfalarında HTML yapısı değişikliği, hız limiti veya bot korumaları olabilir.
  - **Truecaller** herkese açık ücretsiz bir resmi sorgu API'si sunmadığından kullanım koşulları ve erişilebilirlik ayrıca doğrulanmalı.
- **Alternatif / Destekleyici Seçenek:** İnternet izni olmadan da çalışabilmesi için engellenen veya bilinmeyen numaralar için tek dokunuşla tarayıcıda (`ACTION_VIEW`) bu sitelerde arama açma kısayolu eklenebilir.
