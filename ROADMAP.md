# Yol Haritası / Gelecek Sürüm Notları

## Planlanan Özellikler

### 1. Topluluk & Web Kaynaklı Spam Numara Taraması
Aşağıdaki kaynaklardan spam/pazarlama/dolandırıcılık numara verilerinin değerlendirilmesi:
- `https://www.kimintelefonu.com/`
- `https://www.nosorgulama.com/`
- `https://www.sikayetvar.com/`
- Truecaller

#### Gizlilik & Mimari Notları
TRSpamShield'in **sıfır `INTERNET` izni (%100 çevrimdışı)** garantisini korumak için iki yaklaşım değerlendirilmeli:

1. **Çevrimdışı Gömülü / İçe Aktarılabilir Kural Listesi (Önerilen):**
   - Uygulama içinde canlı ağ isteği yapmak yerine, bu kaynaklardan (ToS / `robots.txt` / API koşullarına uygun şekilde) yüksek güvenilirlikli ve çoklu kaynakta doğrulanmış spam numaraları/blokları derlenip çevrimdışı veri seti veya imzalı yerel kural paketi olarak sunulabilir.
   - Gelen aramalar 3. taraf sunuculara sızmaz ve `CallScreeningService` 5 saniyelik yanıt süresi riski oluşmaz.
   - Yanlış engelleme (false-positive) riskini düşürmek için minimum şikayet eşiği, tarih/tazelik puanı ve beyaz liste önceliği uygulanmalı.
   - **Not:** Truecaller resmi açık/ücretsiz bir toplu veri API'si sunmadığından kullanım koşulları ve erişim yöntemi ayrıca incelenmeli.

2. **İnternet İzni Gerektirmeyen Manuel "Web'de Sorgula" Kısayolu:**
   - Engellenen aramalar listesindeki veya "Numara Test Et" alanındaki bir numara için `ACTION_VIEW` ile kullanıcının varsayılan tarayıcısında ilgili sitelerde (kimintelefonu, nosorgulama, sikayetvar) tek dokunuşla arama açılabilir.
   - Uygulama yine `INTERNET` izni istemez; sorgu yalnızca kullanıcı istediğinde tarayıcı üzerinden yapılır.

3. **İsteğe Bağlı Ayrı Çevrimiçi Mod / Flavor (Opsiyonel):**
   - Gerçek zamanlı sorgulama istenirse, ana çevrimdışı APK'nın gizlilik garantisini bozmamak adına ayrı bir derleme varyantı (`offline` / `online` flavor) olarak değerlendirilebilir.
