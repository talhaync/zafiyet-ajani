# Geliştirme notları

Bu dosya Claude.ai sohbetinden Claude Code'a devir için yazıldı (30 Aralık 2026).
Projenin geçmişini, alınan kararları, şu anki durumu ve sıradaki işleri anlatır.

## 1. Kısa geçmiş

- Ödev 9 Aralık 2026'da GitHub linkiyle teslim edildi. Teslim edilen sürüm `main` dalında; teslimden sonraki işler ayrı bir dalda yapılır (örneğin `gelistirme`).
- Repo içeriği:
  - `rag.zip`
  - `rag/HOW_TO_IMPLEMENT.md`: kurulum ve örnek çalıştırmalar
  - README: grup no, üyeler, MIT
  - `testler/`
- Model: `qwen3.5:4b`, CPU. Open WebUI içinde RAG (25 bilgi tabanı dosyası) ve filtre fonksiyonu.

### v0.6.1, saklı final setteki sonuçlar (CPU, model ile)

| Set | TPR | FPR | Skor (TPR−FPR) |
|---|---|---|---|
| Kendi test setimiz (10) | 10/10 satır+CWE | 0 yanlış alarm | – |
| CASTLE (C) | 41.7% | 25.0% | 16.7 |
| OWASP Java | 81.8% | 27.3% | 54.5 |
| OWASP Python | 71.4% | 42.9% | 28.6 |
| SARD PHP | 77.8% | 11.1% | 66.7 |

- Dosya başına süre 83–127 sn (CPU).
- Karşılaştırma: CASTLE makalesinde (arXiv 2503.09433) recall değerleri ESBMC %35, CodeQL %29, Semgrep %23.
- Geliştirme setinde skor 92.8 (C/Java/Python) ve 66.7 (PHP) idi. Saklı sette düşmesi beklenen bir şey: aşırı uyum (overfitting).

### v0.6.2
- Outlet düzeltmeleri:
  - kod yazılmamış dosyada CWE-434 düşürülür
  - handler dışındaki Python return'lerinde XSS düşürülür
  - ±5 satır içinde tek açık noktaya satır kaydırma
  - CWE adından numara çıkarma (NAME_TO_CWE)
  - düzyazı cevaplarda tekrar eden paragrafların temizlenmesi
- U-py800 testi CPU'da çalışıyor (~512 sn). v6.2'nin kontrol adımı modelin uydurduğu 5 XSS bulgusunu sildi.

### Bilinen sınırlamalar
- CPU'da yaklaşık 800 satırı aşan kod (U-py1200) "prompt is longer than the context length" hatası veriyor.
  - Ollama başka llama-server hatalarını da bu mesaja çeviriyor (Ollama issue #19740).
  - Keep Alive = 0 işe yaramadı, öneri kaldırıldı.
  - Çözüm: dosyayı bölmek. README ve HOW_TO_IMPLEMENT'te yazıyor.
- Kısaltma (condense): kod sığmazsa önce işaretli satırların çevresi gönderilir, kalanlar `[lines a-b not shown]` olur. Sığacak alan şöyle hesaplanır: `(context_length − 5900) × 2.8` karakter, 16384 için 29355. Outlet tam koda göre kontrol eder.

## 2. v0.6.3 (bu paketteki `rag/zafiyet_on_tarama.py`)

Henüz Open WebUI'ye kurulmadı ve modelle ölçülmedi. Python, PHP, Java ve JS ön tarama raporları v0.6.2 ile birebir aynı. Değişiklikler sadece C kurallarında ve outlet'te.

### C için yeni bir model (`CModel`)
- Fonksiyonlar, `{}` blokları, sabit değerler (macro, `atoi("42")`, cast)
- "Dışarıdan gelen veri" takibi: scanf/fgets/read/recv/fread/getenv/argv. Atamalar, strcpy/sprintf ve fonksiyon parametreleri (çağrı yerinden) üzerinden yayılır.
- Üst sınır kontrolü tespiti: `n > MAX`, `n <= LIMIT`, `min()`, `%`. Parametreler için çağıran fonksiyondaki kontroller de sayılır.

### Yeni kurallar (hepsi "değer dışarıdan geliyor ve kontrol yok" mantığında)

| Kural | CWE | Not |
|---|---|---|
| Bölen dışarıdan geliyor, 0 kontrolü yok | 369 | Sabit bölen artık atlanıyor (yanlış alarmı azaltır) |
| Özyineleme derinliği dışarıdan geliyor, üst sınır yok | 674 | |
| malloc/calloc/realloc/alloca ya da VLA boyutu dışarıdan geliyor, üst sınır yok | 770 / 789 | NET_SKIP içinde: güvenlik ağı eklemez, model karar verir |
| Sonsuz döngüde fork/pthread_create, sayıyı sınırlayan bir şey yok | 770 | |
| Programın kendi fonksiyonu bazı yollarda NULL döndürüyor, sonuç kontrolsüz kullanılıyor | 476 | Sadece bellek bittiğinde dönen NULL sayılmaz |
| fopen/open/remove/... yolu dışarıdan geliyor, `..` ya da `/` kontrolü yok | 22 | Dosyada hiç yol kontrolü yoksa |
| Bir struct başka bir struct tipi olarak kullanılıyor (pointer cast) | 843 | sockaddr ailesi hariç |

### free() takibi yeniden yazıldı (CWE-415 ve CWE-416)
- Pointer kopyaları (`q = p`) ve takas fonksiyonları (`swap(&a, &b)`) takip ediliyor.
- `return`, `exit` ya da `break` ile biten bloktaki free, bloktan sonrasını etkilemiyor.
- `&p` artık "kullanım" sayılmıyor.
- String içindeki isimler yok sayılıyor.

### Outlet: aynı aileden yanlış CWE düzeltmesi (`CWE_FAMILIES`)
- Model, ön taramanın aynı satırda gördüğü mekanizmanın yakın akrabası olan bir CWE yazarsa, ön taramanın CWE'si kullanılıyor. Örnek: ön tarama "tekrar free" (415) dediği satırda model 416 yazarsa 415'e çevrilir.
- Aileler:
  - bellek: {415, 416, 476, 690, 761, 763, 824, 825}
  - kaynak: {400, 674, 770, 789, 832, 834, 835}
  - tip: {588, 704, 843}

### Politika gereği yazılmayan kurallar (saf hatalar: saldırganın rolü yok)
- Sabit değerle 0'a bölme
- Girdiden bağımsız sonsuz özyineleme (durma koşulu yok, `% n` ile hiç ulaşılamıyor, ters yöne gidiyor)
- Her çalıştırmada NULL olan işaretçi (hep NULL döndüren fonksiyon, `p = NULL` sonra `*p`)
- Bir float'ın bitlerini long olarak okumak (`*(long *)&f`)

CASTLE bunları açık sayıyor. Bu yüzden CASTLE'daki bazı dosyaları bilerek kaçırıyoruz. Sunumda bunun bir tercih olduğunu söylemek lazım.

### Kontroller
- 11 küçük örnek (her kural için açıklı ve korunmuş ikiz) beklendiği gibi çalıştı.
- 250 CASTLE dosyasının hiçbirinde hata olmadı. 2000 satırlık C dosyası 0.1 sn sürdü.
- Yeni C kuralları hata verse bile ön tarama bozulmaz: `scan_c_more` hatayı yutar.
- Kendi test setimizde sadece C mesajlarının cümleleri değişti. Bir de 03_sensor_buffer.c için model kararlı bir ipucu eklendi (CWE-789).

## 3. Ölçüm günlüğü

| Tarih | Set | Ne | v0.6.2 | v0.6.3 |
|---|---|---|---|---|
| 2026-12-30 | test-bagimsiz C dev+final (40, GELİŞTİRME) | sadece ön tarama: TPR / FPR / Skor | 56.0 / 20.0 / 36.0 | 68.0 / 6.7 / 61.3 |
| 2026-12-30 | test-castle2 (80, SAKLI, bir kez ölçüldü) | sadece ön tarama: TPR / Satır / FPR / Alarm / Skor | 30.0 / 26.0 / 10.0 / 43.3 / 20.0 | 38.0 / 36.0 / 13.3 / 43.3 / 24.7 |
| 2026-12-30 | test-castle2 | sadece güvenlik ağı: TPR / FPR / Skor | 22.0 / 6.7 / 15.3 | 28.0 / 6.7 / 21.3 |
| yapılacak | test-castle2 | MODEL İLE: puanla_bagimsiz.py | ? | ? |

Ders: geliştirme setindeki artış +25 puan, saklı setteki artış +4.7 puan. Aradaki fark aşırı uyum. Bu yüzden her iddia saklı setle ölçülür.

## 4. Sıradaki işler (öncelik sırasıyla)

### a) v0.6.2 ile v0.6.3'ü modelle karşılaştır (test-castle2, ardından kendi setimiz ve dayaniklilik)
1. Baseline: Open WebUI'ye v0.6.2 kurulu olmalı, yereldeki `rag/zafiyet_on_tarama.py` de v0.6.2 olmalı (çünkü `calistir_owui.py` outlet kontrolünü yerel dosyadan yapıyor).
   - v0.6.2'nin içeriği: `git show main:rag/zafiyet_on_tarama.py`
   - Kullanıcı bunu Workspace > Functions'a yapıştırır.
   - Sonra: `python3 calistir_owui.py v062 test-castle2`
2. Yeni sürüm: Open WebUI'ye v0.6.3 kurulur, yerel dosya v0.6.3 olur. Sonra: `python3 calistir_owui.py v063 test-castle2`
3. İkisini de `puanla_bagimsiz.py test-castle2 <csv>` ile puanla. Sadece özet tabloyu günlüğe yaz.
4. Süre: CPU'da dosya başına 1,5–2 dk, yani 80 dosya için 2–3 saat. GPU ile çok daha hızlı.
5. Kurulu sürüm, Open WebUI'deki fonksiyonun başındaki `version:` satırından görülür.

### b) Yapay zekâ açıkları (OWASP Top 10 for LLM Applications 2026, OWASP Top 10 for Agentic Applications)
1. Modelin cevabı bir "dışarıdan veri kaynağı" olarak eklenir (önce Python, Tracker'a).
   - Kaynak örnekleri: `resp.choices[0].message.content`, `ollama.chat(...)["message"]["content"]`, `.generate(...)["response"]`, LangChain `.invoke(...).content`
   - Bu değer `eval`/`exec` (CWE-94), `subprocess`/`os.system` (78), `cursor.execute` (89) ya da HTML cevaba (79) giderse işaretlenir.
2. Güvensiz model yükleme: `weights_only=True` olmadan `torch.load`, `trust_remote_code=True`, model dosyası için `pickle`/`joblib.load` → CWE-502 (ya da 494).
3. Aşırı yetki: ajan aracı olarak işaretli bir fonksiyon (`@tool`, function-calling şeması) izin listesi olmadan shell komutu çalıştırıyor ya da dosya siliyor → "kontrol et" (78 / 862).
4. Kullanıcı metninin "system" rolündeki mesaja yapıştırılması → "kontrol et", CWE-1427 (Improper Neutralization of Input Used for LLM Prompting).
5. Test verisi: hazır benchmark yok. Her kural için açıklı ve korunmuş ikiz dosyalar yazılır; yarısı saklı tutulur.

### c) Erişim kontrolü tutarlılığı (CWE-862 / 306, 2026 CWE Top 25'te 4., 5. ve 10. sıralar bu aileden)
- Aynı dosyada bazı route'lar kimlik doğrulama decorator'ı ya da middleware kullanıyor (`@login_required`, `Depends(get_current_user)`, `authMiddleware`, `@PreAuthorize`) ama silme, güncelleme ya da admin işi yapan bir route kullanmıyorsa, o route işaretlenir.
- Test verisi: kendi ikiz dosyalarımız.

### d) Kolay eklenebilecekler
- HTTP başlığına kullanıcı verisi yazmak (CRLF, CWE-113)
- Log'a ham kullanıcı verisi yazmak (CWE-117)
- Token ya da HMAC'i `==` ile karşılaştırmak (CWE-208, doğrusu `hmac.compare_digest`)
- CORS'ta `*` ile credentials açık (CWE-942)
- Java'da zip slip (`ZipEntry.getName()` ile yol kurmak, CWE-22)

### e) Bir sürüm kabul edilince
- `HOW_TO_IMPLEMENT.md` ve README güncellenir: sürüm, yeni kurallar, sınırlamalar, ölçüm sonuçları.

## 5. Veri nerede
- `~/veri/`: CASTLE-Benchmark (MIT), BenchmarkJava, OWASP-BenchmarkPython
- `test-bagimsiz/` (dev, final) ve `bagimsiz_hazirla.py` eski çalışma klasöründe (`~/zafiyet-ajani`). Gerekirse `testler/` altına kopyalanır; anahtar içeren dosyalar kopyalanmaz.
- `testler/test-castle2/`: `testler/castle2_hazirla.py` ile üretildi (seed 20261229). test-bagimsiz'de kullanılan 40 CASTLE dosyası hariç tutuldu.
- Test setlerinin public repoya konup konmayacağına kullanıcı karar verir.
