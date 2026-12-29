# Zafiyet Ajanı: Claude Code talimatları

## Proje
- Secure Coding dersi grup projesi, Grup 14: Talha Yüncü ve Orkun Ocak (Gazi Üniversitesi Bilgisayar Mühendisliği). MIT lisansı.
- İnternetsiz ve sadece CPU ile çalışan bir sıfır gün açığı tespit sistemi:
  - Ollama'da `qwen3.5:4b`, Docker'da Open WebUI 0.13.5, Windows + WSL Ubuntu, Open WebUI adresi `http://localhost:8080`
  - RAG bilgi tabanı: `rag/bilgi-tabani/` (25 md dosyası)
  - Open WebUI Filter fonksiyonu: `rag/zafiyet_on_tarama.py`. Tek dosya olması bilinçli, Open WebUI fonksiyonu tek dosya ister.
    - inlet = ön tarama: satır numarası, desen kuralları, değer takibi (Python/Java/PHP, v0.6.3'ten beri C'de de basit takip), CWE ipucu, uzun kodu kısaltma
    - outlet = cevap kontrolü: korunan satırdaki raporu düşürme, satırı kaydırma, CWE düzeltme, güvenlik ağı
- Modelin Open WebUI ayarları: num_ctx 16384, Max Tokens 800, temperature 0, Think kapalı, Function Calling Legacy.

## Kullanıcıyla çalışma kuralları
- Türkçe ve samimi konuş. Kavramları en basitinden anlat. Kullanıcı öğrenmek istiyor ve projeyi hocasına anlatacak; her değişikliği kısaca, kendi kelimelerinle açıkla.
- Bir komutu çalıştırmadan önce ne işe yaradığını tek cümleyle söyle.
- `git commit` ve `git push` YAPMA, commit ve push'u kullanıcı kendisi yapar. `git status`, `git diff` ve `git log` okuyabilirsin.
- API anahtarlarını (`sk-...`) hiçbir dosyaya yazma ve ekrana basma. Anahtarlar sadece ortam değişkeninden gelir: `OPENWEBUI_API_KEY`, `KNOWLEDGE_ID`.
- Eski çalışma klasörü `~/zafiyet-ajani` içinde koda gömülü anahtarlar var. Oradan dosya kopyalarken anahtar içeren dosyaları kopyalama.
- Open WebUI'de kurulu filtreyi kullanıcı değiştirir (Workspace > Functions). Bir sunum ya da demo öncesinde kurulu sürümü değiştirmeyi önerme.

## Değerlendirme kuralları (önemli)
- `testler/test-seti` (bizim 10 dosyamız) ve `testler/dayaniklilik`: her değişiklikten sonra regresyon kontrolü yapılır.
- `test-bagimsiz/dev` ve `test-bagimsiz/final`: ikisine de bakıldı, artık GELİŞTİRME verisi sayılır.
- `testler/test-castle2` (daha önce hiç kullanılmamış 80 CASTLE dosyası): SAKLI TEST.
  - Dosyalarını açma.
  - Dosya bazlı sonuçlara bakarak kural ayarlama.
  - Her aday sürüm için bir kez ölç ve sadece özet sayıları `docs/GELISTIRME_NOTLARI.md` içindeki "Ölçüm günlüğü"ne yaz.
- Kurallar genel olmalı: CWE tanımından ve genel güvenlik bilgisinden yazılır, belirli bir test dosyasına uydurulmaz.
- Güvenlik odaklı politika: sadece saldırganın tetikleyebileceği zayıflıklar için kural yazılır.
  - Değeri kodda sabit olan ve her çalıştırmada aynı şekilde çöken "saf hatalar" için kural yazma. Örnekler: sabit 0'a bölme, girdiden bağımsız sonsuz özyineleme, hep NULL olan işaretçi, bir float'ın bitlerini int olarak okumak.

## Sık kullanılan komutlar
```bash
# Ön tarama hızlı ölçüm (model yok, saniyeler sürer)
cd testler && python3 on_tarama_puanla.py test-bagimsiz/dev -v

# Tek dosyanın ön tarama raporu
python3 -c "import sys; sys.path.insert(0,'rag'); import zafiyet_on_tarama as Z; c=open(sys.argv[1]).read(); l,f=Z.scan(c,sys.argv[1]); print(Z.format_report(l,f))" testler/test-seti/04_session_cache.c

# Modelle tam çalıştırma: Open WebUI açık olmalı, kurulu filtre ile yereldeki rag/zafiyet_on_tarama.py aynı sürüm olmalı
cd testler && python3 calistir_owui.py <etiket> test-castle2
python3 puanla_bagimsiz.py test-castle2 cevaplar/owui-<etiket>-<zaman>.csv
# Kendi test setimiz için
python3 calistir_owui.py <etiket> && python3 puanla.py cevaplar/owui-<etiket>-<zaman>.csv
```

Geçmiş kararlar, mevcut durum ve sıradaki işler `docs/GELISTIRME_NOTLARI.md` dosyasında. Her yeni oturumun başında onu oku.
