# Gece raporu: v0.6.4 (30 Aralık 2026)

## 1. Kısa özet

- "Sıradaki işler"deki **b, c ve d maddeleri bitti**. Filtrenin yeni sürümü **0.6.4**.
- Her kural için `testler/kurallar/` altında bir açıklı dosya (`_a`) ve bir korunmuş ikiz (`_b`) var. Toplam 24 çift, cevap anahtarı `cevap_anahtari.csv`.
- Kendi test setimizin ve dayanıklılık dosyalarının ön tarama raporları v0.6.3 ile **birebir aynı**. Bozulan bir şey yok.
- **Yeni kurallar modelle henüz ölçülmedi.** Aşağıdaki sonuçların hepsi sadece ön tarama sonucu. Gerçek sonuç 6. bölümdeki adımlarla çıkacak.
- Commit ve push yapmadım. `test-castle2`'ye, Open WebUI'ye ve `~/zafiyet-ajani` klasörüne dokunmadım (son klasörden sadece okudum).

Değişen dosyalar:

| Dosya | Ne değişti |
|---|---|
| `rag/zafiyet_on_tarama.py` | yeni kurallar, sürüm 0.6.4 |
| `testler/on_tarama_puanla.py` | tek satır: güvenlik ağının yeni "sadece kesinse ekle" listesini tanıyor |
| `testler/kurallar/` | 48 ikiz dosya + `sakli/` içinde 12 dosya, iki cevap anahtarı |
| `docs/` | bu rapor ve geliştirme notları |

## 2. Önce iki kavram

**Değer takibi:** Filtre, bir değişkenin değerinin nereden geldiğini kod boyunca izler. Dışarıdan gelen bir değer, kontrol edilmeden tehlikeli bir yere (komut, SQL, HTML...) ulaşırsa satır işaretlenir. Bu sürümde izleme üç yönden gelişti:
- Değerin **kimden** geldiğini hatırlıyor: kullanıcı, dil modeli, ajan aracı ya da dosya.
- Bir fonksiyondan diğerine geçen değeri de izliyor.
- `if x not in IZINLI: return` gibi "uygun değilse çık" kontrollerini anlıyor.

**"Kontrol et" ve "kesin":** Her bulgu modele "bu satırı kontrol et" diye gider. Bazıları ayrıca "kesin" işaretlidir. Model kesin bir bulguyu atlarsa, cevap kontrolü (outlet) onu kendisi ekler. Emin olamadığım kurallarda son kararı modele bıraktım.

## 3. Kurallar nasıl çalışıyor?

### b) Yapay zekâ açıkları (Python)

**b1. Modelin cevabına güvenmek (CWE-94, 78, 89, 79)**
Dil modelinin cevabı da dışarıdan gelen veridir. Saldırgan, modelin okuduğu metne gizli bir talimat koyup (prompt injection) cevabı yönlendirebilir.
```python
cevap = ollama.chat(...)["message"]["content"]
subprocess.run(cevap, shell=True)            # işaretlenir: CWE-78, kesin
if cevap not in IZINLI: sys.exit()           # bu kontrol varsa işaretlenmez
```
Aynı mantık `eval`/`exec` (94), `execute(sql)` (89) ve HTML sayfası (79) için de geçerli. OpenAI, Anthropic, Gemini, Ollama, LangChain ve doğrudan HTTP çağrıları tanınıyor.

**b2. Güvensiz model yükleme (CWE-502 ve 494)**
Model dosyaları çoğu zaman pickle biçimindedir ve pickle açılırken kod çalıştırabilir.
```python
torch.load(sys.argv[1])                      # işaretlenir: dosya dışarıdan geliyor
torch.load(yol, weights_only=True)           # işaretlenmez: sadece sayılar okunur
from_pretrained("x/y", trust_remote_code=True)   # işaretlenir: indirilen kodu çalıştırır (CWE-494)
```
Programın kendi sabit dosyası (`torch.load("model.pt")`) işaretlenmez, çünkü saldırgan onu seçemez. Yeni PyTorch sürümlerinde (2.6 ve sonrası) `weights_only=True` varsayılan oldu. Hangi sürümün kurulu olduğunu koddan göremediğimiz için kural yine de uyarır.

**b3. Ajana fazla yetki vermek (CWE-78 ve 862)**
`@tool` ile işaretli bir fonksiyonun parametresini dil modeli seçer. Bu parametre izin listesi ya da insan onayı olmadan komut çalıştırıyor veya dosya siliyorsa "kontrol et" denir.
```python
@tool
def sil(yol): os.remove(yol)                 # işaretlenir: CWE-862
```

**b4. Kullanıcı metnini sistem mesajına yapıştırmak (CWE-1427)**
```python
{"role": "system", "content": f"Kurallar... Soru: {soru}"}                 # işaretlenir
{"role": "system", "content": "Kurallar..."}, {"role": "user", "content": soru}   # doğrusu
```

### c) Erişim kontrolü tutarlılığı (CWE-306 ve 862)

Aynı dosyadaki rotalar birbiriyle karşılaştırılır. Biri giriş istiyor ama silme, güncelleme ya da yönetici işi yapan bir diğeri istemiyorsa, o rota işaretlenir.
```python
@app.post("/urun")   @login_required  ...    # korumalı
@app.delete("/urun")                  ...    # işaretlenir: CWE-306
```
- Flask, FastAPI, Django, Express ve Spring'de çalışır.
- Rol eksikliği de yakalanır: diğer yönetici rotası `@admin_required` isterken biri sadece `@login_required` kullanıyorsa CWE-862.
- Şu durumlarda **susar**: fonksiyon kendi içinde kontrol yapıyorsa, kontrol bütün uygulamaya uygulanıyorsa, rota zaten herkese açıksa (login, kayıt...) ya da korumasız rotalar çoğunluktaysa. Son durumda kontrol büyük ihtimalle başka dosyadadır.
- Kontrol başka dosyada olabileceği için bu bulgular hiçbir zaman "kesin" değildir. Kararı model verir.

### d) Küçük eklemeler

| Kural | Örnek (işaretlenen) | Doğrusu |
|---|---|---|
| HTTP başlığına satır sonu sokma, CWE-113 | `response.setHeader("X", request.getParameter("x"))` | `\r` ve `\n` silinir |
| Log'a sahte satır yazdırma, CWE-117 | `logging.info("kupon: %s", kupon)` | `%r` ya da satır sonlarını silmek |
| İmzayı `==` ile karşılaştırma, CWE-208 | `if imza != beklenen` | `hmac.compare_digest(...)` |
| CORS'ta herkese açık + çerezli, CWE-942 | `allow_origins=["*"], allow_credentials=True` | belirli adresler |
| Java'da zip slip, CWE-22 | `new File(klasor, entry.getName())` | son yolun klasör içinde kaldığını kontrol etmek |

- **CWE-113** sadece Python `http.server` ve Java servlet'te aranır. Flask, Django, Node ve PHP satır sonu içeren başlığı zaten reddediyor; orada uyarmak yanlış alarm olurdu.
- **CWE-208** neden açık? `==` ilk farklı harfte durur. Saldırgan cevap süresini ölçerek imzayı harf harf tahmin edebilir.

## 4. Test sonuçları

| Kontrol | Sonuç |
|---|---|
| `testler/test-seti` (10 dosya), v0.6.3 ile rapor farkı | 0 |
| `testler/dayaniklilik` (26 mesaj + 4 dosya), rapor farkı | 0 |
| Eski geliştirme dosyaları (C, Java, Python, PHP, JS: 209 dosya), rapor farkı | 0 |
| Modelin eskiden verdiği 493 kayıtlı ham cevap, eski ve yeni cevap kontrolünden geçirildi | 0 fark |
| 3192 gerçek dosyada çökme denemesi (Python kütüphaneleri, Juice Shop, OWASP Benchmark) | 0 hata |
| `testler/kurallar` (24 açıklı, 24 korunmuş), sadece ön tarama | 24/24 bulundu, 0 yanlış alarm |
| `testler/kurallar`, sadece güvenlik ağı (model hiçbir şey bulmasa bile eklenecekler) | 13/24, 0 yanlış alarm |
| `testler/kurallar/sakli` (6 açıklı, 6 korunmuş), sadece ön tarama | 6/6 bulundu, 0 yanlış alarm |

**Bu %100'lere fazla güvenme.** İkizleri de kuralları da ben yazdım. Saklı ikizleri kurallardan önce yazdım ve kural ayarlamak için kullanmadım (b maddesi bitince bir kez, en son sürümde bir kez daha ölçtüm; sonuç aynı). Ama onlar da benim elimden çıktı. Bu sonuçlar "kural tasarlandığı gibi çalışıyor" demek, "gerçek kodda %100 bulur" demek değil. Hocaya böyle anlatmanı öneririm.

`kurallar` tablosunda bir "TN*" görürsün: `c1_flask_b.py`'de eski CSRF kuralı uyarı veriyor. Yeni kurallarla ilgisi yok.

## 5. Bitmeyenler ve bilinen eksikler

**Yapmadıklarım**
- Modelle ölçüm (a maddesi) sende.
- Yapay zekâ kuralları sadece Python'da. JavaScript ve Java'da yok.
- Bilgi tabanına CWE-1427, 494, 113, 117, 208 ve 942 için yeni metin eklemedim. Model bu türlerde sadece ön taramanın ipucuna dayanıyor. Modelle ölçümde zayıf çıkarsa ilk denenecek şey bu.
- `rag.zip`, README ve HOW_TO_IMPLEMENT eski sürümde kaldı. Notlardaki plana göre onlar sürüm kabul edilince güncellenecek.

**Yeni kuralların sınırları**
- Python dosyasında yazım hatası varsa yeni Python kuralları o dosyada çalışmaz, eskiler çalışır.
- Django sınıf görünümleri, Flask `MethodView`, NestJS ve PHP rotaları erişim kontrolü kuralında yok.

**Eski kurallarda fark ettiğim, dokunmadığım kusurlar**
- İçinde "delete" gibi bir kelime geçen sıradan bir f-string SQL sorgusu sanılabiliyor.
- `requests.post(SABIT_ADRES, ...)` adres sabit olsa da SSRF diye işaretlenebiliyor.
- `async def` fonksiyonlarının içi eski kurallarda takip edilmiyor (yeni kurallarda ediliyor).
- `createHmac(...).update(req.body)` "mass assignment" sanılıyor.

## 6. Sabah yapacakların

Sıra önemli: önce şu an kurulu olan v0.6.2 ölçülür, sonra v0.6.4 kurulur. **Yakında sunum ya da demo varsa kurulu sürümü ondan sonra değiştir.**

Süre: CPU'da dosya başına 1,5–2 dakika. Yani her sürüm için `test-castle2` 2–3 saat, kendi setimiz 15–20 dakika.

### Adım 0: İstersen önce işi kaydet
Yeni dosyalar henüz commit edilmedi. Değişikliklere bakmak için:
```bash
cd ~/github/zafiyet-ajani
git status        # hangi dosyalar değişti
git diff --stat   # ne kadar değişti
```

### Adım 1: API anahtarını tanıt
Anahtarı ekrana ve komut geçmişine yazmadan ortam değişkenine koyar. Yapıştırıp Enter'a bas. Aynı terminalde kal.
```bash
read -rs OPENWEBUI_API_KEY && export OPENWEBUI_API_KEY
```

### Adım 2: v0.6.2 için ayrı bir klasör aç
`calistir_owui.py` cevap kontrolünü **yerel** filtre dosyasıyla yapar. Bu yüzden v0.6.2 ölçülürken yereldeki dosya da v0.6.2 olmalı. `main` dalının bir kopyasını ayrı klasöre çıkarıyoruz; böylece v0.6.4 dosyanın üzerine yazılmaz.
```bash
mkdir -p ~/zafiyet-v062
git archive main | tar -x -C ~/zafiyet-v062
grep -m1 version: ~/zafiyet-v062/rag/zafiyet_on_tarama.py     # 0.6.2 yazmalı
```

### Adım 3: v0.6.2'yi ölç
1. Open WebUI'de fonksiyonlar sayfasını aç (Workspace ya da Admin Panel > Functions) ve **Zafiyet On Tarama**'ya gir. Baştaki satırda `version: 0.6.2` yazmalı. Yazmıyorsa `~/zafiyet-v062/rag/zafiyet_on_tarama.py` içeriğini yapıştırıp kaydet.
2. Çalıştır. `cut` kısmı ekranda sadece dosya adını ve süreyi gösterir; saklı testin dosya bazlı cevaplarını görmemiş olursun.
```bash
cd ~/zafiyet-v062/testler
python3 -u calistir_owui.py v062
python3 -u calistir_owui.py v062-castle2 ~/github/zafiyet-ajani/testler/test-castle2 | cut -c1-36
```

### Adım 4: v0.6.4'ü Open WebUI'ye kur
1. Aynı fonksiyonu aç, içindeki kodun **hepsini** sil.
2. `~/github/zafiyet-ajani/rag/zafiyet_on_tarama.py` dosyasının tamamını yapıştır, **Save**'e bas.
   Windows panosuna kopyalamak için WSL'de: `clip.exe < ~/github/zafiyet-ajani/rag/zafiyet_on_tarama.py`.
   Dosyada birkaç Türkçe harf var; yapıştırınca bozuk görünürse dosyayı VS Code'da açıp oradan kopyala.
3. Baştaki satırda `version: 0.6.4` yazdığını ve fonksiyonun anahtarının **açık** olduğunu kontrol et.
4. Hızlı deneme: sohbete `testler/kurallar/b1_kabuk_a.py` içeriğini yapıştır. Cevapta `LINE: 18` ve `CWE-78` görmelisin.

### Adım 5: v0.6.4'ü ölç
```bash
cd ~/github/zafiyet-ajani/testler
python3 -u calistir_owui.py v064
python3 -u calistir_owui.py v064-castle2 test-castle2 | cut -c1-36
```

### Adım 6: Karşılaştır
Kendi setimiz: iki sürümün tablosu alt alta çıkar. v0.6.4'te beklenen, eskisi gibi 10/10 ve 0 yanlış alarm.
```bash
python3 puanla.py ~/zafiyet-v062/testler/cevaplar/owui-v062-2*.csv cevaplar/owui-v064-2*.csv
```
Saklı test: `sed` kısmı dosya listesini gizler, **sadece özet tabloyu** gösterir.
```bash
for f in ~/zafiyet-v062/testler/cevaplar/owui-v062-castle2-*.csv cevaplar/owui-v064-castle2-*.csv; do
  python3 puanla_bagimsiz.py test-castle2 "$f" | sed '/^TP = /,$d'
done
```
`TOTAL` satırındaki TPR, FPR ve Score değerlerini `docs/GELISTIRME_NOTLARI.md` içindeki ölçüm günlüğüne yaz.

**Sonucu okurken:** `test-castle2` sadece C dosyalarından oluşuyor ve bu gece C kurallarına dokunmadım. Yani oradaki fark, bu gecenin değil **v0.6.3'teki C çalışmasının** etkisini gösterir.

### Adım 7 (isteğe bağlı): Bu gecenin kurallarını modelle ölç
48 dosya, CPU'da yaklaşık 1–1,5 saat. Bu gecenin kurallarını modelle ölçen tek adım bu. Saklı set değil, dosya bazlı sonuçlara bakabilirsin.
```bash
python3 -u calistir_owui.py v064-kurallar kurallar
python3 puanla_bagimsiz.py kurallar cevaplar/owui-v064-kurallar-*.csv
```

### Sorun çıkarsa geri dönüş
Open WebUI'deki fonksiyona `~/zafiyet-v062/rag/zafiyet_on_tarama.py` içeriğini yapıştırıp kaydet. Sistem v0.6.2'ye döner.

## 7. Gece aldığım kararlar

1. **Eski kuralların davranışını değiştirmedim.** Gelişmiş değer takibi sadece yeni kurallarda ve yapay zekâ kütüphanesi kullanan Python dosyalarında açık.
2. **Kesin olmayan bulguları güvenlik ağı eklemiyor.** Ajan araçları, sistem mesajı, erişim kontrolü ve log kuralında son karar modelin.
3. **Erişim kontrolünü Juice Shop'ta deneyince 8–9 yanlış alarm gördüm.** Üç genel düzeltmeyle hepsi gitti: `denyAll()` de bir korumadır; adında "user" geçen ara katmanda susulur; korumasız rotalar çoğunluktaysa susulur.
4. **Komut satırından gelen değerin log'a yazılması işaretlenmiyor.** Programı çalıştıran kişi kendi log'unu bozar, ortada saldırgan yok.
5. **Cevap kontrolüne yeni bir CWE ailesi eklendi:** {284, 285, 306, 862}. Model aynı satırda yakın akraba bir numara yazarsa ön taramanın numarası kullanılır.
