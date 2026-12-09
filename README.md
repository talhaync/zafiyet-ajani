# Zafiyet Denetçisi

**İnternetsiz, sadece CPU ile çalışan, küçük bir açık modelle kaynak koddaki güvenlik açıklarını bulan sistem.**
Ollama + Open WebUI üzerinde, RAG (bilgi tabanı araması) ve kural tabanlı bir ön tarama/cevap kontrolü filtresiyle çalışır.

| | |
|---|---|
| **Grup No** | 14 |
| **Üyeler** | Talha Yüncü, Orkun Ocak |
| **Kurum** | Gazi Üniversitesi, Mühendislik Fakültesi, Bilgisayar Mühendisliği |
| **Ders** | Secure Coding |
| **Tarih** | Aralık 2026 |
| **Lisans** | [MIT](LICENSE) |

## Teslim

- **[`rag.zip`](rag.zip)**: bilgi tabanı (25 dosya), sistem promptu, Open WebUI filtre fonksiyonu, örnek dosyalar ve kurulum rehberi.
- **[`rag/HOW_TO_IMPLEMENT.md`](rag/HOW_TO_IMPLEMENT.md)**: RAG'ın Ollama + Open WebUI'ye Ubuntu ya da Windows WSL üzerinde nasıl gömüleceğini adım adım ve örnek çalıştırmalarla anlatan rehber. `rag/` klasörü, `rag.zip`'in açılmış halidir.

## Nasıl çalışır?

```mermaid
flowchart LR
    A[Kod] --> B[Ön tarama<br/>filtre giriş]
    B --> C[Bilgi tabanı<br/>araması RAG]
    C --> D[qwen3.5:4b]
    D --> E[Cevap kontrolü<br/>filtre çıkış]
    E --> F[LINE / CWE /<br/>REASON / FIX]
```

1. **Ön tarama:** Kod satırları numaralanır. Tehlikeli kalıplar aranır (komut çalıştırma, SQL birleştirme, `strcpy`, `free` sonrası kullanım...). Şüpheli satırdaki değerin nereden geldiği izlenir: sabit mi, kullanıcıdan mı geliyor, temizlenmiş mi?
2. **RAG:** Kod, `nomic-embed-text` ile vektöre çevrilir. 25 açık ailesi dosyasından en ilgili 4 parça modele verilir. Parçalar tanımı, açıklı ve düzeltilmiş örnekleri ve "açık sayılmadığı durumları" içerir.
3. **Model:** `qwen3.5:4b`, sıcaklık 0 ile çalışır ve her açık için satır, CWE, gerekçe ve düzeltme yazar.
4. **Cevap kontrolü:** Değerinin korunduğu kanıtlanan satırlar için yazılan raporlar silinir, kaymış satırlar düzeltilir, modelin kaçırdığı kesin bulgular eklenir.

Ön tarama C, C++, Python, Java, PHP ve JavaScript/TypeScript'i tanır. Diğer dillerde (Go, C# vb.) model yine çalışır.

## Hızlı başlangıç

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen3.5:4b && ollama pull nomic-embed-text
docker run -d --network=host -v open-webui:/app/backend/data \
  -e OLLAMA_BASE_URL=http://127.0.0.1:11434 --name open-webui --restart always \
  ghcr.io/open-webui/open-webui:main
```

Sonra http://localhost:8080 adresinde bilgi tabanını yükleyin, filtreyi ekleyin ve modeli oluşturun. Ayarların hepsi [rehberde](rag/HOW_TO_IMPLEMENT.md) anlatılıyor.

## Sonuçlar

Ölçümler sadece CPU ile, Open WebUI üzerinden sohbetle aynı yoldan yapıldı.

**Kendi test setimiz** (`testler/test-seti`): 6 dilde 10 dosya. 9 dosyada toplam 10 açık var, biri temiz.

| Doğru satır + CWE | Yanlış alarm | Temiz dosya temiz bulundu | Dosya başına süre (CPU) |
|---|---|---|---|
| **10/10** | **0** | 1/1 | 83–127 sn |

**Bağımsız test setleri.** Geliştirme sırasında hiç bakılmayan, bir kez ölçülen setler:

| Set | Dosya | Açığı bulma (TPR) | Yanlış alarm (FPR) | Skor (TPR − FPR) |
|---|---|---|---|---|
| [CASTLE](https://github.com/CASTLE-Benchmark) (C) | 20 | %41,7 | %25,0 | 16,7 |
| [OWASP Benchmark](https://owasp.org/www-project-benchmark/) Java | 22 | %81,8 | %27,3 | 54,5 |
| OWASP Benchmark Python | 14 | %71,4 | %42,9 | 28,6 |
| [SARD PHP test suite](https://github.com/stivalet/PHP-Vulnerability-test-suite) | 36 | %77,8 | %11,1 | 66,7 |

**Karşılaştırma için:** CASTLE makalesinde ([arXiv:2503.09433](https://arxiv.org/abs/2503.09433)), aynı veri setinin 250 C testi üzerinde ESBMC açıkların %35'ini, CodeQL %29'unu, Semgrep %23'ünü buluyor. Bizim CASTLE örneğimiz küçük (20 dosya), sonuçlar bu yüzden kabaca kıyaslanmalı.

**Neden iki ayrı set?** Kural ve ayarları geliştirirken her veri setinin yarısına (geliştirme seti) baktık, diğer yarısını (final seti) sona kadar kapalı tuttuk. Geliştirme setlerinde skor 92,8'e (C/Java/Python) ve 66,7'ye (PHP) çıktı. Final setlerinde ise C/Java/Python toplamı 32,6, PHP 66,7 oldu. Aradaki fark, geliştirme setine fazla uyduğumuz yerleri gösteriyor:
- Genel kurallarla çözülen enjeksiyon türleri (PHP, Java) genelleşti.
- Her dosyası farklı bir hata türü olan CASTLE genelleşmedi.

Uzun dosya, dosya yükleme, Türkçe metinle gönderilen kod ve Go/C#/C++ gibi durumlar için 26 vakalık bir dayanıklılık testi `testler/dayaniklilik/` klasöründe.

Ölçümler sistemin v6.1 sürümüyle yapıldı. Teslim edilen v6.2'de modele giden mesaj aynı; sadece cevap temizliği (biçim düzeltme, uydurma bulguları eleme) eklendi.

## Depo yapısı

```
├── README.md
├── LICENSE                     MIT
├── rag.zip                     teslim dosyası (rag/ klasörünün sıkıştırılmış hali)
├── rag/
│   ├── HOW_TO_IMPLEMENT.md     kurulum ve kullanım rehberi (Ubuntu + WSL)
│   ├── system_prompt.txt       modelin sistem promptu
│   ├── zafiyet_on_tarama.py    Open WebUI filtre fonksiyonu (ön tarama + cevap kontrolü)
│   ├── bilgi-tabani/           RAG bilgi tabanı: 25 Markdown dosyası
│   └── ornekler/               örnek çalıştırma dosyaları + embedding_demo.py
└── testler/
    ├── test-seti/              kendi test setimiz (10 dosya)
    ├── cevap_anahtari.csv      test setinin cevap anahtarı
    ├── calistir_owui.py        test dosyalarını Open WebUI üzerinden çalıştırır
    ├── puanla.py               sonuçları cevap anahtarıyla puanlar
    ├── arama_testi.py          bilgi tabanı aramasını (RAG) tek başına test eder
    └── dayaniklilik/           dayanıklılık testi (26 vaka)
```

Test betikleri API anahtarını ortam değişkeninden okur: `export OPENWEBUI_API_KEY=sk-...`

## Sınırlamalar

- **İş mantığı hataları:** Eksik yetki kontrolü, toplu atama (mass assignment) gibi "kodda olmayan şeyi" fark etmeyi gerektiren hatalar çoğunlukla bulunamıyor.
- **Fazladan bulgu:** Küçük model zaman zaman gerçek açığın yanına fazladan bulgu ekleyebiliyor. Cevap kontrolü bunların bir kısmını eliyor.
- **Çok uzun dosyalar:** 800 satırdan uzun dosyalarda yalnızca ön taramanın işaret ettiği bölümler modele gönderiliyor. Ön taramanın tanımadığı bir açık bu durumda gözden kaçabilir.
  Ayrıca sadece CPU ile çalışırken bu boyuttaki dosyalarda Ollama "prompt is longer than the context length" hatası verebiliyor (aynı dosya GPU'da çalıştı); sebebi Ollama tarafında ve kesin olarak bulunamadı. 800 satıra kadar dosyalarda bu sorun görülmedi; daha uzun dosyalar parçalara bölünerek gönderilebilir.
- **Süre:** CPU'da dosya başına 1,5–2 dakika, 800 satırlık bir dosyada 7–8 dakika.

## Yapay zekâ kullanımı

Bu projenin kodu, bir yapay zekâ asistanı (Claude) ile birlikte yazıldı. Mimari kararları, test düzenini ve ölçümleri grup olarak yönettik.

## Lisans

[MIT](LICENSE)
