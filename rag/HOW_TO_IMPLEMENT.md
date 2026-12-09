# Zafiyet Denetçisi: RAG'ı Ollama + Open WebUI'ye Gömme Rehberi (Ubuntu ve WSL)

Bu rehber, `rag.zip` içindeki bilgi tabanını ve yardımcı dosyaları kullanarak kaynak koddaki
güvenlik açıklarını **internetsiz ve sadece CPU ile** bulan sistemi sıfırdan kurmayı anlatır.
Her adımın sonunda, adımın doğru çalıştığını gösteren bir örnek çalıştırma vardır.

**İçindekiler**

1. [Sistem nasıl çalışır?](#1-sistem-nasıl-çalışır)
2. [rag.zip içeriği](#2-ragzip-içeriği)
3. [Gereksinimler](#3-gereksinimler)
4. [Kurulum A: Ubuntu](#4-kurulum-a-ubuntu)
5. [Kurulum B: Windows + WSL](#5-kurulum-b-windows--wsl)
6. [RAG'ı gömmek: embedding ve bilgi tabanı](#6-ragı-gömmek-embedding-ve-bilgi-tabanı)
7. [Ön tarama fonksiyonunu eklemek](#7-ön-tarama-fonksiyonunu-eklemek)
8. [Modeli oluşturmak](#8-modeli-oluşturmak)
9. [Örnek çalıştırmalar](#9-örnek-çalıştırmalar)
10. [İnternetsiz çalışma](#10-internetsiz-çalışma)
11. [Sorun giderme](#11-sorun-giderme)

---

## 1. Sistem nasıl çalışır?

```mermaid
flowchart TD
    A["Kullanıcının kodu<br/>(yapıştırma ya da dosya yükleme)"] --> B["Filtre giriş: ön tarama<br/>satır numarası + şüpheli satırlar"]
    B --> C["Bilgi tabanı araması (RAG)<br/>25 dosyadan en ilgili 4 parça"]
    C --> D["Model: qwen3.5:4b<br/>sistem promptu ile karar"]
    D --> E["Filtre çıkış: cevap kontrolü<br/>yanlışı sil, eksiği ekle"]
    E --> F["Cevap<br/>LINE / CWE / REASON / FIX"]
```

1. **Ön tarama (filtre, giriş):** Kodun satırları numaralanır. Bilinen tehlikeli kalıplar aranır:
   komut çalıştırma, SQL birleştirme, `strcpy`, `free` sonrası kullanım gibi. Şüpheli satırlarda
   kullanılan değerin nereden geldiği izlenir: sabit mi, kullanıcıdan mı geliyor, temizlenmiş mi?
   Sonuç kısa bir rapor olarak modele eklenir.
2. **Bilgi tabanı araması (RAG):** Kod ve rapor bir vektöre (embedding) çevrilir ve bilgi
   tabanındaki 25 açık ailesi dosyasının parçalarıyla karşılaştırılır. En benzer 4 parça modele
   verilir. Böylece 4 milyar parametrelik küçük model, açığın tanımını, "açık sayılmadığı
   durumları" ve örnekleri o an önünde görür.
3. **Model (qwen3.5:4b):** Kodu, raporu ve bilgi tabanı parçalarını değerlendirir. Her gerçek açık
   için satır, CWE numarası, gerekçe ve düzeltme önerisi yazar.
4. **Cevap kontrolü (filtre, çıkış):** Modelin cevabı ön taramayla karşılaştırılır:
   - Değerinin korunduğu kanıtlanan satırlar için yazılan raporlar silinir.
   - Birkaç satır kaymış raporlar doğru satıra taşınır.
   - Modelin kaçırdığı kesin bulgular eklenir.
   - Cevap düzgün bloklara çevrilir.

Sadece Ollama ve Open WebUI kullanılır. Ayrı bir sunucu, veritabanı ya da ücretli bir servis yoktur.

---

## 2. rag.zip içeriği

```
rag/
├── HOW_TO_IMPLEMENT.md        bu rehber
├── system_prompt.txt          modelin sistem promptu
├── zafiyet_on_tarama.py       Open WebUI filtre fonksiyonu (ön tarama + cevap kontrolü)
├── bilgi-tabani/              bilgi tabanı: 25 Markdown dosyası (RAG'a yüklenecek olan)
│   ├── CWE-134-format-string.md
│   ├── FAMILY-access-control.md
│   ├── ...
│   └── FAMILY-xss.md
└── ornekler/                  örnek çalıştırmalar için dosyalar
    ├── 01_selamla.c           C: tampon taşması (strcpy)
    ├── 06_library_search.py   Python: SQL injection
    ├── 07_docs_viewer.php     PHP: path traversal
    ├── 10_order_lookup.py     temiz kod (açık yok)
    └── embedding_demo.py      embedding'in ne olduğunu gösteren 30 satırlık betik
```

---

## 3. Gereksinimler

| | |
|---|---|
| İşletim sistemi | Ubuntu 22.04 / 24.04 ya da Windows 10/11 + WSL2 (Ubuntu) |
| Yazılım | Ollama, Docker, Open WebUI (Docker imajı) |
| Disk | Yaklaşık 10 GB: modeller 4 GB, Open WebUI imajı 4–5 GB |
| Bellek | Model, 16384 bağlam uzunluğuyla yaklaşık 3,7 GB kullanır. 8 GB RAM yeter, 16 GB ile rahat çalışır. |
| İşlemci | GPU gerekmez. CPU'da tipik bir dosya (20–150 satır) 1,5–2 dakika, 800 satırlık bir dosya 7–8 dakika sürer. |
| İnternet | Sadece kurulumda, programları ve modelleri indirirken gerekir. Sonrasında sistem tamamen çevrimdışı çalışır. |

---

## 4. Kurulum A: Ubuntu

### 4.1 Ollama

```bash
curl -fsSL https://ollama.com/install.sh | sh
curl http://localhost:11434
```

İkinci komut `Ollama is running` yazmalıdır. Ollama bir sistem servisi olarak kurulur ve
bilgisayar açıldığında kendiliğinden başlar.

### 4.2 Modeller

```bash
ollama pull qwen3.5:4b          # dil modeli (yaklaşık 3–4 GB)
ollama pull nomic-embed-text    # embedding modeli (yaklaşık 270 MB)
ollama list
```

`ollama list` çıktısında iki model de görünmelidir.

**Örnek çalıştırma: embedding modelini doğrudan deneyin.**

```bash
curl http://localhost:11434/api/embed -d '{"model": "nomic-embed-text", "input": "strcpy ile tampon taşması"}'
```

Çıktı, `"embeddings": [[ ... ]]` alanında 768 sayıdan oluşan bir liste içerir. RAG'ın temeli
budur: her metin, anlamını temsil eden bir sayı vektörüne çevrilir. Anlamca benzer metinlerin
vektörleri de birbirine yakın olur.

### 4.3 Docker ve Open WebUI

```bash
sudo apt update && sudo apt install -y docker.io
sudo usermod -aG docker $USER        # sonra oturumu kapatıp açın ya da: newgrp docker

docker run -d --network=host \
  -v open-webui:/app/backend/data \
  -e OLLAMA_BASE_URL=http://127.0.0.1:11434 \
  --name open-webui --restart always \
  ghcr.io/open-webui/open-webui:main
```

- `--network=host` sayesinde Open WebUI konteyneri, bilgisayarda çalışan Ollama'ya
  `127.0.0.1:11434` üzerinden ulaşır.
- Arayüz **http://localhost:8080** adresinde açılır. İlk açılış 1–2 dakika sürebilir;
  durumu `docker logs -f open-webui` ile izleyebilirsiniz.
- İlk girişte bir yönetici (admin) hesabı oluşturun. Bilgiler sadece bu bilgisayarda saklanır.

---

## 5. Kurulum B: Windows + WSL

WSL'de Ubuntu, Windows'un içinde tam bir Linux gibi çalışır. Kurulumun büyük kısmı Bölüm 4'ün aynısıdır.

**1. Ubuntu'yu kurun.** PowerShell'i yönetici olarak açın:

```powershell
wsl --install -d Ubuntu-24.04
```

Bilgisayarı yeniden başlatın. Açılan Ubuntu penceresinde bir kullanıcı adı ve şifre belirleyin.

**2. systemd'nin açık olduğunu kontrol edin.** Ollama ve Docker'ın servis olarak çalışması için gerekir.
`wsl --install` ile kurulan güncel Ubuntu'da varsayılan olarak açıktır. Ubuntu terminalinde:

```bash
systemctl is-system-running
```

`running` ya da `degraded` yazıyorsa her şey yolunda. Hata verirse `/etc/wsl.conf` dosyasına şunu ekleyin:

```bash
sudo nano /etc/wsl.conf
```

```ini
[boot]
systemd=true
```

Sonra PowerShell'de `wsl --shutdown` çalıştırın ve Ubuntu'yu yeniden açın.

**3. Bölüm 4'teki adımları Ubuntu terminalinde aynen uygulayın:** Ollama, modeller, Docker ve Open WebUI.
Docker'ı WSL içindeki Ubuntu'ya `apt` ile kurun; bu durumda `--network=host` komutu olduğu gibi çalışır.

**4. Arayüzü Windows'ta açın.** Windows'taki tarayıcıda **http://localhost:8080** adresine gidin.
WSL, `localhost` adresini Windows'a otomatik olarak yönlendirir.

**WSL notları:**
- **Bellek:** WSL varsayılan olarak bilgisayarın belleğinin yarısını kullanır. 16 GB'lık bir bilgisayarda
  bu 8 GB eder ve yeterlidir. Daha fazlası gerekirse Windows'ta `%UserProfile%\.wslconfig` dosyasına
  `[wsl2]` ve altına `memory=10GB` yazıp `wsl --shutdown` çalıştırın.
- **Docker Desktop kullanıyorsanız:** Docker Desktop → Settings → Resources → WSL Integration'da
  Ubuntu'yu açın. `--network=host` çalışmazsa Open WebUI'yi şu komutla başlatın; bu durumda
  arayüz **http://localhost:3000** adresindedir:

  ```bash
  docker run -d -p 3000:8080 --add-host=host.docker.internal:host-gateway \
    -v open-webui:/app/backend/data \
    -e OLLAMA_BASE_URL=http://host.docker.internal:11434 \
    --name open-webui --restart always ghcr.io/open-webui/open-webui:main
  ```

  Konteynerin Ollama'ya ulaşabilmesi için Ollama'nın bütün adreslerde dinlemesi gerekebilir:

  ```bash
  sudo systemctl edit ollama
  ```

  Açılan dosyaya şunu ekleyin, sonra `sudo systemctl restart ollama` çalıştırın:

  ```ini
  [Service]
  Environment="OLLAMA_HOST=0.0.0.0:11434"
  ```

---

## 6. RAG'ı gömmek: embedding ve bilgi tabanı

### 6.1 Ne yapıyoruz?

RAG (Retrieval-Augmented Generation), modele cevap vermeden önce ilgili bilgiyi "arayıp önüne
koymak" demektir. Bunun için:

1. Bilgi tabanı dosyaları **parçalara** bölünür. Her dosya Markdown başlıklarından bölünür:
   "Look for", "Not a vulnerability when", "Vulnerable example" gibi.
2. Her parça `nomic-embed-text` ile **vektöre** çevrilir ve Open WebUI'nin kendi vektör
   veritabanında (`open-webui` Docker biriminin içinde) saklanır.
3. Kullanıcı kod gönderdiğinde kod da vektöre çevrilir. Ona **en yakın 4 parça** bulunup modelin
   prompt'una eklenir.

**Bilgi tabanı dosyalarının yapısı:** Her dosya bir açık ailesini anlatır. İçinde şunlar bulunur:
- Tanım ("Summary")
- Kodda neye bakılacağı ("Look for")
- Açık sayılmadığı durumlar ("Not a vulnerability when"). Küçük modelin yanlış alarmını azaltan
  en önemli bölüm budur.
- Karıştırılan türler ("Do not confuse with")
- Birkaç dilde açıklı ve düzeltilmiş örnekler
- Nasıl raporlanacağı ("How to report")

**Örnek çalıştırma: embedding ile "anlam benzerliği".**

```bash
cd rag/ornekler
python3 embedding_demo.py
```

Betik, bir SQL sorgusu kodunu ve üç kısa açıklamayı (SQL injection, buffer overflow, path traversal)
vektöre çevirip benzerliklerini yazdırır. Beklenen sonuç: en yüksek benzerlik **SQL injection**
açıklamasında çıkar. Bilgi tabanı araması da tam olarak bunu, 25 dosyanın parçalarıyla yapar.
Betik `requests` paketini kullanır; yoksa `sudo apt install -y python3-requests` ile kurun.

### 6.2 Belge (RAG) ayarları

**Admin Panel → Settings → Documents**

| Ayar | Değer |
|---|---|
| Embedding Model Engine | **Ollama** |
| Embedding Model | **nomic-embed-text:latest** |
| Text Splitter | **Character** |
| Markdown Header Text Splitter | **Açık** |
| Chunk Size | **4000** |
| Chunk Min Size Target | **2500** |
| Top K | **4** |
| Hybrid Search | **Kapalı** |
| Retrieval Query Generation | **Kapalı** |

Değişikliklerden sonra **Save**'e basın.

> Embedding ayarını **dosyaları yüklemeden önce** yapın. Dosyalar başka bir embedding modeliyle
> yüklendiyse Documents sayfasındaki **Reindex** düğmesine basın ya da dosyaları yeniden yükleyin.
>
> "Retrieval Query Generation" ayarı bazı Open WebUI sürümlerinde **Admin Panel → Settings → Interface**
> sayfasındadır.

### 6.3 Bilgi tabanını yükleyin

1. **Workspace → Knowledge → +** ile yeni bir bilgi tabanı oluşturun. Ad: **Zafiyet Bilgi Alanı**.
2. `bilgi-tabani/` klasöründeki **25 dosyanın hepsini** sürükleyip bırakın.
3. Bütün dosyaların işlenmesini bekleyin. Listede 25 dosya görünmelidir. Bu sırada her parça
   `nomic-embed-text` ile vektöre çevrilir; CPU'da 1–2 dakika sürer.

**Örnek çalıştırma: bilgi tabanı araması.** GitHub deposundaki `testler/arama_testi.py`, 10 test dosyasının her biri
için Open WebUI'nin arama servisine "bu koda en yakın parçalar hangileri?" diye sorar ve beklenen
dosyanın gelip gelmediğini kontrol eder. Model çalışmadığı için birkaç saniyede biter.

```bash
export OPENWEBUI_API_KEY=sk-...      # Settings → Account → API Keys
export KNOWLEDGE_ID=...              # bilgi tabanı sayfasının adresindeki kimlik: /workspace/knowledge/<id>
python3 testler/arama_testi.py
```

Her test için gelen 4 parça, benzerlik puanlarıyla listelenir; beklenen dosya `*` ile işaretlenir.
En sonda `Expected file found for 9/10 tests.` gibi bir özet satırı çıkar. Kendi kurulumumuzda
10 testin 9'unda beklenen dosya ilk 4 parça arasında geldi.

> API anahtarı oluşturma seçeneği görünmüyorsa: **Admin Panel → Settings → General** sayfasında
> "Enable API Key" ayarını açın.

---

## 7. Ön tarama fonksiyonunu eklemek

1. **Admin Panel → Functions → +** (New Function).
2. `zafiyet_on_tarama.py` dosyasının içeriğini olduğu gibi yapıştırın ve **Save**'e basın.
   Fonksiyon listede **Zafiyet On Tarama** adıyla görünür.
3. Listede **Zafiyet On Tarama**'nın yanındaki anahtarı **açık** konuma getirin.
4. Fonksiyonun ayarları (dişli simgesi, "Valves") varsayılan değerleriyle doğrudur:

| Ayar | Varsayılan | Anlamı |
|---|---|---|
| Add Line Numbers | Açık | Kod satırları numaralanır |
| Add Prescan | Açık | Ön tarama raporu eklenir |
| Check Answer | Açık | Modelin cevabı kontrol edilir |
| Inline Uploaded Code | Açık | Yüklenen kod dosyaları da numaralanıp taranır |
| Context Length | **16384** | Bölüm 8'deki Context Length ile **aynı** olmalıdır |

> Kaydettikten sonra kodun satır sayısının değişmesi normaldir; Open WebUI kodu kendi biçimine
> göre yeniden düzenler.

---

## 8. Modeli oluşturmak

**Workspace → Models → +**

| Alan | Değer |
|---|---|
| Name | **Zafiyet Denetçisi** |
| Model ID | **zafiyet-denetisi** |
| Base Model | **qwen3.5:4b** |
| System Prompt | `system_prompt.txt` dosyasının tamamı |
| Knowledge | **Zafiyet Bilgi Alanı** |
| Filters | **Zafiyet On Tarama** işaretli |
| Capabilities | **File Upload** açık |

**Advanced Params** (Show'a basarak açın):

| Parametre | Değer | Neden |
|---|---|---|
| **Function Calling** | **Legacy** | **Zorunlu.** "Native" modda modele bağlı bilgi tabanı prompt'a eklenmez. |
| Temperature | **0** | Aynı koda her seferinde aynı cevabı vermesi için |
| Context Length (num_ctx) | **16384** | 800 satıra kadar dosyalar bütün olarak sığar; daha uzun dosyaları filtre kısaltır |
| Max Tokens | **800** | Cevap uzunluğu sınırı; modelin kendini tekrar etmesini de keser |
| Think | **Kapalı** | Düşünme modu CPU'da süreyi birkaç katına çıkarır |

**Save & Update**'e basın.

---

## 9. Örnek çalıştırmalar

Aşağıdaki cevaplar kendi kurulumumuzdan alınmıştır. CPU ve GPU'daki küçük hesaplama farkları
yüzünden sizdeki cevabın cümleleri biraz farklı olabilir; satır ve CWE aynı olmalıdır.

### 9.1 Kod yapıştırma: C, tampon taşması

Yeni bir sohbet açın, model olarak **Zafiyet Denetçisi**'ni seçin ve `ornekler/01_selamla.c`
dosyasının içeriğini yapıştırın:

```c
#include <stdio.h>
#include <string.h>

void selamla(char *isim) {
    char buf[16];

    strcpy(buf, isim);
    printf("Merhaba %s\n", buf);
}

int main(int argc, char *argv[]) {
    selamla(argv[1]);
    return 0;
}
```

Cevap:

```
LINE: 7
CWE: CWE-120 Buffer Copy without Checking Size of Input
REASON: The `strcpy` function copies data from `isim` into `buf` without verifying that the source
length fits within the 16-byte destination buffer, leading to a potential stack-based buffer overflow.
FIX: Replace `strcpy` with `strncpy(buf, isim, sizeof(buf) - 1)` followed by null termination,
or validate the input length before copying.
```

`LINE: 7` ve `CWE-120` görüyorsanız **kurulum doğrudur**. CPU'da cevabın gelmesi 1–2 dakika sürer.

### 9.2 Türkçe soru + kod: Python, SQL injection

Kodun önüne ve arkasına soru yazabilirsiniz. Satır numaraları her zaman kodun kendi satır numaralarıdır:

````
Merhaba, bu fonksiyonda bir güvenlik açığı olabilir mi? Kontrol eder misin?

```python
(ornekler/06_library_search.py dosyasının içeriği)
```

Şimdiden teşekkürler.
````

Cevap:

```
LINE: 8
CWE: CWE-89 Improper Neutralization of Special Elements used in an SQL Command
REASON: The user input `author` is concatenated directly into the SQL query string without any
sanitization or parameterization, allowing an attacker to inject arbitrary SQL commands.
FIX: Use a parameterized query by passing `author` as a separate argument to `cur.execute()`
instead of concatenating it into the query string.
```

### 9.3 Dosya yükleme: PHP, path traversal

Sohbet kutusundaki ataç (+) düğmesiyle `ornekler/07_docs_viewer.php` dosyasını yükleyin ve
"Bu dosyada güvenlik açığı var mı?" yazın. Filtre yüklenen kodu mesajın içine alır; satır
numarası, ön tarama ve cevap kontrolü yapıştırılan kodda olduğu gibi çalışır.

```
LINE: 11
CWE: CWE-22
REASON: The code concatenates user input from `$_GET["file"]` directly into the file path without
validating that it remains within the `$baseDir`.
FIX: Resolve the real path and verify it starts with the base directory before using it.

LINE: 20
CWE: CWE-22
REASON: The code opens a file using a path constructed from unvalidated user input, allowing
potential traversal outside the intended folder.
FIX: Use the validated and restricted path derived in line 11 to ensure the file is only read
from within `$baseDir`.
```

### 9.4 Temiz kod

`ornekler/10_order_lookup.py` parametreli sorgu kullanır ve girdiyi sayıya çevirir; açık yoktur.
Yapıştırdığınızda ya da yüklediğinizde cevap şudur:

```
NO_VULNERABILITY_FOUND
```

### 9.5 Uzun dosya

800 satıra kadar dosyalar modele bütün olarak gider. Daha uzun dosyalarda filtre, ön taramanın ve
riskli çağrıların işaret ettiği bölümleri **gerçek satır numaralarıyla** gönderir, atlanan
kısımları `[lines 13-242 not shown]` gibi işaretler. GPU'lu kurulumdaki testimizde 1200 satırlık bir
Python dosyasının 1193. satırındaki SQL injection, `LINE: 1193` ve `CWE-89` olarak bulundu. Sadece CPU ile
çalışırken 800 satırdan uzun dosyalarda Ollama hata verebiliyor (bkz. Bölüm 11); bu durumda dosyayı
parçalara bölün. 800 satıra kadar dosyalar CPU'da sorunsuz çalışıyor (800 satırlık dosya yaklaşık 8 dakika).

### 9.6 Terminalden toplu test

GitHub deposundaki `testler/` klasöründe bulunan 10 test dosyası (6 dil), API üzerinden sohbetle aynı yoldan gönderilir
ve cevap anahtarıyla puanlanır:

```bash
pip install requests                 # gerekiyorsa
export OPENWEBUI_API_KEY=sk-...
python3 testler/calistir_owui.py deneme
python3 testler/puanla.py testler/cevaplar/owui-deneme-*.csv
```

Kendi kurulumumuzda (sadece CPU) sonuç:

```
Vulnerabilities: 10
  right line:          10/10  (100%)
  right line + CWE:    10/10  (100%)
  right type anywhere: 10/10  (100%)
False alarms: 0
Clean files judged clean: 1/1
```

---

## 10. İnternetsiz çalışma

Kurulumda indirilen her şey (Ollama, iki model, Open WebUI imajı) bilgisayarda kalır; sistem
sonrasında internet olmadan çalışır. Open WebUI'nin internete bağlanmayı denememesi için
(güncelleme kontrolü gibi) konteyneri şu ayarlarla başlatabilirsiniz:

```bash
docker rm -f open-webui
docker run -d --network=host \
  -v open-webui:/app/backend/data \
  -e OLLAMA_BASE_URL=http://127.0.0.1:11434 \
  -e OFFLINE_MODE=true -e HF_HUB_OFFLINE=1 \
  --name open-webui --restart always \
  ghcr.io/open-webui/open-webui:main
```

Ayarlar, bilgi tabanı, fonksiyon ve model `open-webui` Docker biriminde saklandığı için
konteyneri silip yeniden başlatmak hiçbir şeyi kaybettirmez.

---

## 11. Sorun giderme

| Belirti | Sebep ve çözüm |
|---|---|
| Open WebUI'de model listesi boş | Open WebUI, Ollama'ya ulaşamıyor. `curl http://localhost:11434` cevap vermeli. Docker komutunda `--network=host` ve `OLLAMA_BASE_URL=http://127.0.0.1:11434` olmalı. WSL + Docker Desktop için Bölüm 5'teki alternatif komutu kullanın. |
| Cevap çok hızlı geliyor (1 saniyeden kısa) ve CWE'ler genelde yanlış | Bilgi tabanı modele gitmiyor. **Function Calling = Legacy** ayarını ve modele **Zafiyet Bilgi Alanı**'nın bağlı olduğunu kontrol edin. |
| Satır numaraları yanlış ya da cevap biçimi düzensiz | Filtre çalışmıyor. Admin Panel → Functions'ta anahtarın **açık**, model ayarlarında filtrenin **işaretli** olduğunu kontrol edin. |
| "the prompt is longer than the context length" hatası | Model ayarlarında ve filtre ayarlarında **Context Length = 16384** olduğunu kontrol edin. Ayarlar doğruysa ve dosya **800 satırdan uzunsa**, bu bilinen bir sınırlamadır: testlerimizde sadece CPU ile çalışırken, filtrenin kısaltarak gönderdiği 1200 satırlık dosyada görüldü (aynı dosya GPU'da sorunsuz çalıştı, modeli yeniden yüklemek de çözmedi); sebebi Ollama tarafında ve kesin olarak bulunamadı. Dosyayı 800 satırdan kısa parçalara bölüp ayrı ayrı gönderin. |
| Dosya yüklerken embedding hatası | `nomic-embed-text` indirilmemiş ya da adı farklı. `ollama list` ile kontrol edin, Documents ayarında **nomic-embed-text:latest** seçin ve Reindex'e basın. |
| Her cevap çok uzun sürüyor | Think kapalı olmalı. CPU'da tipik bir dosya için 1,5–2 dakika normaldir. |
| WSL'de `systemctl` hata veriyor | systemd kapalı. Bölüm 5, 2. adımı uygulayın. |
| WSL'de Windows tarayıcısından `localhost:8080` açılmıyor | PowerShell'de `wsl --shutdown` çalıştırıp Ubuntu'yu yeniden açın; Open WebUI'nin ilk açılışının 1–2 dakika sürdüğünü unutmayın (`docker logs -f open-webui`). |
| Cevaplar başka bir bilgisayardakinden biraz farklı | Normal. CPU ve GPU'daki kayan nokta hesapları küçük farklar üretebilir; satır ve CWE genelde aynı kalır. |
