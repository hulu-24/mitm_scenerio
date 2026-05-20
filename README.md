# MITM Secure Communication Simulator

Bu proje, Man-in-the-Middle (MITM) saldırısını ve temel güvenli iletişim savunmalarını eğitim amaçlı gösteren bir simülasyondur. Sender, Attacker ve Receiver rolleri üzerinden mesajın ağda nasıl yakalanabileceği, değiştirilebileceği ve kriptografik kontrollerle nasıl tespit edilebileceği gösterilir.

## Amaç

Proje aşağıdaki güvenlik kavramlarını pratik bir senaryo üzerinden anlatır:

- Güvensiz düz metin iletişimi
- SHA-256 ile mesaj bütünlüğü kontrolü
- RSA-PSS dijital imza ile kimlik ve bütünlük doğrulaması
- AES-256-GCM ile şifreleme ve veri bütünlüğü
- MITM saldırganının pasif dinleme ve aktif mesaj değiştirme davranışı

Bu kod gerçek üretim sistemlerinde doğrudan kullanılmak için değil, bilgi güvenliği dersleri, sunumlar ve laboratuvar çalışmaları için hazırlanmıştır.

## Proje Yapısı

```text
.
├── attacker.py          # MITM proxy: mesajı yakalar, okuyabilir veya değiştirebilir
├── receiver.py          # Alıcı taraf: paketi doğrular ve sonucu loglar
├── sender.py            # Gönderici taraf: seçilen moda göre mesaj paketi üretir
├── crypto_utils.py      # SHA-256, RSA, AES-GCM yardımcı fonksiyonları
├── demo_scenarios.py    # Socket kullanmadan terminal demo akışları
├── gui.py               # Tkinter tabanlı görsel simülatör
├── requirements.txt     # Python bağımlılıkları
├── tests/               # Birim testleri
└── web/                 # Tarayıcıda çalışan statik demo arayüzü
```

## Güvenlik Modları

| Mod | Açıklama | MITM etkisi |
| --- | --- | --- |
| `insecure` | Mesaj düz metin gönderilir. | Saldırgan mesajı okuyabilir ve değiştirebilir. |
| `hash` | Mesaj SHA-256 hash değeriyle gönderilir. | Değişiklik Receiver tarafından tespit edilir. |
| `signature` | Mesaj hash ve RSA dijital imza ile gönderilir. | Mesaj değişirse imza doğrulaması başarısız olur. |
| `full` | Mesaj AES-GCM ile şifrelenir, hash ve RSA imza ile doğrulanır. | Saldırgan plaintext'i okuyamaz; ciphertext değişirse doğrulama başarısız olur. |

## Kurulum

Python 3.10 veya üzeri önerilir.

```bash
python -m venv .venv
```

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

macOS/Linux:

```bash
source .venv/bin/activate
```

Bağımlılıkları yükleyin:

```bash
pip install -r requirements.txt
```

## Hızlı Demo

Socket süreciyle uğraşmadan tüm senaryoları terminalde görmek için:

```bash
python demo_scenarios.py
```

## Socket Tabanlı MITM Senaryosu

Üç ayrı terminal açın.

1. Receiver'ı başlatın:

```bash
python receiver.py
```

2. Attacker proxy'yi başlatın:

Pasif dinleme:

```bash
python attacker.py --mode passive
```

Aktif mesaj değiştirme:

```bash
python attacker.py --mode active --replace "Yarın toplantı iptal edildi"
```

3. Sender ile mesaj gönderin:

Güvensiz mod:

```bash
python sender.py --mode insecure --message "Yarın toplantı saat 10'da"
```

Hash koruması:

```bash
python sender.py --mode hash --message "Yarın toplantı saat 10'da"
```

Dijital imza:

```bash
python sender.py --mode signature --message "Yarın toplantı saat 10'da"
```

Tam güvenlik:

```bash
python sender.py --mode full --message "Yarın toplantı saat 10'da"
```

## Grafik Arayüz

Tkinter tabanlı masaüstü arayüzü çalıştırmak için:

```bash
python gui.py
```

Bu arayüzde Sender, Attacker ve Receiver panelleri tek ekranda gösterilir.

## Web Demo

Statik web demosunu açmak için `web/index.html` dosyasını tarayıcıda açabilirsiniz.

Alternatif olarak basit bir yerel sunucu başlatabilirsiniz:

```bash
python -m http.server 8000
```

Ardından tarayıcıda şu adresi açın:

```text
http://localhost:8000/web/
```

## Testler

Birim testlerini çalıştırmak için:

```bash
python -m unittest discover -s tests
```

Testler; SHA-256 bütünlük kontrolünü, RSA imza doğrulamasını, AES-GCM şifreleme/çözme akışını ve MITM manipülasyonlarının yakalanmasını kapsar.

## Portlar

| Bileşen | Port | Açıklama |
| --- | --- | --- |
| Attacker | `9001` | Sender bağlantılarını dinler. |
| Receiver | `9002` | Attacker üzerinden gelen paketleri alır. |

## Önemli Notlar

- Bu proje yalnızca eğitim ve simülasyon amaçlıdır.
- `full` modunda AES anahtarı demo kolaylığı için paket içinde taşınır. Gerçek sistemlerde simetrik anahtar bu şekilde düz gönderilmez; güvenli anahtar değişimi veya alıcının açık anahtarıyla şifreleme gerekir.
- Kod, MITM saldırılarının yetkisiz şekilde uygulanması için değil, savunma mekanizmalarını anlamak için kullanılmalıdır.

## Lisans

Bu depoda lisans dosyası yoksa kullanım koşulları için depo sahibine danışın.
