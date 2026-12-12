# Crypton Persistence Scanner

Windows için savunma amaçlı, **salt okunur** Autoruns benzeri kalıcılık envanteri. Kayıt defteri Run anahtarları, Winlogon,
IFEO, AppInit, Active Setup, LSA, yazdırma izleyicileri, BootExecute, cmd AutoRun, temel COM ele geçirme, başlangıç klasörleri,
zamanlanmış görevler, hizmetler/sürücüler ve WMI kalıcı abonelikleri toplanır; her kayıt hedef dosya, SHA-256, Authenticode
(gömülü + katalog) imzası ve sezgisel işaretlerle zenginleştirilir. Temiz bir **referansla** karşılaştırarak yalnızca farkları gösterir.

Hiçbir şeyi değiştirmez veya silmez. Ayrıntılar: [docs/KULLANIM.md](docs/KULLANIM.md)

## Özellikler

- WPF arayüz (Türkçe, antrasit/asit yeşili tema), yönetici değilken kısıtlı kapsam uyarısı ve "Yönetici olarak yeniden başlat"
- Referans al / içe aktar / dışa aktar, "Yalnızca farklar" ve "Tümü" görünümleri, hash değişikliği tespiti
- İzin listesi (imzalayan, yol öneki, SHA-256) ve "Microsoft imzalılarını gizle"; LOLBin bulguları asla gizlenmez
- HTML / Markdown / CSV (formül enjeksiyonuna karşı güvenli) / JSON raporları
- Arayüzsüz komut satırı: `--scan --baseline <dosya> --report <yol>`; yüksek seviyeli farkta çıkış kodu 2

## Derleme

Gereksinim: .NET 10 SDK.

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1     # testler + dist\CryptonPersistenceScanner.exe
powershell -ExecutionPolicy Bypass -File .\release.ps1 "Notlar"   # derle, gönder, yeni GitHub sürümü
```

Simge: `assets\make-icon.ps1` (`assets\logo.svg` ile aynı geometri).

## Yapı

- `src/Crypton.PersistenceScanner.Core` — toplayıcılar, komut satırı çözümleyici, sezgiseller, fark motoru, izin listesi, raporlar, CLI
- `src/CryptonPersistenceScanner` — WPF/MVVM arayüz ve giriş noktası (argüman verilirse CLI modu)
- `tests/Crypton.PersistenceScanner.Tests` — xUnit: saf mantık + bu makinede toplayıcı duman testleri + HKCU Run bütünleşik testi

## Sınırlamalar

Rootkit'lere karşı koruma sağlamaz; yüklü olmayan kullanıcı kovanları okunmaz; yönetici olmadan kapsam azalır; imza iptal denetimi
yapılmaz. Araç bir kaydın zararlı olduğuna karar vermez.
