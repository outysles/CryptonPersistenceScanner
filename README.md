# Crypton Persistence Scanner

> Salt okunur Autoruns benzeri kalıcılık envanteri — referans farkı, imza ve sezgiseller.

![Ana ekran](docs/screenshots/main.png)

Run anahtarları, Winlogon, IFEO, görevler, hizmetler, WMI abonelikleri ve daha fazlasını toplar; SHA-256 + Authenticode ile zenginleştirir. Temiz referansla karşılaştırır. Hiçbir şeyi silmez.

## Öne çıkanlar

- Antrasit / asit yeşili Türkçe WPF
- Referans al / içe-dışa aktar, yalnızca farklar
- LOLBin bulguları gizlenmez
- HTML / Markdown / CSV / JSON; CLI `--scan`

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonPersistenceScanner.exe
```

Ayrıntılar: [docs/KULLANIM.md](docs/KULLANIM.md)
