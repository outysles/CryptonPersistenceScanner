# Crypton Persistence Scanner

> Salt okunur Autoruns benzeri kalıcılık envanteri — referans farkı, imza ve sezgiseller.

![Crypton Persistence Scanner](docs/hero.jpg)

**Crypton Persistence Scanner**, Windows kalıcılık noktalarını **salt okunur** tarar: Run anahtarları, Winlogon, IFEO, görevler, hizmetler, WMI abonelikleri ve daha fazlasını toplar; SHA-256 + Authenticode ile zenginleştirir. Temiz referansla karşılaştırır. Hiçbir şeyi silmez veya değiştirmez. WPF / .NET, Türkçe arayüz.

## Öne çıkanlar

- **Salt okunur** — sistemi değiştirmez; yalnızca envanter ve fark
- **Kapsam** — Run, görevler, hizmetler, WMI, IFEO ve daha fazlası
- **Referans farkı** — yeni ve değişen kayıtları vurgular
- **İmza + sezgisel** — Authenticode ve LOLBin bulguları gizlenmez
- **Rapor** — HTML / Markdown / CSV / JSON; CLI `--scan`

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonPersistenceScanner.exe
```

Ayrıntılar: [docs/KULLANIM.md](docs/KULLANIM.md)
