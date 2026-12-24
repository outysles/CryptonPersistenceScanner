<p align="center">
  <img src="docs/readme-hero.png" alt="Crypton Persistence Scanner" width="100%">
</p>

# Crypton Persistence Scanner

> Salt okunur kalıcılık envanteri — Autoruns benzeri

Crypton Persistence Scanner, Windows'taki kalıcılık noktalarını salt okunur toplar; SHA-256, Authenticode / katalog imzası ve sezgisellerle zenginleştirir ve temiz bir referansla karşılaştırarak yalnızca yeni ve değişen kayıtları öne çıkarır.

## Öne çıkanlar

- **Kayıt defteri:** Run/RunOnce ailesi, Winlogon, AppInit_DLLs, IFEO, Active Setup, LSA paketleri, Print Monitors, BootExecute, COM ele geçirme…
- **Başlangıç klasörleri, zamanlanmış görevler** (gizli görev bayrağı), **hizmet ve sürücüler,** **WMI kalıcı abonelikleri**
- **Zenginleştirme:** dosya varlığı, SHA-256, Authenticode veya Windows katalog imzası, imzalayan, zaman damgaları
- **Sezgiseller:** LOLBin kalıpları, imzasız + yazılabilir dizin, şüpheli konumlar; LOLBin bulgusu izin listesiyle gizlenmez
- **Referans farkı:** Yeni / Değişti / Kaldırıldı
- **Raporlar:** HTML, Markdown, CSV, JSON

## Komut satırı

```text
CryptonPersistenceScanner.exe --scan [--baseline <dosya>] [--save-baseline <dosya>] [--report <yol>]...
                              [--all] [--allowlist <dosya>] [--no-allowlist] [--recent-days <n>]
```

Çıkış kodu: `0` · `2` yüksek seviyeli fark · `1` hata.

## Güvenlik ve sınırlar

- Kayıt defteri salt okunur açılır; kayıt silme / devre dışı bırakma / değiştirme kodu yok
- Dosya çalıştırılmaz; ağ kodu yok, imza denetimi iptal kontrolü olmadan yerelde yapılır
- Kapsam dışı: BITS, Winsock LSP, kabuk uzantıları/BHO, AppCertDlls; rootkit gizlemesine karşı koruma yok

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonPersistenceScanner.exe
```

Derleme için .NET 10 SDK gerekir. Ayrıntılı kullanım: [docs/KULLANIM.md](docs/KULLANIM.md)

## Yetkili kullanım

Yalnızca size ait veya yazılı yetkiniz olan sistemlerde kullanın. Araç savunma, denetim ve farkındalık amaçlıdır; kötüye kullanım sorumluluğu kullanıcıya aittir.

---

<sub>.NET 10 · WPF · Türkçe arayüz · Crypton araç ailesinin bir parçasıdır.</sub>
