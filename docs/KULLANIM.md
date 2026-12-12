# Crypton Persistence Scanner — Kullanım Kılavuzu

Crypton Persistence Scanner, Windows'taki **kalıcılık (persistence) konumlarının salt okunur envanterini** çıkaran,
Autoruns benzeri savunma amaçlı bir araçtır. Bilinen temiz bir **referansla** karşılaştırarak yalnızca farkları gösterir.

> Araç hiçbir kaydı **değiştirmez, devre dışı bırakmaz veya silmez**. Yalnızca "dosya konumunu aç" ve "kopyala" işlemleri vardır.
> Sezgisel işaretler incelemeye değer noktaları gösterir; araç bir kaydın zararlı olduğuna **karar vermez**.

## Kurulum

Kurulum gerekmez. `CryptonPersistenceScanner.exe` tek dosyadır (.NET çalışma zamanı içinde gömülüdür).
İndirdiğiniz dosyayı `SHA256SUMS.txt` ile doğrulayabilirsiniz:

```powershell
Get-FileHash .\CryptonPersistenceScanner.exe -Algorithm SHA256
```

## Yetki ve kapsam

- Uygulama normal kullanıcıyla açılır (`asInvoker`). Bu durumda üst kısımda **"Yönetici değil — kısıtlı kapsam"** yazar.
- Normal kullanıcıyla bazı zamanlanmış görevler, diğer kullanıcıların başlangıç klasörleri, bazı hizmet anahtarları ve
  (sisteme göre) WMI abonelikleri okunamaz. Okunamayan konumlar durum çubuğundaki **uyarılar** bağlantısında listelenir.
- Tam kapsam için **"Yönetici olarak yeniden başlat"** düğmesini kullanın (UAC onayı istenir).

## Taranan konumlar

| Grup | Ayrıntı |
|---|---|
| Kayıt defteri Run | HKLM/HKCU (+Wow6432Node) `Run`, `RunOnce`, `RunOnceEx`, `RunServices`, `RunServicesOnce`, `Policies\Explorer\Run`, HKCU `Windows\Load`/`Run` |
| Winlogon | `Userinit`, `Shell`, `Taskman`, `AppSetup`, `GinaDLL`, `Notify\*\DllName`; HKCU `Shell` |
| AppInit_DLLs | HKLM (+Wow6432Node), yalnızca doluysa |
| IFEO | `Image File Execution Options\*\Debugger` (+Wow6432Node), `SilentProcessExit\*\MonitorProcess` |
| Active Setup | `Installed Components\*\StubPath` (+Wow6432Node) |
| LSA | `Authentication/Notification/Security Packages`, `OSConfig\Security Packages` |
| Yazdırma izleyicileri | `Control\Print\Monitors\*\Driver` |
| BootExecute | `Session Manager\BootExecute` |
| Command Processor | HKLM/HKCU `AutoRun` |
| COM ele geçirme (temel) | Kullanıcının `CLSID\{..}\InprocServer32` kaydı HKLM'deki aynı CLSID'yi geçersiz kılıyorsa veya scrobj.dll kullanıyorsa |
| Office test | `Software\Microsoft\Office test\Special\Perf` (HKLM/HKCU) |
| Diğer kullanıcılar | **Yalnızca şu an yüklü** HKU kovanları. Oturum açmamış kullanıcıların NTUSER.DAT dosyaları **yüklenmez** (sistem değiştirilmez). |
| Başlangıç klasörleri | Tüm kullanıcılar + geçerli kullanıcı + okunabilen diğer profiller; `.lnk` hedefi çözülür |
| Zamanlanmış görevler | Task Scheduler COM (`Schedule.Service`) ile XML okunur (DTD kapalı); eylem, argüman, tetikleyici, yazar, gizli bayrağı, çalıştıran hesap. COM kullanılamazsa `System32\Tasks` dosyaları okunur |
| Hizmetler ve sürücüler | `HKLM\SYSTEM\CurrentControlSet\Services`: ImagePath, ServiceDll, başlangıç türü, hesap. **Devre dışı (Start=4) olanlar listelenmez** |
| WMI | `root\subscription`: `__EventFilter`, `__EventConsumer` (CommandLine/ActiveScript ayrıntılı), `__FilterToConsumerBinding` |

Kapsam dışı: BITS işleri, Winsock LSP, Explorer kabuk uzantıları/BHO, AppCertDlls, tarayıcı eklentileri, sürücü/çekirdek düzeyi gizleme.

## Zenginleştirme ve işaretler

Her kayıt için komut satırı hedef dosyaya çözülür (tırnaklar, ortam değişkenleri, `\SystemRoot\`, `\??\`,
`rundll32 dll,giriş`, `regsvr32`, `cmd /c`, `powershell -File`, `wscript/cscript`, `mshta` sarmalayıcıları → hedef gösterilir).
Ardından: dosya var mı, boyut, SHA-256, Authenticode imzası ve imzalayan, şirket/sürüm, oluşturma/değişiklik zamanı,
kayıt anahtarının son yazma zamanı.

İmza denetimi: önce gömülü imza (WinVerifyTrust), yoksa Windows **katalog imzası** (SHA-256, sonra SHA-1 katalogları).
İptal (revocation) denetimi yapılmaz; ağa çıkılmaz.

| Seviye | Örnek nedenler |
|---|---|
| Yüksek | `powershell -enc`, indirme ifadeleri (IEX/DownloadString), `mshta http:/javascript:`, `rundll32 javascript:`, `regsvr32 /i:http`/scrobj, `certutil -urlcache/-decode`, `bitsadmin /transfer`, imzasız dosya + kullanıcının yazabildiği dizin, WMI ActiveScript tüketicisi |
| Orta | Dosya bulunamadı, AppData/Temp/Public/Downloads/ProgramData kökü, gizli görev, WMI aboneliği, IFEO, AppInit, COM geçersiz kılma, wscript/cscript, Command Processor AutoRun |
| Düşük | İmzasız dosya, son N günde oluşturulmuş (varsayılan 14, "Yeni sayılma (gün)"), rastgele görünen ad, hedef çözümlenemedi |
| Bilgi | Belirgin işaret yok |

## Referans (baseline) iş akışı

1. Temiz/bilinen iyi bir sistemde (ör. altın imaj) **Referans al**. Tarama veri klasörüne `baseline.json` olarak kaydedilir.
2. Diğer makinelerde kullanmak için **Referans dışa aktar** → dosyayı kopyalayın → hedefte **Referans içe aktar**.
3. Referans yüklüyken varsayılan görünüm **Yalnızca farklar**dır: `Yeni`, `Değişti` (komut/yol ya da SHA-256 değişti), `Kaldırıldı`.
   **Tümü** seçeneği tüm kayıtları gösterir (farklı olanlar yine işaretlidir).

Fark anahtarı: *kategori + konum + ad + normalize komut/yol*. Aynı anahtarlı kaydın dosya hash'i değişirse "Değişti" olur.
Not: Diğer kullanıcı kovanları konumda kullanıcı adıyla (`HKU\ALAN\kullanıcı\...`) yer alır; geçerli kullanıcı `HKCU\...` olarak yazılır,
bu sayede referanslar makineler arasında taşınabilir.

## İzin listesi

- **Microsoft imzalılarını gizle** (varsayılan açık, Autoruns gibi): imzalayanı "Microsoft ..." olan geçerli imzalı kayıtlar gizlenir.
- Sağ tık menüsü veya **İzin listesi** penceresi ile kural ekleyin: *İmzalayan*, *Yol öneki* (klasör sınırında eşleşir), *SHA-256*.
- Güvenlik: **LOLBin bulgusu olan kayıtlar hiçbir kuralla gizlenmez** (ör. Microsoft imzalı `powershell.exe -enc ...`).
- Kaldırıldı satırları izin listesinden etkilenmez.

## Raporlar

**Rapor dışa aktar**: görünen satırları (filtreler uygulanmış) HTML, Markdown, CSV veya JSON olarak kaydeder.
CSV formül enjeksiyonuna karşı korumalıdır (`= + - @` ile başlayan hücrelerin başına `'` eklenir). Ayraç `;` (Türkçe Excel).

## Komut satırı (arayüzsüz)

```text
CryptonPersistenceScanner.exe --scan [--baseline <dosya>] [--report <yol.md|.html|.csv|.json>]...
                              [--save-baseline <dosya>] [--all] [--allowlist <dosya>] [--no-allowlist]
                              [--recent-days <n>] [--help]
```

Çıkış kodu: `0` yüksek seviyeli fark yok · `2` yüksek seviyeli fark (referans yoksa yüksek seviyeli kayıt) var · `1` hata.

Uygulama bir Windows (GUI) programı olduğundan PowerShell'de çıktıyı ve çıkış kodunu beklemek için borulayın veya `Start-Process -Wait` kullanın:

```powershell
# Altın imajda referans al
.\CryptonPersistenceScanner.exe --scan --save-baseline D:\referans.json | Out-String

# Hedefte karşılaştır, rapor üret
.\CryptonPersistenceScanner.exe --scan --baseline D:\referans.json --report D:\rapor.html --report D:\rapor.csv | Out-String
$LASTEXITCODE

$p = Start-Process .\CryptonPersistenceScanner.exe -ArgumentList '--scan','--baseline','D:\referans.json','--report','D:\r.md' -Wait -PassThru
$p.ExitCode
```

USB bellekten çalıştırılabilir. Uzak makinelerde mevcut araçlarınızla (ör. PsExec, Intune, GPO zamanlanmış görevi, uzak PowerShell)
çalıştırabilirsiniz; aracın kendisinde **uzaktan çalıştırma özelliği yoktur**.

## Veri klasörü

Varsayılan: `%LOCALAPPDATA%\CryptonPersistenceScanner` (`baseline.json`, `allowlist.json`, `settings.json`).
`CRYPTON_PS_DATA_DIR` ortam değişkeniyle değiştirilebilir. Uygulama başka bir yere yazmaz.

## Sınırlamalar (dürüst not)

- **Rootkit'ler**: Çekirdek düzeyinde gizlenen kayıtlar/dosyalar Windows API'leriyle okunduğu için görünmeyebilir. Bu araç çevrimdışı/adli analiz yerine geçmez.
- **Yüklü olmayan kovanlar**: Oturum açmamış kullanıcıların kayıt defteri kovanları yüklenmez; bu kullanıcıların HKCU kalıcılığı görünmez.
- **Yönetici olmadan** kapsam azalır (görevler, diğer profiller, bazı hizmet anahtarları, WMI).
- **İmza**: İptal denetimi yapılmaz; katalog imzası Windows katalog veritabanına bağlıdır. Komut dosyaları (.ps1/.vbs) genellikle "imzasız" görünür.
- Sezgiseller yanlış pozitif ve yanlış negatif üretebilir; nihai karar analiste aittir.
- Devre dışı hizmetler ve kapsam dışı konumlar (BITS, LSP, kabuk uzantıları vb.) listelenmez.
