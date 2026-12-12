using System.Text.RegularExpressions;

namespace Crypton.PersistenceScanner.Core;

public sealed class HeuristicOptions
{
    public int RecentDays { get; set; } = 14;
    public DateTime Now { get; set; } = DateTime.Now;
}

/// <summary>
/// Sezgisel işaretler. Bunlar yalnızca incelemeye değer noktaları gösterir; aracın kendisi bir kaydın
/// zararlı olup olmadığına karar vermez.
/// </summary>
public static class Heuristics
{
    private static readonly (Regex Re, Severity Sev, string Text)[] LolbinRules =
    {
        (R(@"\b(powershell|pwsh)(\.exe)?\b.*\s-(e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s"), Severity.High, "PowerShell kodlanmış komut (-enc)"),
        (R(@"\b(powershell|pwsh)(\.exe)?\b.*(iex\b|invoke-expression|downloadstring|downloadfile|frombase64string|invoke-webrequest|\biwr\b|net\.webclient)"), Severity.High, "PowerShell indirme/çalıştırma ifadesi"),
        (R(@"\b(powershell|pwsh)(\.exe)?\b.*-w(indowstyle)?\s+h(idden)?\b"), Severity.Medium, "PowerShell gizli pencere"),
        (R(@"\bmshta(\.exe)?\b.*(https?:|javascript:|vbscript:)"), Severity.High, "mshta ile uzak/satır içi betik"),
        (R(@"\bmshta(\.exe)?\b"), Severity.Medium, "mshta kullanımı"),
        (R(@"\brundll32(\.exe)?\b.*(javascript:|vbscript:|https?:|mshtml)"), Severity.High, "rundll32 ile betik/URL"),
        (R(@"\bregsvr32(\.exe)?\b.*(/i:\s*https?:|scrobj)"), Severity.High, "regsvr32 uzak scriptlet (Squiblydoo)"),
        (R(@"\bcertutil(\.exe)?\b.*(-urlcache|-decode|-split|/urlcache|/decode)"), Severity.High, "certutil indirme/çözme"),
        (R(@"\bbitsadmin(\.exe)?\b.*(/transfer|/addfile|/setnotifycmdline)"), Severity.High, "bitsadmin aktarım/bildirim komutu"),
        (R(@"\b(wscript|cscript)(\.exe)?\b"), Severity.Medium, "Windows Script Host (wscript/cscript)"),
        (R(@"\bcmd(\.exe)?\b.*/c.*\b(powershell|mshta|certutil|bitsadmin|curl|wget)\b"), Severity.High, "cmd ile LOLBin zinciri"),
    };

    private static Regex R(string p) => new(p, RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static List<Finding> LolbinFindings(string? command)
    {
        var list = new List<Finding>();
        if (string.IsNullOrWhiteSpace(command)) return list;
        var c = " " + command + " ";
        var seen = new HashSet<string>();
        foreach (var (re, sev, text) in LolbinRules)
        {
            if (!re.IsMatch(c)) continue;
            // mshta/wscript genel kuralı, daha özgül bir eşleşme varsa tekrarlanmaz
            if (text == "mshta kullanımı" && seen.Contains("mshta ile uzak/satır içi betik")) continue;
            if (seen.Add(text)) list.Add(new Finding(sev, text, IsLolbin: true));
        }
        return list;
    }

    public static bool IsUserWritablePath(string? path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        var p = path.Replace('/', '\\').ToLowerInvariant();
        if (p.Contains(@"\appdata\") || p.Contains(@"\temp\") || p.Contains(@"\tmp\") || p.Contains(@"\downloads\")
            || p.Contains(@"\users\public\") || p.Contains(@"\windows\tasks\") || p.Contains(@"\recycle"))
            return true;
        // ProgramData kök dizinindeki dosyalar (alt klasörsüz)
        var m = Regex.Match(p, @"^[a-z]:\\programdata\\[^\\]+$");
        return m.Success;
    }

    /// <summary>Rastgele görünen dosya adı: uzun ve sesli harf oranı çok düşük, ya da yoğun rakam/hex karışımı.</summary>
    public static bool LooksRandom(string? path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        string stem;
        try { stem = Path.GetFileNameWithoutExtension(path); } catch { return false; }
        if (stem.Length < 8 || !Regex.IsMatch(stem, "^[A-Za-z0-9]+$")) return false;
        var letters = stem.Count(char.IsLetter);
        var digits = stem.Count(char.IsDigit);
        var vowels = stem.Count(ch => "aeiouAEIOU".Contains(ch));
        if (letters == 0) return stem.Length >= 10;
        if (Regex.IsMatch(stem, "^[0-9a-fA-F]{12,}$") && digits >= 3) return true;
        if (letters >= 8 && vowels * 10 < letters) return true;
        return digits >= 3 && letters >= 3 && digits * 10 >= stem.Length * 3 && stem.Length >= 10;
    }

    public static void Evaluate(PersistenceEntry e, HeuristicOptions? opt = null)
    {
        opt ??= new HeuristicOptions();
        var f = new List<Finding>();
        f.AddRange(LolbinFindings(e.Command));

        if (string.IsNullOrEmpty(e.ImagePath))
        {
            if (e.Category != Categories.Wmi) f.Add(new Finding(Severity.Low, "Hedef dosya çözümlenemedi"));
        }
        else if (!e.Exists)
        {
            f.Add(new Finding(Severity.Medium, "Hedef dosya bulunamadı"));
        }
        else
        {
            var writable = IsUserWritablePath(e.ImagePath);
            if (e.Signature == SignatureStatus.NotChecked)
                f.Add(new Finding(Severity.Low, "Dosya okunamadı; imza denetlenemedi"));
            else if (!e.IsSigned)
                f.Add(writable
                    ? new Finding(Severity.High, "İmzasız dosya, kullanıcının yazabildiği konumda")
                    : new Finding(e.Signature == SignatureStatus.Invalid ? Severity.Medium : Severity.Low,
                        e.Signature == SignatureStatus.Invalid ? "Geçersiz Authenticode imzası" : "İmzasız dosya"));
            if (writable) f.Add(new Finding(Severity.Medium, "Kullanıcının yazabildiği/şüpheli dizin (AppData, Temp, Public, Downloads, ProgramData kökü)"));
            if (e.Created is { } c && opt.RecentDays > 0 && c > opt.Now.AddDays(-opt.RecentDays))
                f.Add(new Finding(Severity.Low, $"Dosya son {opt.RecentDays} gün içinde oluşturulmuş"));
            if (LooksRandom(e.ImagePath)) f.Add(new Finding(Severity.Low, "Rastgele görünen dosya adı"));
        }

        if (e.KeyLastWrite is { } k && opt.RecentDays > 0 && k > opt.Now.AddDays(-opt.RecentDays) && e.Category == Categories.Registry)
            f.Add(new Finding(Severity.Info, $"Kayıt anahtarı son {opt.RecentDays} gün içinde değişmiş"));
        if (e.Hidden) f.Add(new Finding(Severity.Medium, "Gizli zamanlanmış görev"));
        switch (e.Category)
        {
            case Categories.Wmi:
                f.Add(new Finding(Severity.Medium, "WMI kalıcı olay aboneliği (meşru kullanım nadirdir)"));
                if (e.Details?.Contains("ActiveScriptEventConsumer") == true) f.Add(new Finding(Severity.High, "WMI ActiveScript tüketicisi (betik çalıştırır)"));
                break;
            case Categories.Ifeo: f.Add(new Finding(Severity.Medium, "IFEO Debugger/SilentProcessExit yönlendirmesi")); break;
            case Categories.AppInit: f.Add(new Finding(Severity.Medium, "AppInit_DLLs her GUI sürecine yüklenir")); break;
            case Categories.ComHijack: f.Add(new Finding(Severity.Medium, "HKCU CLSID kaydı HKLM kaydını geçersiz kılıyor")); break;
            case Categories.CmdAutoRun: f.Add(new Finding(Severity.Medium, "cmd.exe her açılışta komut çalıştırır")); break;
            case Categories.Office: f.Add(new Finding(Severity.Medium, "Office test anahtarı (meşru kullanım nadirdir)")); break;
        }

        e.Findings = f;
        e.Severity = f.Count == 0 ? Severity.Info : f.Max(x => x.Severity);
    }
}
