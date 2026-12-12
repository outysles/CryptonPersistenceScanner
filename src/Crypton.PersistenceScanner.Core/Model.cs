using System.Text.Json.Serialization;

namespace Crypton.PersistenceScanner.Core;

public enum Severity { Info = 0, Low = 1, Medium = 2, High = 3 }

public enum SignatureStatus { NotChecked, Valid, ValidCatalog, Unsigned, Invalid }

public static class Categories
{
    public const string Registry = "Kayıt Defteri (Run)";
    public const string Winlogon = "Winlogon";
    public const string AppInit = "AppInit_DLLs";
    public const string Ifeo = "Image File Execution Options";
    public const string ActiveSetup = "Active Setup";
    public const string Lsa = "LSA Paketleri";
    public const string PrintMonitor = "Yazdırma İzleyicileri";
    public const string BootExecute = "BootExecute";
    public const string CmdAutoRun = "Command Processor AutoRun";
    public const string ComHijack = "COM (HKCU geçersiz kılma)";
    public const string Office = "Office Test";
    public const string Startup = "Başlangıç Klasörü";
    public const string Task = "Zamanlanmış Görev";
    public const string Service = "Hizmet";
    public const string Driver = "Sürücü";
    public const string Wmi = "WMI Aboneliği";
}

public static class SeverityText
{
    public static string Tr(this Severity s) => s switch
    {
        Severity.High => "Yüksek",
        Severity.Medium => "Orta",
        Severity.Low => "Düşük",
        _ => "Bilgi",
    };

    public static string Tr(this SignatureStatus s) => s switch
    {
        SignatureStatus.Valid => "İmzalı (gömülü)",
        SignatureStatus.ValidCatalog => "İmzalı (katalog)",
        SignatureStatus.Unsigned => "İmzasız",
        SignatureStatus.Invalid => "Geçersiz imza",
        _ => "Denetlenmedi",
    };
}

public sealed record Finding(Severity Severity, string Text, bool IsLolbin = false);

public sealed class PersistenceEntry
{
    public string Category { get; set; } = "";
    /// <summary>Kayıt defteri anahtarı, klasör, görev yolu veya WMI ad alanı.</summary>
    public string Location { get; set; } = "";
    public string Name { get; set; } = "";
    /// <summary>Ham komut satırı veya değer.</summary>
    public string Command { get; set; } = "";
    /// <summary>Çözümlenmiş hedef dosya yolu (sarmalayıcılar atlanmış).</summary>
    public string? ImagePath { get; set; }
    public string? Wrapper { get; set; }
    public string? User { get; set; }
    public string? Details { get; set; }
    public bool Hidden { get; set; }
    /// <summary>Uzantısız ad çözümlenirken denenecek uzantı (ör. LSA paketleri için .dll).</summary>
    [JsonIgnore] public string? ResolveHint { get; set; }
    /// <summary>Komut bir dosya yolu değilse (WMI sorgusu, COM sınıfı) çözümleme yapılmaz.</summary>
    [JsonIgnore] public bool SkipResolve { get; set; }

    public bool Exists { get; set; }
    public long? Size { get; set; }
    public string? Sha256 { get; set; }
    public SignatureStatus Signature { get; set; }
    public string? Signer { get; set; }
    public string? Company { get; set; }
    public string? FileVersion { get; set; }
    public string? Description { get; set; }
    public DateTime? Created { get; set; }
    public DateTime? Modified { get; set; }
    public DateTime? KeyLastWrite { get; set; }

    public Severity Severity { get; set; }
    public List<Finding> Findings { get; set; } = new();

    [JsonIgnore] public bool IsSigned => Signature is SignatureStatus.Valid or SignatureStatus.ValidCatalog;
    [JsonIgnore] public bool HasLolbin => Findings.Any(f => f.IsLolbin);
    [JsonIgnore] public string SeverityText => Severity.Tr();
    [JsonIgnore] public string SignatureText => Signature.Tr() + (string.IsNullOrEmpty(Signer) ? "" : " — " + Signer);
    [JsonIgnore] public string ReasonsText => string.Join("; ", Findings.Select(f => f.Text));
    [JsonIgnore] public string DiffKey => DiffEngine.KeyOf(this);
}

public sealed class ScanResult
{
    public string Format { get; set; } = "CryptonPersistenceScanner/1";
    public string Machine { get; set; } = "";
    public string User { get; set; } = "";
    public bool Elevated { get; set; }
    public DateTime TakenAt { get; set; }
    public string ToolVersion { get; set; } = "";
    public List<PersistenceEntry> Entries { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
}
