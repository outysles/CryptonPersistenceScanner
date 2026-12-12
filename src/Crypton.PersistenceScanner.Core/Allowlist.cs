namespace Crypton.PersistenceScanner.Core;

public enum AllowRuleType { Signer, PathPrefix, Hash }

public sealed class AllowRule
{
    public AllowRuleType Type { get; set; }
    public string Value { get; set; } = "";
    public string? Note { get; set; }

    public string TypeText => Type switch
    {
        AllowRuleType.Signer => "İmzalayan",
        AllowRuleType.PathPrefix => "Yol öneki",
        _ => "SHA-256",
    };
}

public sealed class Allowlist
{
    public bool HideMicrosoftSigned { get; set; } = true;
    public List<AllowRule> Rules { get; set; } = new();

    public static bool IsMicrosoftSigned(PersistenceEntry e) =>
        e.IsSigned && e.Signer != null && e.Signer.StartsWith("Microsoft ", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Kayıt gizlenmeli mi? LOLBin bulgusu olan kayıtlar hiçbir kuralla gizlenmez; çünkü hedef çoğunlukla
    /// Microsoft imzalı bir sistem aracıdır (ör. powershell -enc) ve imzalayan kuralı bunu yanlışlıkla örterdi.
    /// </summary>
    public bool Hides(PersistenceEntry e)
    {
        if (e.HasLolbin) return false;
        if (HideMicrosoftSigned && IsMicrosoftSigned(e)) return true;
        return Rules.Any(r => Matches(r, e));
    }

    public static bool Matches(AllowRule r, PersistenceEntry e)
    {
        var v = r.Value.Trim();
        if (v.Length == 0) return false;
        return r.Type switch
        {
            AllowRuleType.Signer => e.IsSigned && string.Equals(e.Signer?.Trim(), v, StringComparison.OrdinalIgnoreCase),
            AllowRuleType.PathPrefix => PathUnder(e.ImagePath, Environment.ExpandEnvironmentVariables(v)),
            AllowRuleType.Hash => string.Equals(e.Sha256, v, StringComparison.OrdinalIgnoreCase),
            _ => false,
        };
    }

    /// <summary>Önek klasör sınırında eşleşmeli: "C:\Program Files" öneki "C:\Program Files Evil\x.exe" ile eşleşmez.</summary>
    private static bool PathUnder(string? path, string prefix)
    {
        if (string.IsNullOrEmpty(path) || !path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return false;
        return prefix.EndsWith('\\') || path.Length == prefix.Length || path[prefix.Length] == '\\';
    }
}
