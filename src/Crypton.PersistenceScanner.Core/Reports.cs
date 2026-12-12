using System.Net;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Crypton.PersistenceScanner.Core;

public sealed class ReportData
{
    public ScanResult Scan { get; init; } = null!;
    public string? BaselineName { get; init; }
    public DateTime? BaselineTakenAt { get; init; }
    /// <summary>Raporda gösterilecek satırlar (farklar ya da tüm kayıtlar, filtreler uygulanmış).</summary>
    public List<DiffItem> Items { get; init; } = new();
}

public static class Json
{
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter() },
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };
}

public static class Reports
{
    private static readonly char[] FormulaStarts = { '=', '+', '-', '@', '\t', '\r', '\n' };

    /// <summary>CSV hücresi: her zaman tırnaklanır; formül enjeksiyonuna karşı tehlikeli ilk karakterin önüne ' eklenir.</summary>
    public static string CsvCell(string? s)
    {
        s ??= "";
        if (s.Length > 0 && FormulaStarts.Contains(s[0])) s = "'" + s;
        return "\"" + s.Replace("\"", "\"\"") + "\"";
    }

    public static string ToCsv(ReportData d)
    {
        var sb = new StringBuilder();
        string[] header = { "Fark", "Seviye", "Kategori", "Ad", "Konum", "Komut", "Hedef", "Var", "SHA256", "İmza", "İmzalayan", "Şirket", "Sürüm", "Oluşturma", "Değişiklik", "Kullanıcı", "Ayrıntı", "Nedenler" };
        sb.AppendLine(string.Join(";", header.Select(CsvCell)));
        foreach (var i in d.Items)
        {
            var e = i.Entry;
            sb.AppendLine(string.Join(";", new[]
            {
                i.KindText, e.Severity.Tr(), e.Category, e.Name, e.Location, e.Command, e.ImagePath, e.Exists ? "Evet" : "Hayır",
                e.Sha256, e.Signature.Tr(), e.Signer, e.Company, e.FileVersion, Fmt(e.Created), Fmt(e.Modified), e.User,
                e.Details, (i.ChangeNote != null ? i.ChangeNote + "; " : "") + e.ReasonsText,
            }.Select(CsvCell)));
        }
        return sb.ToString();
    }

    public static string ToJson(ReportData d) => JsonSerializer.Serialize(new
    {
        d.Scan.Machine, d.Scan.User, d.Scan.Elevated, d.Scan.TakenAt, d.Scan.ToolVersion,
        Baseline = d.BaselineName, d.BaselineTakenAt, d.Scan.Warnings,
        Items = d.Items.Select(i => new { Diff = i.Kind, i.ChangeNote, i.Entry }),
    }, Json.Options);

    private static string Fmt(DateTime? t) => t?.ToString("yyyy-MM-dd HH:mm") ?? "";

    private static string Summary(ReportData d) =>
        $"Toplam {d.Items.Count} satır — Yüksek: {d.Items.Count(i => i.Entry.Severity == Severity.High)}, " +
        $"Orta: {d.Items.Count(i => i.Entry.Severity == Severity.Medium)}, Düşük: {d.Items.Count(i => i.Entry.Severity == Severity.Low)}, " +
        $"Bilgi: {d.Items.Count(i => i.Entry.Severity == Severity.Info)}";

    private const string Disclaimer = "Bu rapor salt okunur bir envanterdir. Sezgisel işaretler incelemeye değer noktaları gösterir; araç bir kaydın zararlı olduğuna karar vermez.";

    public static string ToMarkdown(ReportData d)
    {
        static string M(string? s) => (s ?? "").Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");
        var sb = new StringBuilder();
        sb.AppendLine("# Crypton Persistence Scanner raporu").AppendLine();
        sb.AppendLine($"- Makine: **{M(d.Scan.Machine)}**, kullanıcı: {M(d.Scan.User)}, yönetici: {(d.Scan.Elevated ? "Evet" : "Hayır (kısıtlı kapsam)")}");
        sb.AppendLine($"- Tarama: {d.Scan.TakenAt:yyyy-MM-dd HH:mm}, sürüm {M(d.Scan.ToolVersion)}");
        sb.AppendLine(d.BaselineName != null ? $"- Referans: {M(d.BaselineName)} ({Fmt(d.BaselineTakenAt)}) — yalnızca farklar" : "- Referans: yok — tüm kayıtlar");
        sb.AppendLine($"- {Summary(d)}").AppendLine().AppendLine($"> {Disclaimer}").AppendLine();
        sb.AppendLine("| Fark | Seviye | Kategori | Ad | Hedef / Komut | İmza | Nedenler |");
        sb.AppendLine("|---|---|---|---|---|---|---|");
        foreach (var i in d.Items)
        {
            var e = i.Entry;
            sb.AppendLine($"| {i.KindText} | {e.Severity.Tr()} | {M(e.Category)} | {M(e.Name)} | `{M(e.ImagePath ?? e.Command)}` | {M(e.SignatureText)} | {M((i.ChangeNote != null ? i.ChangeNote + "; " : "") + e.ReasonsText)} |");
        }
        if (d.Scan.Warnings.Count > 0)
        {
            sb.AppendLine().AppendLine("## Uyarılar (okunamayan konumlar)").AppendLine();
            foreach (var w in d.Scan.Warnings) sb.AppendLine("- " + M(w));
        }
        return sb.ToString();
    }

    public static string ToHtml(ReportData d)
    {
        static string H(string? s) => WebUtility.HtmlEncode(s ?? "");
        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\"><title>Crypton Persistence Scanner raporu</title>");
        sb.AppendLine("<style>body{background:#121315;color:#E6E8EC;font-family:Segoe UI,sans-serif;margin:24px}h1{color:#A6FF00}table{border-collapse:collapse;width:100%;font-size:13px}" +
                      "th,td{border-bottom:1px solid #30333A;padding:6px 8px;text-align:left;vertical-align:top}th{background:#222428;color:#9CA1AA}code{color:#C8D0DA;word-break:break-all}" +
                      ".High{color:#FF6B5E;font-weight:600}.Medium{color:#FFC04D}.Low{color:#9CA1AA}.Info{color:#6C717A}.note{color:#9CA1AA}</style></head><body>");
        sb.AppendLine("<h1>Crypton Persistence Scanner raporu</h1><ul>");
        sb.AppendLine($"<li>Makine: <b>{H(d.Scan.Machine)}</b>, kullanıcı: {H(d.Scan.User)}, yönetici: {(d.Scan.Elevated ? "Evet" : "Hayır (kısıtlı kapsam)")}</li>");
        sb.AppendLine($"<li>Tarama: {d.Scan.TakenAt:yyyy-MM-dd HH:mm}, sürüm {H(d.Scan.ToolVersion)}</li>");
        sb.AppendLine(d.BaselineName != null ? $"<li>Referans: {H(d.BaselineName)} ({Fmt(d.BaselineTakenAt)}) — yalnızca farklar</li>" : "<li>Referans: yok — tüm kayıtlar</li>");
        sb.AppendLine($"<li>{H(Summary(d))}</li></ul><p class=\"note\">{H(Disclaimer)}</p>");
        sb.AppendLine("<table><tr><th>Fark</th><th>Seviye</th><th>Kategori</th><th>Ad</th><th>Konum</th><th>Hedef / Komut</th><th>İmza</th><th>Nedenler</th></tr>");
        foreach (var i in d.Items)
        {
            var e = i.Entry;
            sb.AppendLine($"<tr><td>{H(i.KindText)}</td><td class=\"{e.Severity}\">{H(e.Severity.Tr())}</td><td>{H(e.Category)}</td><td>{H(e.Name)}</td>" +
                          $"<td><code>{H(e.Location)}</code></td><td><code>{H(e.ImagePath)}</code><br><span class=\"note\">{H(e.Command)}</span></td>" +
                          $"<td>{H(e.SignatureText)}</td><td>{H((i.ChangeNote != null ? i.ChangeNote + "; " : "") + e.ReasonsText)}</td></tr>");
        }
        sb.AppendLine("</table>");
        if (d.Scan.Warnings.Count > 0)
        {
            sb.AppendLine("<h2>Uyarılar (okunamayan konumlar)</h2><ul>");
            foreach (var w in d.Scan.Warnings) sb.AppendLine($"<li>{H(w)}</li>");
            sb.AppendLine("</ul>");
        }
        sb.AppendLine("</body></html>");
        return sb.ToString();
    }

    public static void Write(ReportData d, string path)
    {
        var ext = Path.GetExtension(path).ToLowerInvariant();
        var text = ext switch
        {
            ".md" => ToMarkdown(d),
            ".html" or ".htm" => ToHtml(d),
            ".csv" => ToCsv(d),
            ".json" => ToJson(d),
            _ => throw new ArgumentException("Desteklenmeyen rapor biçimi (md, html, csv, json): " + ext),
        };
        var dir = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(path, text, new UTF8Encoding(true));
    }
}
