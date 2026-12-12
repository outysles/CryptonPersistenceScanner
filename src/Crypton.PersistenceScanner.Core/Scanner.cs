using System.Reflection;
using System.Security.Principal;
using Crypton.PersistenceScanner.Core.Collectors;

namespace Crypton.PersistenceScanner.Core;

public static class Scanner
{
    public static bool IsElevated()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    public static string ToolVersion =>
        Assembly.GetEntryAssembly()?.GetName().Version?.ToString(3) ?? typeof(Scanner).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";

    /// <summary>Yerel makinedeki kalıcılık konumlarını salt okunur olarak toplar ve zenginleştirir.</summary>
    public static ScanResult Scan(HeuristicOptions? opt = null, IProgress<string>? progress = null)
    {
        opt ??= new HeuristicOptions();
        var ctx = new CollectContext { Elevated = IsElevated() };
        if (!ctx.Elevated)
            ctx.Warn("Yönetici yetkisi olmadan çalışıyor: bazı görevler, diğer kullanıcı profilleri ve WMI abonelikleri okunamayabilir.");

        var steps = new (string Label, Action<CollectContext> Run)[]
        {
            ("Kayıt defteri konumları", RegistryCollector.Collect),
            ("Başlangıç klasörleri", StartupCollector.Collect),
            ("Zamanlanmış görevler", TaskCollector.Collect),
            ("Hizmetler ve sürücüler", ServiceCollector.Collect),
            ("WMI abonelikleri", WmiCollector.Collect),
        };
        foreach (var (label, run) in steps)
        {
            progress?.Report(label + " okunuyor…");
            try { run(ctx); }
            catch (Exception ex) { ctx.Warn($"{label} toplanamadı: {ex.Message}"); }
        }

        progress?.Report($"{ctx.Entries.Count} kayıt için dosya, imza ve hash bilgisi hesaplanıyor…");
        var enricher = new Enricher(ctx.Resolver);
        Parallel.ForEach(ctx.Entries, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(2, Environment.ProcessorCount) }, e =>
        {
            try { enricher.Enrich(e, e.ResolveHint); } catch { }
            Heuristics.Evaluate(e, opt);
        });

        return new ScanResult
        {
            Machine = Environment.MachineName,
            User = Environment.UserDomainName + "\\" + Environment.UserName,
            Elevated = ctx.Elevated,
            TakenAt = DateTime.Now,
            ToolVersion = ToolVersion,
            Entries = ctx.Entries.OrderBy(e => e.Category).ThenBy(e => e.Location).ThenBy(e => e.Name).ToList(),
            Warnings = ctx.Warnings.ToList(),
        };
    }

    /// <summary>Görünüm/rapor satırlarını üretir: referans varsa farklar (Aynı hariç), yoksa tüm kayıtlar.</summary>
    public static List<DiffItem> BuildRows(ScanResult scan, ScanResult? baseline, bool onlyDiffs, Allowlist? allow)
    {
        IEnumerable<DiffItem> rows = baseline != null
            ? DiffEngine.Compare(baseline.Entries, scan.Entries)
            : scan.Entries.Select(e => new DiffItem { Kind = DiffKind.Same, Entry = e });
        if (baseline != null && onlyDiffs) rows = rows.Where(r => r.Kind != DiffKind.Same);
        if (allow != null) rows = rows.Where(r => r.Kind == DiffKind.Removed || !allow.Hides(r.Entry));
        return rows.OrderByDescending(r => r.Entry.Severity).ThenBy(r => r.Entry.Category).ThenBy(r => r.Entry.Name).ToList();
    }
}
