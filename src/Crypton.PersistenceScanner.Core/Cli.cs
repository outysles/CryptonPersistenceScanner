namespace Crypton.PersistenceScanner.Core;

public sealed class CliOptions
{
    public bool Scan { get; set; }
    public bool Help { get; set; }
    public bool All { get; set; }
    public string? Baseline { get; set; }
    public string? SaveBaseline { get; set; }
    public string? Allowlist { get; set; }
    public bool NoAllowlist { get; set; }
    public List<string> Reports { get; } = new();
    public int? RecentDays { get; set; }
}

public static class Cli
{
    public const int ExitOk = 0, ExitError = 1, ExitHighFindings = 2;

    public const string Usage = """
        Crypton Persistence Scanner — komut satırı (salt okunur)

          CryptonPersistenceScanner.exe --scan [seçenekler]

          --baseline <dosya>       Referansla karşılaştır; yalnızca farklar raporlanır
          --save-baseline <dosya>  Bu taramayı referans JSON olarak kaydet
          --report <yol>           Rapor yaz (.md, .html, .csv, .json); birden çok kez verilebilir
          --all                    Referans olsa bile tüm kayıtları raporla
          --allowlist <dosya>      İzin listesi JSON (varsayılan: veri klasöründeki allowlist.json)
          --no-allowlist           İzin listesi ve "Microsoft imzalılarını gizle" uygulanmaz
          --recent-days <n>        "Yakında oluşturulmuş" eşiği (gün, varsayılan 14)
          --help                   Bu yardım

        Çıkış kodu: 0 = yüksek seviyeli fark yok, 2 = yüksek seviyeli fark/kayıt var, 1 = hata.
        """;

    /// <summary>Argümanları ayrıştırır. Hata durumunda <paramref name="error"/> doldurulur.</summary>
    public static CliOptions? Parse(string[] args, out string? error)
    {
        error = null;
        var o = new CliOptions();
        for (var i = 0; i < args.Length; i++)
        {
            var a = args[i].ToLowerInvariant();
            string? Next()
            {
                if (i + 1 >= args.Length || args[i + 1].StartsWith("--")) return null;
                return args[++i];
            }
            switch (a)
            {
                case "--scan": o.Scan = true; break;
                case "--help" or "-h" or "/?": o.Help = true; break;
                case "--all": o.All = true; break;
                case "--no-allowlist": o.NoAllowlist = true; break;
                case "--baseline": o.Baseline = Next() ?? Fail(ref error, "--baseline için dosya yolu gerekli."); break;
                case "--save-baseline": o.SaveBaseline = Next() ?? Fail(ref error, "--save-baseline için dosya yolu gerekli."); break;
                case "--allowlist": o.Allowlist = Next() ?? Fail(ref error, "--allowlist için dosya yolu gerekli."); break;
                case "--report":
                {
                    var p = Next();
                    if (p == null) { Fail(ref error, "--report için dosya yolu gerekli."); break; }
                    var ext = Path.GetExtension(p).ToLowerInvariant();
                    if (ext is not (".md" or ".html" or ".htm" or ".csv" or ".json")) { Fail(ref error, "Desteklenmeyen rapor uzantısı: " + ext); break; }
                    o.Reports.Add(p);
                    break;
                }
                case "--recent-days":
                {
                    var v = Next();
                    if (int.TryParse(v, out var n) && n >= 0 && n <= 3650) o.RecentDays = n;
                    else Fail(ref error, "--recent-days 0-3650 arası bir sayı olmalı.");
                    break;
                }
                default: Fail(ref error, "Bilinmeyen argüman: " + args[i]); break;
            }
            if (error != null) return null;
        }
        if (!o.Scan && !o.Help && (o.Baseline != null || o.SaveBaseline != null || o.Reports.Count > 0)) o.Scan = true;
        return o;
    }

    private static string? Fail(ref string? error, string msg)
    {
        error ??= msg;
        return null;
    }

    public static int Run(CliOptions o, TextWriter output)
    {
        if (o.Help || !o.Scan)
        {
            output.WriteLine(Usage);
            return ExitOk;
        }
        try
        {
            var baseline = o.Baseline != null ? Storage.LoadScan(o.Baseline) : null;
            var settings = Storage.LoadSettings();
            var opt = new HeuristicOptions { RecentDays = o.RecentDays ?? settings.RecentDays };
            output.WriteLine("Tarama başlıyor (salt okunur)…");
            var scan = Scanner.Scan(opt, new Progress<string>(_ => { }));
            output.WriteLine($"{scan.Entries.Count} kayıt toplandı. Yönetici: {(scan.Elevated ? "Evet" : "Hayır (kısıtlı kapsam)")}");
            foreach (var w in scan.Warnings) output.WriteLine("Uyarı: " + w);

            if (o.SaveBaseline != null)
            {
                Storage.SaveScan(scan, o.SaveBaseline);
                output.WriteLine("Referans kaydedildi: " + o.SaveBaseline);
            }

            var allow = o.NoAllowlist ? null : Storage.LoadAllowlist(o.Allowlist);
            var rows = Scanner.BuildRows(scan, baseline, !o.All, allow);
            var data = new ReportData
            {
                Scan = scan,
                BaselineName = o.Baseline != null ? Path.GetFileName(o.Baseline) : null,
                BaselineTakenAt = baseline?.TakenAt,
                Items = rows,
            };
            foreach (var r in o.Reports)
            {
                Reports.Write(data, r);
                output.WriteLine("Rapor yazıldı: " + r);
            }

            var high = rows.Count(r => r.Entry.Severity == Severity.High && r.Kind != DiffKind.Removed
                                       && (baseline == null || r.Kind != DiffKind.Same));
            output.WriteLine(baseline != null
                ? $"Referansa göre {rows.Count(r => r.Kind != DiffKind.Same)} fark; yüksek seviyeli: {high}"
                : $"Gösterilen {rows.Count} kayıt; yüksek seviyeli: {high}");
            return high > 0 ? ExitHighFindings : ExitOk;
        }
        catch (Exception ex)
        {
            output.WriteLine("Hata: " + ex.Message);
            return ExitError;
        }
    }
}
