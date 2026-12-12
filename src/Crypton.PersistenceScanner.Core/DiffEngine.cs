using System.Text.RegularExpressions;

namespace Crypton.PersistenceScanner.Core;

public enum DiffKind { Same, New, Changed, Removed }

public sealed class DiffItem
{
    public DiffKind Kind { get; init; }
    /// <summary>Güncel kayıt (Kaldırıldı için referanstaki kayıt).</summary>
    public PersistenceEntry Entry { get; init; } = null!;
    public PersistenceEntry? Previous { get; init; }
    public string? ChangeNote { get; init; }

    public string KindText => Kind switch
    {
        DiffKind.New => "Yeni",
        DiffKind.Changed => "Değişti",
        DiffKind.Removed => "Kaldırıldı",
        _ => "",
    };
}

public static class DiffEngine
{
    public static string Normalize(string? s) =>
        Regex.Replace((s ?? "").Trim().Trim('"').ToLowerInvariant(), @"\s+", " ");

    /// <summary>Fark anahtarı: kategori + konum + ad + normalize komut/yol.</summary>
    public static string KeyOf(PersistenceEntry e) =>
        string.Join("|", Normalize(e.Category), Normalize(e.Location), Normalize(e.Name), Normalize(string.IsNullOrEmpty(e.Command) ? e.ImagePath : e.Command));

    private static string IdentityOf(PersistenceEntry e) =>
        string.Join("|", Normalize(e.Category), Normalize(e.Location), Normalize(e.Name));

    /// <summary>
    /// Referans ile güncel taramayı karşılaştırır. Tam anahtar eşleşmesinde hash farkı "Değişti" olur; anahtarı
    /// eşleşmeyen ama aynı kategori/konum/ada sahip kayıtlar komut değişikliği olarak "Değişti" sayılır.
    /// </summary>
    public static List<DiffItem> Compare(IEnumerable<PersistenceEntry> baseline, IEnumerable<PersistenceEntry> current)
    {
        var result = new List<DiffItem>();
        var byKey = new Dictionary<string, Queue<PersistenceEntry>>();
        foreach (var b in baseline)
        {
            if (!byKey.TryGetValue(b.DiffKey, out var q)) byKey[b.DiffKey] = q = new Queue<PersistenceEntry>();
            q.Enqueue(b);
        }

        var unmatched = new List<PersistenceEntry>();
        foreach (var c in current)
        {
            if (byKey.TryGetValue(c.DiffKey, out var q) && q.Count > 0)
            {
                var b = q.Dequeue();
                if (!string.IsNullOrEmpty(b.Sha256) && !string.IsNullOrEmpty(c.Sha256) && !b.Sha256.Equals(c.Sha256, StringComparison.OrdinalIgnoreCase))
                    result.Add(new DiffItem { Kind = DiffKind.Changed, Entry = c, Previous = b, ChangeNote = "Dosya içeriği (SHA-256) değişti" });
                else
                    result.Add(new DiffItem { Kind = DiffKind.Same, Entry = c, Previous = b });
            }
            else unmatched.Add(c);
        }

        var leftovers = byKey.Values.SelectMany(q => q).ToList();
        var byIdentity = leftovers.GroupBy(IdentityOf).ToDictionary(g => g.Key, g => new Queue<PersistenceEntry>(g));
        var usedLeftovers = new HashSet<PersistenceEntry>();
        foreach (var c in unmatched)
        {
            if (byIdentity.TryGetValue(IdentityOf(c), out var q) && q.Count > 0)
            {
                var b = q.Dequeue();
                usedLeftovers.Add(b);
                result.Add(new DiffItem { Kind = DiffKind.Changed, Entry = c, Previous = b, ChangeNote = "Komut/yol değişti: " + b.Command });
            }
            else result.Add(new DiffItem { Kind = DiffKind.New, Entry = c });
        }
        foreach (var b in leftovers.Where(b => !usedLeftovers.Contains(b)))
            result.Add(new DiffItem { Kind = DiffKind.Removed, Entry = b });
        return result;
    }
}
