using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;

namespace Crypton.PersistenceScanner.Core;

/// <summary>Dosya bilgisi, SHA-256, imza ve sürüm bilgisi ekler. Aynı dosya bir kez işlenir.</summary>
public sealed class Enricher
{
    private sealed record FileFacts(bool Exists, long? Size, string? Sha, SignatureStatus Sig, string? Signer, string? Company,
        string? Version, string? Description, DateTime? Created, DateTime? Modified);

    private readonly ConcurrentDictionary<string, FileFacts> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly CommandLineResolver _resolver;

    public Enricher(CommandLineResolver resolver) => _resolver = resolver;

    public void Enrich(PersistenceEntry e, string? defaultExt = null)
    {
        if (e.ImagePath == null && !e.SkipResolve && !string.IsNullOrWhiteSpace(e.Command))
        {
            var r = _resolver.Resolve(e.Command, defaultExt);
            e.ImagePath = r.Path;
            e.Wrapper = r.Wrapper;
        }
        if (string.IsNullOrEmpty(e.ImagePath) || !Path.IsPathRooted(e.ImagePath)) return;
        var f = _cache.GetOrAdd(e.ImagePath, Facts);
        e.Exists = f.Exists;
        e.Size = f.Size;
        e.Sha256 = f.Sha;
        e.Signature = f.Sig;
        e.Signer = f.Signer;
        e.Company = f.Company;
        e.FileVersion = f.Version;
        e.Description = f.Description;
        e.Created = f.Created;
        e.Modified = f.Modified;
    }

    private static FileFacts Facts(string path)
    {
        try
        {
            var fi = new FileInfo(path);
            if (!fi.Exists) return new FileFacts(false, null, null, SignatureStatus.NotChecked, null, null, null, null, null, null);
            string? sha = null;
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                sha = Convert.ToHexString(SHA256.HashData(fs));
            }
            catch { }
            var (sig, signer) = sha == null ? (SignatureStatus.NotChecked, (string?)null) : WinTrust.Verify(path);
            string? company = null, version = null, desc = null;
            try
            {
                var v = FileVersionInfo.GetVersionInfo(path);
                company = Blank(v.CompanyName);
                version = Blank(v.FileVersion);
                desc = Blank(v.FileDescription);
            }
            catch { }
            return new FileFacts(true, fi.Length, sha, sig, signer, company, version, desc, fi.CreationTime, fi.LastWriteTime);
        }
        catch
        {
            return new FileFacts(false, null, null, SignatureStatus.NotChecked, null, null, null, null, null, null);
        }
    }

    private static string? Blank(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}
