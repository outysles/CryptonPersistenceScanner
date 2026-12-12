using Crypton.PersistenceScanner.Core;
using Crypton.PersistenceScanner.Core.Collectors;
using Microsoft.Win32;

namespace Crypton.PersistenceScanner.Tests;

/// <summary>Bu makinede salt okunur toplayıcı duman testleri ve HKCU Run bütünleşik testi.</summary>
public class CollectorTests
{
    [Fact]
    public void Registry_and_services_are_enumerated()
    {
        var ctx = new CollectContext();
        RegistryCollector.Collect(ctx);
        Assert.Contains(ctx.Entries, e => e.Category == Categories.Winlogon && e.Name == "Userinit");
        ServiceCollector.Collect(ctx);
        Assert.True(ctx.Entries.Count(e => e.Category == Categories.Service) > 0);
        Assert.True(ctx.Entries.Count(e => e.Category == Categories.Driver) > 0);
    }

    [Fact]
    public void Signature_check_on_system_binary()
    {
        var notepad = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\notepad.exe");
        var (status, signer) = WinTrust.Verify(notepad);
        Assert.True(status is SignatureStatus.Valid or SignatureStatus.ValidCatalog);
        Assert.Contains("Microsoft", signer ?? "");
    }

    [Fact]
    public void Unsigned_temp_file_is_unsigned()
    {
        var p = Path.Combine(Path.GetTempPath(), "cps-" + Guid.NewGuid().ToString("N") + ".exe");
        File.WriteAllText(p, "not a real program");
        try { Assert.Equal(SignatureStatus.Unsigned, WinTrust.Verify(p).Status); }
        finally { File.Delete(p); }
    }

    [Fact]
    public void Hkcu_run_value_appears_in_diff_against_baseline()
    {
        var valueName = "CryptonPSTest_" + Guid.NewGuid().ToString("N")[..8];
        var fake = @"C:\Users\Public\CryptonPSTest\" + valueName + ".exe";
        var baseline = Scanner.Scan();
        using var run = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: true)!;
        try
        {
            run.SetValue(valueName, "\"" + fake + "\" --test");
            var current = Scanner.Scan();
            var diff = DiffEngine.Compare(baseline.Entries, current.Entries);
            var item = Assert.Single(diff, d => d.Entry.Name == valueName);
            Assert.Equal(DiffKind.New, item.Kind);
            Assert.Equal(fake, item.Entry.ImagePath);
            Assert.False(item.Entry.Exists);
            Assert.StartsWith(@"HKCU\", item.Entry.Location);
            Assert.Contains(item.Entry.Findings, f => f.Text.Contains("bulunamadı"));
        }
        finally
        {
            run.DeleteValue(valueName, throwOnMissingValue: false);
        }
        Assert.Null(run.GetValue(valueName));
    }
}
