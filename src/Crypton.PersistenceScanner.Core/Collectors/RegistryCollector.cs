using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Crypton.PersistenceScanner.Core.Collectors;

public sealed class CollectContext
{
    public List<PersistenceEntry> Entries { get; } = new();
    public List<string> Warnings { get; } = new();
    public bool Elevated { get; init; }
    public CommandLineResolver Resolver { get; init; } = CommandLineResolver.CreateDefault();
    public string WinDir { get; } = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

    public void Warn(string s)
    {
        lock (Warnings) if (!Warnings.Contains(s)) Warnings.Add(s);
    }

    public void Add(PersistenceEntry e)
    {
        lock (Entries) Entries.Add(e);
    }
}

internal static class Reg
{
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegQueryInfoKey(SafeRegistryHandle hKey, IntPtr lpClass, IntPtr lpcClass, IntPtr lpReserved, IntPtr lpcSubKeys,
        IntPtr lpcMaxSubKeyLen, IntPtr lpcMaxClassLen, IntPtr lpcValues, IntPtr lpcMaxValueNameLen, IntPtr lpcMaxValueLen,
        IntPtr lpcbSecurityDescriptor, out long lpftLastWriteTime);

    public static DateTime? LastWrite(RegistryKey k)
    {
        try { return RegQueryInfoKey(k.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out var ft) == 0 ? DateTime.FromFileTime(ft) : null; }
        catch { return null; }
    }

    public static RegistryKey? Open(CollectContext ctx, RegistryKey root, string sub, string label)
    {
        try { return root.OpenSubKey(sub, false); }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException)
        {
            ctx.Warn($"Erişim reddedildi: {label}\\{sub}");
            return null;
        }
        catch { return null; }
    }

    /// <summary>Değeri genişletmeden okur; çok satırlı değerleri öğelerine ayırır.</summary>
    public static IEnumerable<string> Strings(RegistryKey k, string? name)
    {
        object? v;
        try { v = k.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames); } catch { yield break; }
        switch (v)
        {
            case string s when !string.IsNullOrWhiteSpace(s): yield return s.Trim(); break;
            case string[] arr:
                foreach (var a in arr) if (!string.IsNullOrWhiteSpace(a)) yield return a.Trim();
                break;
        }
    }
}

public static class RegistryCollector
{
    private const string CV = @"Software\Microsoft\Windows\CurrentVersion";
    private const string WowCV = @"Software\Wow6432Node\Microsoft\Windows\CurrentVersion";
    private const string NT = @"Software\Microsoft\Windows NT\CurrentVersion";

    public static void Collect(CollectContext ctx)
    {
        var hklm = Registry.LocalMachine;
        foreach (var basePath in new[] { CV, WowCV })
        {
            foreach (var k in new[] { "Run", "RunOnce", "RunServices", "RunServicesOnce", @"Policies\Explorer\Run" })
                Values(ctx, hklm, "HKLM", basePath + "\\" + k, Categories.Registry, null);
            RunOnceEx(ctx, hklm, "HKLM", basePath + @"\RunOnceEx", null);
        }

        // Winlogon
        using (var wl = Reg.Open(ctx, hklm, NT + @"\Winlogon", "HKLM"))
            if (wl != null)
            {
                foreach (var v in new[] { "Userinit", "Shell", "Taskman", "AppSetup", "GinaDLL" })
                    foreach (var s in Reg.Strings(wl, v))
                        foreach (var part in s.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                            ctx.Add(Entry(Categories.Winlogon, @"HKLM\" + NT + @"\Winlogon", v, part, wl, null));
                using var notify = Reg.Open(ctx, wl, "Notify", @"HKLM\" + NT + @"\Winlogon");
                if (notify != null)
                    foreach (var n in notify.GetSubKeyNames())
                    {
                        using var nk = Reg.Open(ctx, notify, n, "Notify");
                        if (nk == null) continue;
                        foreach (var s in Reg.Strings(nk, "DllName"))
                            ctx.Add(Entry(Categories.Winlogon, @"HKLM\" + NT + @"\Winlogon\Notify\" + n, n, s, nk, null, ".dll"));
                    }
            }

        // AppInit_DLLs
        foreach (var p in new[] { NT + @"\Windows", @"Software\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows" })
        {
            using var k = Reg.Open(ctx, hklm, p, "HKLM");
            if (k == null) continue;
            foreach (var s in Reg.Strings(k, "AppInit_DLLs"))
                foreach (var dll in s.Split(new[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries))
                    ctx.Add(Entry(Categories.AppInit, @"HKLM\" + p, "AppInit_DLLs", dll, k, null, ".dll"));
        }

        // IFEO Debugger ve SilentProcessExit
        foreach (var p in new[] { NT + @"\Image File Execution Options", @"Software\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" })
            SubkeyValue(ctx, hklm, p, "Debugger", Categories.Ifeo);
        SubkeyValue(ctx, hklm, NT + @"\SilentProcessExit", "MonitorProcess", Categories.Ifeo);

        // Active Setup
        foreach (var p in new[] { @"Software\Microsoft\Active Setup\Installed Components", @"Software\Wow6432Node\Microsoft\Active Setup\Installed Components" })
            SubkeyValue(ctx, hklm, p, "StubPath", Categories.ActiveSetup);

        // LSA paketleri
        foreach (var (p, vals) in new[]
                 {
                     (@"SYSTEM\CurrentControlSet\Control\Lsa", new[] { "Authentication Packages", "Notification Packages", "Security Packages" }),
                     (@"SYSTEM\CurrentControlSet\Control\Lsa\OSConfig", new[] { "Security Packages" }),
                 })
        {
            using var k = Reg.Open(ctx, hklm, p, "HKLM");
            if (k == null) continue;
            foreach (var v in vals)
                foreach (var s in Reg.Strings(k, v))
                    if (s != "\"\"") ctx.Add(Entry(Categories.Lsa, @"HKLM\" + p + "\\" + v, s, s, k, null, ".dll"));
        }

        SubkeyValue(ctx, hklm, @"SYSTEM\CurrentControlSet\Control\Print\Monitors", "Driver", Categories.PrintMonitor, ".dll");

        using (var sm = Reg.Open(ctx, hklm, @"SYSTEM\CurrentControlSet\Control\Session Manager", "HKLM"))
            if (sm != null)
                foreach (var s in Reg.Strings(sm, "BootExecute"))
                    ctx.Add(Entry(Categories.BootExecute, @"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager", "BootExecute", s, sm, null));

        foreach (var p in new[] { @"Software\Microsoft\Command Processor", @"Software\Wow6432Node\Microsoft\Command Processor" })
            Values(ctx, hklm, "HKLM", p, Categories.CmdAutoRun, null, n => n.Equals("AutoRun", StringComparison.OrdinalIgnoreCase));
        Values(ctx, hklm, "HKLM", @"Software\Microsoft\Office test\Special\Perf", Categories.Office, null);

        CollectUserHives(ctx);
    }

    private static void CollectUserHives(CollectContext ctx)
    {
        var current = WindowsIdentity.GetCurrent().User?.Value;
        string[] sids;
        try { sids = Registry.Users.GetSubKeyNames(); }
        catch { ctx.Warn("HKEY_USERS listelenemedi."); return; }

        foreach (var sid in sids.Where(s => !s.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)))
        {
            var isCurrent = string.Equals(sid, current, StringComparison.OrdinalIgnoreCase);
            var account = AccountName(sid);
            var label = isCurrent ? "HKCU" : @"HKU\" + account;
            using var hive = Reg.Open(ctx, Registry.Users, sid, "HKU");
            if (hive == null) continue;
            var user = account;
            foreach (var basePath in new[] { CV, WowCV })
            {
                foreach (var k in new[] { "Run", "RunOnce", "RunServices", "RunServicesOnce", @"Policies\Explorer\Run" })
                    Values(ctx, hive, label, basePath + "\\" + k, Categories.Registry, user);
                RunOnceEx(ctx, hive, label, basePath + @"\RunOnceEx", user);
            }
            Values(ctx, hive, label, NT + @"\Windows", Categories.Registry, user,
                n => n.Equals("Load", StringComparison.OrdinalIgnoreCase) || n.Equals("Run", StringComparison.OrdinalIgnoreCase));
            Values(ctx, hive, label, NT + @"\Winlogon", Categories.Winlogon, user, n => n.Equals("Shell", StringComparison.OrdinalIgnoreCase));
            Values(ctx, hive, label, @"Software\Microsoft\Command Processor", Categories.CmdAutoRun, user, n => n.Equals("AutoRun", StringComparison.OrdinalIgnoreCase));
            Values(ctx, hive, label, @"Software\Microsoft\Office test\Special\Perf", Categories.Office, user);
            ComHijack(ctx, sid, label, user);
        }
    }

    /// <summary>Kullanıcının CLSID\InprocServer32 kaydı, HKLM'de de bulunan bir CLSID'yi geçersiz kılıyorsa raporlanır.</summary>
    private static void ComHijack(CollectContext ctx, string sid, string label, string user)
    {
        using var clsids = Reg.Open(ctx, Registry.Users, sid + @"_Classes\CLSID", "HKU");
        if (clsids == null) return;
        string[] names;
        try { names = clsids.GetSubKeyNames(); } catch { return; }
        foreach (var clsid in names)
        {
            using var inproc = Reg.Open(ctx, clsids, clsid + @"\InprocServer32", label);
            if (inproc == null) continue;
            using var machine = Registry.LocalMachine.OpenSubKey(@"Software\Classes\CLSID\" + clsid);
            var scrobj = Reg.Strings(inproc, null).Any(s => s.Contains("scrobj.dll", StringComparison.OrdinalIgnoreCase));
            if (machine == null && !scrobj) continue;
            foreach (var s in Reg.Strings(inproc, null))
                ctx.Add(Entry(Categories.ComHijack, $@"{label}\Software\Classes\CLSID\{clsid}\InprocServer32", clsid, s, inproc, user, ".dll"));
        }
    }

    private static string AccountName(string sid)
    {
        try { return new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value; }
        catch { return sid; }
    }

    private static void Values(CollectContext ctx, RegistryKey root, string label, string sub, string category, string? user, Func<string, bool>? filter = null)
    {
        using var k = Reg.Open(ctx, root, sub, label);
        if (k == null) return;
        string[] names;
        try { names = k.GetValueNames(); } catch { return; }
        foreach (var n in names)
        {
            if (filter != null && !filter(n)) continue;
            foreach (var s in Reg.Strings(k, n))
                ctx.Add(Entry(category, label + "\\" + sub, n.Length == 0 ? "(Varsayılan)" : n, s, k, user));
        }
    }

    private static void RunOnceEx(CollectContext ctx, RegistryKey root, string label, string sub, string? user)
    {
        using var k = Reg.Open(ctx, root, sub, label);
        if (k == null) return;
        foreach (var child in k.GetSubKeyNames())
            Values(ctx, k, label + "\\" + sub, child, Categories.Registry, user);
    }

    private static void SubkeyValue(CollectContext ctx, RegistryKey root, string sub, string valueName, string category, string? hint = null)
    {
        using var k = Reg.Open(ctx, root, sub, "HKLM");
        if (k == null) return;
        foreach (var child in k.GetSubKeyNames())
        {
            using var ck = Reg.Open(ctx, k, child, @"HKLM\" + sub);
            if (ck == null) continue;
            foreach (var s in Reg.Strings(ck, valueName))
                ctx.Add(Entry(category, $@"HKLM\{sub}\{child}", child + " → " + valueName, s, ck, null, hint));
        }
    }

    private static PersistenceEntry Entry(string category, string location, string name, string command, RegistryKey key, string? user, string? hint = null) => new()
    {
        Category = category,
        Location = location,
        Name = name,
        Command = command,
        User = user,
        KeyLastWrite = Reg.LastWrite(key),
        ResolveHint = hint,
    };
}
