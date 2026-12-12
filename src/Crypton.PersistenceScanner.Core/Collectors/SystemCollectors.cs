using System.Management;
using Microsoft.Win32;

namespace Crypton.PersistenceScanner.Core.Collectors;

public static class StartupCollector
{
    public static void Collect(CollectContext ctx)
    {
        var folders = new List<(string Path, string? User)>
        {
            (Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "Tüm kullanıcılar"),
            (Environment.GetFolderPath(Environment.SpecialFolder.Startup), Environment.UserName),
        };
        // Diğer profillerin başlangıç klasörleri (okuma izni varsa; genellikle yalnızca yöneticiyken)
        try
        {
            var usersRoot = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))!;
            foreach (var profile in Directory.GetDirectories(usersRoot))
            {
                var p = Path.Combine(profile, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup");
                if (!folders.Any(f => f.Path.Equals(p, StringComparison.OrdinalIgnoreCase)) && SafeDirExists(p))
                    folders.Add((p, Path.GetFileName(profile)));
            }
        }
        catch { }

        foreach (var (folder, user) in folders)
        {
            if (string.IsNullOrEmpty(folder)) continue;
            string[] files;
            try { files = Directory.GetFiles(folder); }
            catch (UnauthorizedAccessException) { ctx.Warn("Erişim reddedildi: " + folder); continue; }
            catch { continue; }
            foreach (var f in files)
            {
                var name = Path.GetFileName(f);
                if (name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                var e = new PersistenceEntry { Category = Categories.Startup, Location = folder, Name = name, User = user };
                if (f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) && TryShortcut(f, out var target, out var args))
                {
                    e.Command = string.IsNullOrEmpty(args) ? Quote(target) : Quote(target) + " " + args;
                    e.Details = "Kısayol: " + f;
                }
                else
                {
                    e.Command = Quote(f);
                    e.ImagePath = f;
                }
                ctx.Add(e);
            }
        }
    }

    private static bool SafeDirExists(string p)
    {
        try { return Directory.Exists(p); } catch { return false; }
    }

    internal static string Quote(string s) => s.Contains(' ') && !s.StartsWith('"') ? "\"" + s + "\"" : s;

    private static bool TryShortcut(string lnk, out string target, out string args)
    {
        target = args = "";
        try
        {
            var t = Type.GetTypeFromProgID("WScript.Shell");
            if (t == null) return false;
            dynamic shell = Activator.CreateInstance(t)!;
            dynamic sc = shell.CreateShortcut(lnk);
            target = (string)sc.TargetPath;
            args = (string)sc.Arguments;
            return !string.IsNullOrEmpty(target);
        }
        catch { return false; }
    }
}

public static class TaskCollector
{
    public static void Collect(CollectContext ctx)
    {
        var tasks = new List<TaskInfo>();
        var comOk = false;
        try
        {
            var t = Type.GetTypeFromProgID("Schedule.Service");
            if (t != null)
            {
                dynamic svc = Activator.CreateInstance(t)!;
                svc.Connect();
                Walk(ctx, svc.GetFolder("\\"), tasks);
                comOk = true;
            }
        }
        catch { }

        var tasksDir = Path.Combine(ctx.WinDir, @"System32\Tasks");
        if (!comOk)
        {
            // Yedek yol: görev XML dosyalarını doğrudan oku
            foreach (var f in SafeFiles(tasksDir))
            {
                try { tasks.Add(TaskXmlParser.Parse(File.ReadAllText(f), f[tasksDir.Length..])); }
                catch (UnauthorizedAccessException) { ctx.Warn("Görev dosyası okunamadı (yetki): " + f); }
                catch { }
            }
        }
        else
        {
            var fileCount = SafeFiles(tasksDir).Count();
            if (fileCount > tasks.Count)
                ctx.Warn($"Zamanlanmış görevler: {fileCount} görev dosyasından {tasks.Count} tanesi okunabildi (diğerleri için yönetici yetkisi gerekir).");
        }

        foreach (var ti in tasks)
        {
            var details = $"Yazar: {ti.Author ?? "-"}; Çalıştıran: {ti.RunAs ?? "-"}{(ti.RunLevel == "HighestAvailable" ? " (en yüksek yetki)" : "")}; " +
                          $"Tetikleyiciler: {(ti.Triggers.Count == 0 ? "-" : string.Join(", ", ti.Triggers))}; Etkin: {(ti.Enabled ? "Evet" : "Hayır")}" +
                          (ti.Date is { } d ? $"; Kayıt tarihi: {d:yyyy-MM-dd}" : "");
            var name = ti.Path.Split('\\').Last();
            foreach (var a in ti.Actions)
            {
                var e = new PersistenceEntry
                {
                    Category = Categories.Task,
                    Location = ti.Path,
                    Name = name,
                    Hidden = ti.Hidden,
                    User = ti.RunAs,
                    Details = details,
                };
                if (a.Kind == "Exec")
                    e.Command = (StartupCollector.Quote(a.Command) + " " + a.Arguments).Trim();
                else if (a.Kind == "ComHandler")
                {
                    e.Command = "COM " + a.Command + (a.Arguments.Length > 0 ? " " + a.Arguments : "");
                    e.ImagePath = ComServerPath(a.Command, ctx.Resolver);
                    e.SkipResolve = true;
                }
                else { e.Command = a.Kind; e.SkipResolve = true; }
                ctx.Add(e);
            }
        }
    }

    private static void Walk(CollectContext ctx, dynamic folder, List<TaskInfo> into)
    {
        try
        {
            foreach (dynamic t in folder.GetTasks(1))
            {
                try { into.Add(TaskXmlParser.Parse((string)t.Xml, (string)t.Path)); }
                catch { }
            }
        }
        catch { ctx.Warn("Görev klasörü okunamadı: " + (string)folder.Path); }
        try
        {
            foreach (dynamic f in folder.GetFolders(0)) Walk(ctx, f, into);
        }
        catch { }
    }

    private static IEnumerable<string> SafeFiles(string dir)
    {
        var stack = new Stack<string>();
        stack.Push(dir);
        while (stack.Count > 0)
        {
            var d = stack.Pop();
            string[] files = Array.Empty<string>(), dirs = Array.Empty<string>();
            try { files = Directory.GetFiles(d); dirs = Directory.GetDirectories(d); } catch { }
            foreach (var f in files) yield return f;
            foreach (var s in dirs) stack.Push(s);
        }
    }

    internal static string? ComServerPath(string clsid, CommandLineResolver resolver)
    {
        foreach (var sub in new[] { "InprocServer32", "LocalServer32" })
        {
            try
            {
                using var k = Registry.ClassesRoot.OpenSubKey($@"CLSID\{clsid}\{sub}");
                if (k?.GetValue(null) is string s && s.Length > 0) return resolver.Resolve(s, ".dll").Path;
            }
            catch { }
        }
        return null;
    }
}

public static class ServiceCollector
{
    public static void Collect(CollectContext ctx)
    {
        using var root = Reg.Open(ctx, Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Services", "HKLM");
        if (root == null) return;
        foreach (var name in root.GetSubKeyNames())
        {
            using var k = Reg.Open(ctx, root, name, @"HKLM\SYSTEM\CurrentControlSet\Services");
            if (k == null) continue;
            if (k.GetValue("Type") is not int type || k.GetValue("Start") is not int start) continue;
            if (start == 4) continue;
            var driver = (type & 0x3) != 0;
            var service = (type & 0x30) != 0;
            if (!driver && !service) continue;

            var image = Reg.Strings(k, "ImagePath").FirstOrDefault();
            string? serviceDll = null;
            using (var p = Reg.Open(ctx, k, "Parameters", @"HKLM\SYSTEM\CurrentControlSet\Services\" + name))
                if (p != null) serviceDll = Reg.Strings(p, "ServiceDll").FirstOrDefault();

            var e = new PersistenceEntry
            {
                Category = driver ? Categories.Driver : Categories.Service,
                Location = @"HKLM\SYSTEM\CurrentControlSet\Services\" + name,
                Name = name,
                KeyLastWrite = Reg.LastWrite(k),
                User = k.GetValue("ObjectName") as string,
            };
            if (image == null && driver)
            {
                e.Command = $@"System32\drivers\{name}.sys";
                e.ImagePath = Path.Combine(ctx.WinDir, $@"System32\drivers\{name}.sys");
            }
            else if (image == null) continue;
            else e.Command = image;
            if (serviceDll != null)
            {
                e.Command += $" [ServiceDll: {serviceDll}]";
                e.ImagePath = ctx.Resolver.Locate(serviceDll, ".dll");
            }
            else if (e.ImagePath == null) e.ImagePath = ctx.Resolver.Resolve(image, driver ? ".sys" : null).Path;

            var startText = start switch { 0 => "Boot", 1 => "Sistem", 2 => "Otomatik", 3 => "İsteğe bağlı", _ => start.ToString() };
            var display = k.GetValue("DisplayName") as string;
            e.Details = $"Başlangıç: {startText}; Hesap: {e.User ?? "-"}" + (display != null && !display.StartsWith('@') ? $"; Görünen ad: {display}" : "");
            ctx.Add(e);
        }
    }
}

public static class WmiCollector
{
    public static void Collect(CollectContext ctx)
    {
        try
        {
            var scope = new ManagementScope(@"\\.\root\subscription");
            scope.Connect();
            foreach (ManagementObject o in Query(scope, "SELECT * FROM __EventFilter"))
                ctx.Add(new PersistenceEntry
                {
                    Category = Categories.Wmi,
                    Location = @"root\subscription:__EventFilter",
                    Name = S(o["Name"]),
                    Command = S(o["Query"]),
                    Details = $"__EventFilter; Ad alanı: {S(o["EventNamespace"])}",
                    SkipResolve = true,
                });
            foreach (ManagementObject o in Query(scope, "SELECT * FROM __EventConsumer"))
            {
                var cls = S(o["__CLASS"]);
                var e = new PersistenceEntry
                {
                    Category = Categories.Wmi,
                    Location = @"root\subscription:" + cls,
                    Name = S(o["Name"]),
                    Details = cls,
                };
                if (cls == "CommandLineEventConsumer")
                {
                    var tmpl = S(Prop(o, "CommandLineTemplate"));
                    var exe = S(Prop(o, "ExecutablePath"));
                    e.Command = tmpl.Length > 0 ? tmpl : exe;
                }
                else if (cls == "ActiveScriptEventConsumer")
                {
                    var file = S(Prop(o, "ScriptFileName"));
                    var text = S(Prop(o, "ScriptText"));
                    e.Command = file.Length > 0 ? file : $"[{S(Prop(o, "ScriptingEngine"))}] " + (text.Length > 300 ? text[..300] + "…" : text);
                    if (file.Length > 0) e.ImagePath = file; else e.SkipResolve = true;
                }
                else { e.Command = cls; e.SkipResolve = true; }
                ctx.Add(e);
            }
            foreach (ManagementObject o in Query(scope, "SELECT * FROM __FilterToConsumerBinding"))
                ctx.Add(new PersistenceEntry
                {
                    Category = Categories.Wmi,
                    Location = @"root\subscription:__FilterToConsumerBinding",
                    Name = S(o["Filter"]).Split('"').ElementAtOrDefault(1) ?? S(o["Filter"]),
                    Command = S(o["Filter"]) + " → " + S(o["Consumer"]),
                    Details = "__FilterToConsumerBinding",
                    SkipResolve = true,
                });
        }
        catch (ManagementException ex) when (ex.ErrorCode == ManagementStatus.AccessDenied)
        {
            ctx.Warn(@"WMI root\subscription okunamadı (erişim reddedildi; yönetici yetkisi gerekir).");
        }
        catch (UnauthorizedAccessException)
        {
            ctx.Warn(@"WMI root\subscription okunamadı (erişim reddedildi; yönetici yetkisi gerekir).");
        }
        catch (Exception ex)
        {
            ctx.Warn(@"WMI root\subscription okunamadı: " + ex.Message);
        }
    }

    private static IEnumerable<ManagementObject> Query(ManagementScope scope, string q)
    {
        using var s = new ManagementObjectSearcher(scope, new ObjectQuery(q));
        foreach (ManagementObject o in s.Get()) yield return o;
    }

    private static object? Prop(ManagementObject o, string name)
    {
        try { return o[name]; } catch { return null; }
    }

    private static string S(object? o) => o?.ToString() ?? "";
}
