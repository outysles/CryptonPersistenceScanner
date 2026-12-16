using System.ComponentModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Data;
using System.Windows.Input;
using Crypton.PersistenceScanner.App.Mvvm;
using Crypton.PersistenceScanner.App.Services;
using Crypton.PersistenceScanner.Core;
using Microsoft.Win32;

namespace Crypton.PersistenceScanner.App.ViewModels;

public sealed class MainViewModel : ObservableObject
{
    public const string AllCategories = "Tüm kategoriler";

    private ScanResult? _scan;
    private ScanResult? _baseline;
    private string? _baselineSource;
    private List<DiffItem> _rows = new();
    private DiffItem? _selected;
    private bool _onlyDiffs;
    private bool _busy;
    private string _status = "Hazır.";
    private string _search = "";
    private string _category = AllCategories;
    private string _minSeverity = "Tümü";
    private readonly Allowlist _allow;
    private readonly AppSettings _settings;

    public MainViewModel()
    {
        _allow = Storage.LoadAllowlist();
        _settings = Storage.LoadSettings();
        Elevated = Scanner.IsElevated();
        View = CollectionViewSource.GetDefaultView(_rows);

        ScanCommand = new AsyncCommand(ScanAsync, () => !IsBusy);
        TakeBaselineCommand = new AsyncCommand(TakeBaselineAsync, () => !IsBusy);
        ImportBaselineCommand = new RelayCommand(ImportBaseline, () => !IsBusy);
        ExportBaselineCommand = new RelayCommand(ExportBaseline, () => _baseline != null);
        ClearBaselineCommand = new RelayCommand(ClearBaseline, () => _baseline != null && !IsBusy);
        ExportReportCommand = new RelayCommand(ExportReport, () => _scan != null);
        RestartAdminCommand = new RelayCommand(RestartAsAdmin);
        EditAllowlistCommand = new RelayCommand(EditAllowlist);
        ShowWarningsCommand = new RelayCommand(ShowWarnings, () => _scan?.Warnings.Count > 0);
        OpenLocationCommand = new RelayCommand(OpenLocation, () => CanOpenLocation);
        CopyPathCommand = new RelayCommand(() => Copy(Selected?.Entry.ImagePath), () => Selected?.Entry.ImagePath != null);
        CopyCommandCommand = new RelayCommand(() => Copy(Selected?.Entry.Command), () => Selected != null);
        CopyLocationCommand = new RelayCommand(() => Copy(Selected?.Entry.Location), () => Selected != null);
        AllowSignerCommand = new RelayCommand(() => AddRule(AllowRuleType.Signer, Selected?.Entry.Signer), () => Selected?.Entry.IsSigned == true && Selected.Entry.Signer != null);
        AllowPathCommand = new RelayCommand(() => AddRule(AllowRuleType.PathPrefix, Selected?.Entry.ImagePath), () => Selected?.Entry.ImagePath != null);
        AllowHashCommand = new RelayCommand(() => AddRule(AllowRuleType.Hash, Selected?.Entry.Sha256), () => Selected?.Entry.Sha256 != null);
    }

    public ICommand ScanCommand { get; }
    public ICommand TakeBaselineCommand { get; }
    public ICommand ImportBaselineCommand { get; }
    public ICommand ExportBaselineCommand { get; }
    public ICommand ClearBaselineCommand { get; }
    public ICommand ExportReportCommand { get; }
    public ICommand RestartAdminCommand { get; }
    public ICommand EditAllowlistCommand { get; }
    public ICommand ShowWarningsCommand { get; }
    public ICommand OpenLocationCommand { get; }
    public ICommand CopyPathCommand { get; }
    public ICommand CopyCommandCommand { get; }
    public ICommand CopyLocationCommand { get; }
    public ICommand AllowSignerCommand { get; }
    public ICommand AllowPathCommand { get; }
    public ICommand AllowHashCommand { get; }

    public ICollectionView View { get; private set; }
    public bool Elevated { get; }
    public string ElevationText => Elevated ? "Yönetici olarak çalışıyor — tam kapsam" : "Yönetici değil — kısıtlı kapsam";
    public string DataDir => Storage.DataDir;

    public bool IsBusy
    {
        get => _busy;
        private set { if (Set(ref _busy, value)) CommandManager.InvalidateRequerySuggested(); }
    }

    public string Status { get => _status; private set => Set(ref _status, value); }

    public bool HasBaseline => _baseline != null;
    public string BaselineText => _baseline == null
        ? "Referans yok — tüm kayıtlar gösteriliyor."
        : $"Referans: {_baselineSource} — {_baseline.Machine}, {_baseline.TakenAt:yyyy-MM-dd HH:mm}, {_baseline.Entries.Count} kayıt";

    public bool OnlyDiffs
    {
        get => _onlyDiffs;
        set { if (Set(ref _onlyDiffs, value)) { Raise(nameof(ShowAll)); Rebuild(); } }
    }

    public bool ShowAll
    {
        get => !_onlyDiffs;
        set => OnlyDiffs = !value;
    }

    public bool HideMicrosoft
    {
        get => _allow.HideMicrosoftSigned;
        set
        {
            if (_allow.HideMicrosoftSigned == value) return;
            _allow.HideMicrosoftSigned = value;
            Storage.SaveAllowlist(_allow);
            Raise();
            Rebuild();
        }
    }

    public string RecentDays
    {
        get => _settings.RecentDays.ToString();
        set
        {
            if (!int.TryParse(value, out var n) || n < 0 || n > 3650) return;
            _settings.RecentDays = n;
            Storage.SaveSettings(_settings);
            Raise();
        }
    }

    public string SearchText
    {
        get => _search;
        set { if (Set(ref _search, value)) View.Refresh(); }
    }

    public List<string> CategoryOptions { get; } = new[] { AllCategories }.Concat(typeof(Categories).GetFields().Select(f => (string)f.GetValue(null)!)).ToList();

    public string SelectedCategory
    {
        get => _category;
        set { if (Set(ref _category, value)) { View.Refresh(); RaiseSummary(); } }
    }

    public List<string> SeverityOptions { get; } = new() { "Tümü", "Düşük ve üstü", "Orta ve üstü", "Yalnızca Yüksek" };

    public string MinSeverity
    {
        get => _minSeverity;
        set { if (Set(ref _minSeverity, value)) { View.Refresh(); RaiseSummary(); } }
    }

    public DiffItem? Selected
    {
        get => _selected;
        set { if (Set(ref _selected, value)) Raise(nameof(HasSelection)); }
    }

    public bool HasSelection => _selected != null;

    public string Summary
    {
        get
        {
            if (_scan == null) return "Henüz tarama yapılmadı.";
            return $"Gösterilen {ShownCount} / {_scan.Entries.Count} kayıt";
        }
    }

    public bool HasScan => _scan != null;
    public int ShownCount => _scan == null ? 0 : View.Cast<DiffItem>().Count();
    public string ShownText => _scan == null ? "Henüz tarama yapılmadı." : $"Gösterilen {ShownCount} / {_scan.Entries.Count}";
    public int HighCount => CountSev(Severity.High);
    public int MediumCount => CountSev(Severity.Medium);
    public int LowCount => CountSev(Severity.Low);
    public int NewCount => CountKind(DiffKind.New);
    public int ChangedCount => CountKind(DiffKind.Changed);
    public int RemovedCount => CountKind(DiffKind.Removed);

    public string WarningsText => _scan == null || _scan.Warnings.Count == 0 ? "" : $"{_scan.Warnings.Count} uyarı (okunamayan konumlar)";

    private int CountSev(Severity s) => _scan == null ? 0 : View.Cast<DiffItem>().Count(r => r.Entry.Severity == s);
    private int CountKind(DiffKind k) => _scan == null || _baseline == null ? 0 : View.Cast<DiffItem>().Count(r => r.Kind == k);

    public void Start()
    {
        if (File.Exists(Storage.BaselinePath))
        {
            try { SetBaseline(Storage.LoadScan(Storage.BaselinePath), "kayıtlı referans"); }
            catch (Exception ex) { Status = "Kayıtlı referans okunamadı: " + ex.Message; }
        }
        ScanCommand.Execute(null);
    }

    private async Task ScanAsync()
    {
        IsBusy = true;
        try
        {
            var progress = new Progress<string>(s => Status = s);
            var opt = new HeuristicOptions { RecentDays = _settings.RecentDays };
            _scan = await Task.Run(() => Scanner.Scan(opt, progress));
            Status = $"Tarama tamamlandı: {_scan.TakenAt:HH:mm:ss}, {_scan.Entries.Count} kayıt.";
            Raise(nameof(WarningsText));
            Rebuild();
        }
        finally { IsBusy = false; }
    }

    private async Task TakeBaselineAsync()
    {
        if (_baseline != null && !Dialogs.Confirm("Referans al", "Mevcut referansın yerine güncel tarama referans olarak kaydedilecek. Devam edilsin mi?", "Referans al"))
            return;
        if (_scan == null) await ScanAsync();
        if (_scan == null) return;
        Storage.SaveScan(_scan, Storage.BaselinePath);
        SetBaseline(_scan, "kayıtlı referans");
        Status = "Referans kaydedildi: " + Storage.BaselinePath;
    }

    private void SetBaseline(ScanResult? b, string? source)
    {
        _baseline = b;
        _baselineSource = source;
        Raise(nameof(HasBaseline));
        Raise(nameof(BaselineText));
        OnlyDiffs = b != null;
        Rebuild();
    }

    private void ImportBaseline()
    {
        var dlg = new OpenFileDialog { Filter = "Referans (*.json)|*.json", Title = "Referans içe aktar" };
        if (dlg.ShowDialog() != true) return;
        var b = Storage.LoadScan(dlg.FileName);
        if (Dialogs.Confirm("Referans içe aktar", $"{b.Machine} makinesinde {b.TakenAt:yyyy-MM-dd HH:mm} tarihinde alınmış {b.Entries.Count} kayıtlık referans etkin referans olarak kaydedilsin mi?\n\n\"Vazgeç\" derseniz yalnızca bu oturumda kullanılır.", "Kaydet ve kullan"))
        {
            Storage.SaveScan(b, Storage.BaselinePath);
            SetBaseline(b, "kayıtlı referans (" + Path.GetFileName(dlg.FileName) + ")");
        }
        else SetBaseline(b, Path.GetFileName(dlg.FileName));
    }

    private void ExportBaseline()
    {
        if (_baseline == null) return;
        var dlg = new SaveFileDialog { Filter = "Referans (*.json)|*.json", FileName = $"referans-{_baseline.Machine}-{_baseline.TakenAt:yyyyMMdd}.json" };
        if (dlg.ShowDialog() != true) return;
        Storage.SaveScan(_baseline, dlg.FileName);
        Status = "Referans dışa aktarıldı: " + dlg.FileName;
    }

    private void ClearBaseline()
    {
        if (!Dialogs.Confirm("Referansı kaldır", "Etkin referans bu uygulamanın veri klasöründen silinecek (sistemde başka hiçbir şey değişmez).", "Kaldır", danger: true)) return;
        try { File.Delete(Storage.BaselinePath); } catch { }
        SetBaseline(null, null);
    }

    private void ExportReport()
    {
        if (_scan == null) return;
        var dlg = new SaveFileDialog
        {
            Filter = "HTML rapor (*.html)|*.html|Markdown (*.md)|*.md|CSV (*.csv)|*.csv|JSON (*.json)|*.json",
            FileName = $"kalicilik-raporu-{_scan.Machine}-{_scan.TakenAt:yyyyMMdd-HHmm}",
        };
        if (dlg.ShowDialog() != true) return;
        Reports.Write(new ReportData
        {
            Scan = _scan,
            BaselineName = _baseline != null ? _baselineSource : null,
            BaselineTakenAt = _baseline?.TakenAt,
            Items = View.Cast<DiffItem>().ToList(),
        }, dlg.FileName);
        Status = "Rapor yazıldı: " + dlg.FileName;
    }

    private void Rebuild()
    {
        if (_scan == null) return;
        _rows = Scanner.BuildRows(_scan, _baseline, _onlyDiffs, _allow);
        View = CollectionViewSource.GetDefaultView(_rows);
        View.Filter = Filter;
        Raise(nameof(View));
        RaiseSummary();
    }

    private void RaiseSummary()
    {
        Raise(nameof(Summary));
        Raise(nameof(HasScan));
        Raise(nameof(ShownCount));
        Raise(nameof(ShownText));
        Raise(nameof(HighCount));
        Raise(nameof(MediumCount));
        Raise(nameof(LowCount));
        Raise(nameof(NewCount));
        Raise(nameof(ChangedCount));
        Raise(nameof(RemovedCount));
    }

    private bool Filter(object o)
    {
        if (o is not DiffItem r) return false;
        var e = r.Entry;
        if (_category != AllCategories && e.Category != _category) return false;
        var min = _minSeverity switch { "Düşük ve üstü" => Severity.Low, "Orta ve üstü" => Severity.Medium, "Yalnızca Yüksek" => Severity.High, _ => Severity.Info };
        if (e.Severity < min) return false;
        if (string.IsNullOrWhiteSpace(_search)) return true;
        var q = _search.Trim();
        return new[] { e.Name, e.Command, e.ImagePath, e.Location, e.Signer, e.Company, e.Category }
            .Any(s => s?.Contains(q, StringComparison.OrdinalIgnoreCase) == true);
    }

    private bool CanOpenLocation
    {
        get
        {
            var e = Selected?.Entry;
            return e != null && ((e.Exists && e.ImagePath != null) || (e.Category == Categories.Startup && Directory.Exists(e.Location)));
        }
    }

    /// <summary>Dosyayı Gezgin'de seçili gösterir. Kayıt defteri anahtarları için Regedit açılmaz (Regedit son anahtarı kaydeder); yol panoya kopyalanır.</summary>
    private void OpenLocation()
    {
        var e = Selected?.Entry;
        if (e == null) return;
        if (e.Exists && e.ImagePath != null)
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{e.ImagePath}\"") { UseShellExecute = true });
        else if (Directory.Exists(e.Location))
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{e.Location}\"") { UseShellExecute = true });
    }

    private void Copy(string? s)
    {
        if (string.IsNullOrEmpty(s)) return;
        try { Clipboard.SetText(s); Status = "Panoya kopyalandı."; } catch { Status = "Pano kullanılamadı."; }
    }

    private void AddRule(AllowRuleType type, string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return;
        if (type == AllowRuleType.PathPrefix)
        {
            var edited = Dialogs.Input("İzin listesine ekle", "Bu yol önekiyle başlayan hedefler gizlenecek. Gerekirse klasöre kısaltın:", value);
            if (edited == null) return;
            value = edited;
        }
        if (_allow.Rules.Any(r => r.Type == type && string.Equals(r.Value, value, StringComparison.OrdinalIgnoreCase))) return;
        _allow.Rules.Add(new AllowRule { Type = type, Value = value, Note = $"{DateTime.Now:yyyy-MM-dd} {Selected?.Entry.Name}" });
        Storage.SaveAllowlist(_allow);
        Status = "İzin listesine eklendi. LOLBin bulgusu olan kayıtlar hiçbir kuralla gizlenmez.";
        Rebuild();
    }

    private void EditAllowlist()
    {
        AllowlistEditor.Show(_allow);
        Storage.SaveAllowlist(_allow);
        Raise(nameof(HideMicrosoft));
        Rebuild();
    }

    private void ShowWarnings()
    {
        if (_scan == null) return;
        Dialogs.Info("Uyarılar", string.Join("\n", _scan.Warnings.Select(w => "• " + w)));
    }

    private void RestartAsAdmin()
    {
        try
        {
            Process.Start(new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" });
            Application.Current.Shutdown();
        }
        catch (System.ComponentModel.Win32Exception) { Status = "Yönetici yükseltmesi iptal edildi."; }
    }
}
