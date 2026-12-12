using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using Crypton.PersistenceScanner.Core;

namespace Crypton.PersistenceScanner.App.Services;

/// <summary>İzin listesi kurallarını düzenleyen basit pencere. Yalnızca uygulamanın kendi allowlist.json dosyası değişir.</summary>
public static class AllowlistEditor
{
    public static void Show(Allowlist allow)
    {
        var w = new Window
        {
            Title = "İzin listesi",
            Width = 760,
            Height = 520,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Owner = Application.Current.MainWindow,
            ShowInTaskbar = false,
            Style = (Style)Application.Current.FindResource("CryptonWindow"),
        };
        var rules = new ObservableCollection<AllowRule>(allow.Rules);
        var root = new DockPanel { Margin = new Thickness(20) };

        var top = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
        DockPanel.SetDock(top, Dock.Top);
        top.Children.Add(new TextBlock
        {
            Text = "Eşleşen kayıtlar listede gizlenir. Güvenlik notu: LOLBin bulgusu olan kayıtlar (ör. powershell -enc) hiçbir kuralla gizlenmez.",
            Style = (Style)Application.Current.FindResource("Hint"),
        });
        var ms = new CheckBox { Content = "Microsoft imzalı kayıtları gizle (Autoruns varsayılanı gibi)", IsChecked = allow.HideMicrosoftSigned };
        top.Children.Add(ms);
        root.Children.Add(top);

        var add = new Grid { Margin = new Thickness(0, 10, 0, 0) };
        add.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(150) });
        add.ColumnDefinitions.Add(new ColumnDefinition());
        add.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        add.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        add.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var type = new ComboBox { ItemsSource = new[] { "İmzalayan", "Yol öneki", "SHA-256" }, SelectedIndex = 0, Margin = new Thickness(0, 0, 8, 0) };
        var value = new TextBox { Margin = new Thickness(0, 0, 8, 0) };
        var addBtn = new Button { Content = "Ekle", Style = (Style)Application.Current.FindResource("AccentButton") };
        var del = new Button { Content = "Seçili kuralı sil", Style = (Style)Application.Current.FindResource("DangerButton") };
        var close = new Button { Content = "Kapat", IsCancel = true, Margin = new Thickness(0) };
        Grid.SetColumn(value, 1);
        Grid.SetColumn(addBtn, 2);
        Grid.SetColumn(del, 3);
        Grid.SetColumn(close, 4);
        add.Children.Add(type);
        add.Children.Add(value);
        add.Children.Add(addBtn);
        add.Children.Add(del);
        add.Children.Add(close);
        DockPanel.SetDock(add, Dock.Bottom);
        root.Children.Add(add);

        var grid = new DataGrid { ItemsSource = rules };
        grid.Columns.Add(new DataGridTextColumn { Header = "Tür", Binding = new Binding(nameof(AllowRule.TypeText)), Width = 110 });
        grid.Columns.Add(new DataGridTextColumn { Header = "Değer", Binding = new Binding(nameof(AllowRule.Value)), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Not", Binding = new Binding(nameof(AllowRule.Note)), Width = 200 });
        root.Children.Add(grid);

        addBtn.Click += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(value.Text)) { Shake.Flag(value); return; }
            rules.Add(new AllowRule { Type = (AllowRuleType)type.SelectedIndex, Value = value.Text.Trim(), Note = DateTime.Now.ToString("yyyy-MM-dd") });
            value.Clear();
        };
        value.TextChanged += (_, _) => Shake.Clear(value);
        del.Click += (_, _) => { if (grid.SelectedItem is AllowRule r) rules.Remove(r); };
        close.Click += (_, _) => w.Close();

        w.Content = root;
        w.ShowDialog();
        allow.HideMicrosoftSigned = ms.IsChecked == true;
        allow.Rules = rules.ToList();
    }
}
