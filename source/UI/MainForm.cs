using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using NetworkDeviceFinder.Core;
using NetworkDeviceFinder.Sys;
using WUH.Shared;

namespace NetworkDeviceFinder.UI
{
    public sealed class MainForm : UtilityForm
    {
        private const string AppName = "Network Device Finder";
        private readonly bool _sample;
        private readonly StatusPanel _status;
        private readonly Label _adapterLabel;
        private readonly ComboBox _adapterBox;
        private readonly Label _range;
        private readonly Button _scanButton;
        private readonly Button _cancelButton;
        private readonly Button _copyButton;
        private readonly Button _saveButton;
        private readonly ProgressBar _bar;
        private readonly Label _phase;
        private readonly ThemedListView _list;
        private readonly Label _count;
        private List<AdapterInfo> _adapters = new List<AdapterInfo>();
        private List<Device> _devices = new List<Device>();
        private CancellationTokenSource _cts;
        private bool _scanning;

        public MainForm() : base(AppName, "Find the devices connected to your own network.", 760)
        {
            _sample = Environment.GetEnvironmentVariable("WUH_SAMPLE") != null;

            _status = NewStatusPanel();
            _status.Visible = false;
            Root.Controls.Add(_status);

            _adapterLabel = FieldLabel("Network");
            Root.Controls.Add(_adapterLabel);
            _adapterBox = new ComboBox
            {
                DropDownStyle = ComboBoxStyle.DropDownList,
                Width = S(360),
                FlatStyle = FlatStyle.Flat,
                BackColor = Theme.InputBackground,
                ForeColor = Theme.Text,
                Font = new Font("Segoe UI", 10f),
                Margin = new Padding(0, S(2), S(10), 0),
                AccessibleName = "Network adapter to scan",
            };
            _scanButton = PrimaryButton("Scan", 100);
            _cancelButton = SecondaryButton("Cancel", 96);
            _cancelButton.Enabled = false;
            _scanButton.Margin = new Padding(0, 0, S(8), 0);
            _cancelButton.Margin = Padding.Empty;
            var row = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 0, 0, S(2)) };
            row.Controls.AddRange(new Control[] { _adapterBox, _scanButton, _cancelButton });
            Root.Controls.Add(row);

            _range = new Label
            {
                AutoSize = true,
                MaximumSize = new Size(ContentWidth, 0),
                Font = new Font("Segoe UI Semibold", 9.5f),
                ForeColor = Theme.Text,
                Margin = new Padding(0, S(6), 0, S(2)),
                UseMnemonic = false,
            };
            Root.Controls.Add(_range);

            _bar = new ProgressBar { Style = ProgressBarStyle.Continuous, Height = S(6), Width = ContentWidth, Margin = new Padding(0, S(6), 0, S(2)), Visible = false };
            _phase = new Label { AutoSize = true, ForeColor = Theme.MutedText, Font = new Font("Segoe UI", 8.75f), Margin = new Padding(0, 0, 0, S(4)), UseMnemonic = false, Visible = false };
            Root.Controls.Add(_bar);
            Root.Controls.Add(_phase);

            _list = new ThemedListView(Theme)
            {
                Size = new Size(ContentWidth, S(264)),
                Margin = new Padding(0, S(6), 0, S(6)),
                AccessibleName = "Devices found",
                ShowItemToolTips = true,
            };
            _list.Columns.Add("IP address", S(106));
            _list.Columns.Add("Name", S(150));
            _list.Columns.Add("MAC address", S(132));
            _list.Columns.Add("Vendor", S(196));
            _list.Columns.Add("Label", S(96));
            _list.Columns.Add("Response", S(80));
            Root.Controls.Add(_list);

            _count = new Label { AutoSize = true, MaximumSize = new Size(ContentWidth, 0), ForeColor = Theme.MutedText, Font = new Font("Segoe UI", 8.75f), Margin = new Padding(0, 0, 0, S(4)), UseMnemonic = false };
            Root.Controls.Add(_count);
            Root.Controls.Add(HintLabel(
                "Some devices do not answer pings, for example phones that are asleep or devices with a firewall. " +
                "They can still appear here if Windows already knows them from its address table."));

            var close = SecondaryButton("Close");
            _saveButton = SecondaryButton("Save as CSV\u2026", 124);
            _copyButton = SecondaryButton("Copy list", 100);
            Root.Controls.Add(ButtonRow(close, _saveButton, _copyButton));
            Root.Controls.Add(FooterLabel(
                "Version " + Version + "  \u00B7  Copy and Save contain the real addresses and names of the devices on your network, so share them with care. " +
                "Only scan networks you own or are allowed to check. Nothing is sent over the internet."));

            _adapterBox.SelectedIndexChanged += (s, e) => OnAdapterChanged();
            _scanButton.Click += async (s, e) => await ScanAsync();
            _cancelButton.Click += (s, e) => _cts?.Cancel();
            _copyButton.Click += (s, e) => CopyList();
            _saveButton.Click += (s, e) => SaveCsv();
            close.Click += (s, e) => Close();
            AcceptButton = _scanButton;
            CancelButton = close;
            UpdateButtons();
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            LoadAdapters();
            if (_sample) { _devices = SampleData.Devices(); ShowDevices(); }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            _cts?.Cancel();
            base.OnFormClosing(e);
        }

        private AdapterInfo Selected => _adapterBox.SelectedItem as AdapterInfo;

        private void LoadAdapters()
        {
            int refused = 0;
            string why = null;
            try
            {
                _adapters = _sample
                    ? new List<AdapterInfo> { SampleData.Adapter() }
                    : AdapterChoice.Usable(Adapters.ReadActive(), out refused, out why);
            }
            catch (Exception ex) when (ex is System.Net.NetworkInformation.NetworkInformationException || ex is COMException)
            {
                _adapters = new List<AdapterInfo>();
            }
            _adapterBox.Items.Clear();
            foreach (var a in _adapters) _adapterBox.Items.Add(a);
            var several = _adapters.Count > 1;
            _adapterBox.Visible = several;
            _adapterLabel.Text = several ? "Network to scan" : (_adapters.Count == 1 ? "Network: " + _adapters[0] : "Network");
            if (_adapters.Count > 0) _adapterBox.SelectedIndex = 0;
            else
            {
                _range.Text = "";
                ShowStatus(StatusKind.Warning, refused > 0 ? "No network that can be scanned." : "You are not connected to a network.",
                    refused > 0 ? why : "Connect to Wi-Fi or a network cable, then open this app again.");
            }
            UpdateButtons();
        }

        private void OnAdapterChanged()
        {
            var a = Selected;
            if (a == null) return;
            _range.Text = a.Plan.Describe();
            if (a.Plan.Capped)
                ShowStatus(StatusKind.Info, "This network is larger than 1,022 addresses.",
                    "Only the 1,022 addresses around this PC will be scanned (a /22 block). Larger ranges are never scanned.");
            else _status.Visible = false;
            if (!_scanning && !_sample) { _devices.Clear(); ShowDevices(); _count.Text = ""; }
        }

        private void ShowStatus(StatusKind kind, string message, string detail = null)
        {
            _status.Show(kind, message, detail);
            _status.Visible = true;
        }

        private void UpdateButtons()
        {
            _scanButton.Enabled = !_scanning && Selected != null;
            _cancelButton.Enabled = _scanning;
            _adapterBox.Enabled = !_scanning;
            _copyButton.Enabled = !_scanning && _devices.Count > 0;
            _saveButton.Enabled = !_scanning && _devices.Count > 0;
        }

        private async System.Threading.Tasks.Task ScanAsync()
        {
            var adapter = Selected;
            if (adapter == null || _scanning) return;
            if (_sample) { _devices = SampleData.Devices(); ShowDevices(); return; }

            _scanning = true;
            _cts = new CancellationTokenSource();
            _status.Visible = false;
            _bar.Value = 0; _bar.Visible = true; _phase.Visible = true; _phase.Text = "Starting\u2026";
            _devices.Clear(); ShowDevices(); _count.Text = "";
            UpdateButtons();
            var progress = new Progress<ScanProgress>(p =>
            {
                _bar.Maximum = Math.Max(1, p.Total);
                _bar.Value = Math.Min(p.Done, _bar.Maximum);
                _phase.Text = p.Phase + "\u2026 " + p.Done + " of " + p.Total;
            });
            try
            {
                _devices = await NetworkScanner.ScanAsync(adapter, progress, _cts.Token);
                ShowDevices();
                if (_devices.Count <= 1) ShowStatus(StatusKind.Info, "No other devices were found.", "Check that you are on the network you meant to scan.");
                else _status.Visible = false;
            }
            catch (OperationCanceledException)
            {
                ShowStatus(StatusKind.Info, "Scan cancelled.");
            }
            catch (Exception ex) when (ex is System.Net.NetworkInformation.NetworkInformationException || ex is System.ComponentModel.Win32Exception)
            {
                ShowStatus(StatusKind.Error, "The scan could not finish.", "Windows reported a network problem (" + ex.GetType().Name + ").");
            }
            finally
            {
                _scanning = false;
                _bar.Visible = false; _phase.Visible = false;
                _cts.Dispose(); _cts = null;
                UpdateButtons();
            }
        }

        private void ShowDevices()
        {
            _list.BeginUpdate();
            _list.Items.Clear();
            foreach (var d in _devices)
            {
                var item = new ListViewItem(d.IpText) { Tag = d };
                item.SubItems.Add(d.Name);
                item.SubItems.Add(d.MacText);
                item.SubItems.Add(d.Vendor);
                item.SubItems.Add(d.Label);
                item.SubItems.Add(d.ResponseText);
                item.ToolTipText = d.IpText + (d.Name.Length > 0 ? "  " + d.Name : "") + (d.Pinged ? "" : "\nDid not answer a ping. Known from Windows' address table.");
                _list.Items.Add(item);
            }
            _list.EndUpdate();
            _list.FillLastColumn();
            if (_devices.Count > 0) _count.Text = DeviceList.Summary(_devices);
            UpdateButtons();
        }

        private void CopyList()
        {
            try { Clipboard.SetText(DeviceList.ToText(_devices)); ShowStatus(StatusKind.Success, "List copied.", "It contains the real addresses and names of your devices."); }
            catch (ExternalException) { ShowStatus(StatusKind.Warning, "Windows would not let the list be copied.", "Another program may be using the clipboard. Try again."); }
        }

        private void SaveCsv()
        {
            using (var dlg = new SaveFileDialog
            {
                Title = "Save device list (contains real addresses and names)",
                Filter = "CSV file (*.csv)|*.csv",
                FileName = "network-devices.csv",
                OverwritePrompt = true,
            })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    File.WriteAllText(dlg.FileName, DeviceList.ToCsv(_devices), new UTF8Encoding(true));
                    ShowStatus(StatusKind.Success, "Saved " + _devices.Count + " devices.", "The file contains the real addresses and names of your devices.");
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                {
                    ShowStatus(StatusKind.Error, "The file could not be saved.", "Choose another folder. (" + ex.GetType().Name + ")");
                }
            }
        }
    }
}
