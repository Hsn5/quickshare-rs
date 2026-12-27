using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Effects;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Forms = System.Windows.Forms;
using Drawing = System.Drawing;

namespace QuickShareUI
{
    public class Program
    {
        private static Mutex _singleInstanceMutex;
        private const string MutexName = "QuickShareRS_WPF_SingleInstance";
        private const string PipeName = "QuickShareRS_WPF_Wake";

        [STAThread]
        public static void Main(string[] args)
        {
            AppDomain.CurrentDomain.UnhandledException += (s, e) =>
            {
                try { File.WriteAllText(Path.Combine(Path.GetTempPath(), "quickshare_ui_crash.txt"), e.ExceptionObject.ToString()); } catch { }
            };
            try
            {
            bool createdNew;
            _singleInstanceMutex = new Mutex(true, MutexName, out createdNew);
            bool startHidden = false;
            var sendFiles = new List<string>();
            foreach (string a in args)
            {
                if (a == "--background" || a == "--hidden") startHidden = true;
                else if (a == "--send") continue;
                else if (!a.StartsWith("--") && File.Exists(a)) sendFiles.Add(Path.GetFullPath(a));
            }

            if (!createdNew)
            {
                if (sendFiles.Count > 0 || !startHidden)
                {
                    try
                    {
                        using (var client = new NamedPipeClientStream(".", PipeName, PipeDirection.Out))
                        {
                            client.Connect(600);
                            string payload = sendFiles.Count > 0
                                ? "SEND\n" + string.Join("\n", sendFiles)
                                : "SHOW";
                            byte[] msg = Encoding.UTF8.GetBytes(payload);
                            client.Write(msg, 0, msg.Length);
                            client.Flush();
                        }
                    }
                    catch { }
                }
                return;
            }

            var app = new Application();
            app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
            var win = new MainWindow(startHidden, PipeName, sendFiles.ToArray());
            if (!startHidden) win.Show();
            app.Run();
            }
            catch (Exception ex)
            {
                try { File.WriteAllText(Path.Combine(Path.GetTempPath(), "quickshare_ui_crash.txt"), ex.ToString()); } catch { }
            }
        }
    }

    public class MainWindow : Window
    {
        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        private readonly string _pipeName;
        private readonly bool _startHidden;
        private readonly string[] _initialSendFiles;
        private Process _daemonProc;
        private int _port;
        private string _token = "";
        private volatile bool _quitting = false;
        private volatile bool _reallyClose = false;

        private Forms.NotifyIcon _tray;
        private DispatcherTimer _toastTimer;

        // UI State
        private bool _lightMode = false;
        private bool _closeToTray = true;
        private bool _qrViewWifi = true;
        private int _activeTab = 0; // 0=Receive, 1=Send, 2=Settings
        private string _selectedTarget = "";
        private int _lastRecentCount = -1;
        private string _lastQrKey = "";
        private string _lastWarning = null;

        // Root & Chrome Controls
        private Grid _rootGrid;
        private Grid _darkGlowLayer;
        private Border _sidebarBorder;
        private Border _sidebarHairline;
        private TextBlock _brandTitle;
        private TextBlock _brandSub;
        private Button[] _navBtns = new Button[3];
        private Border[] _navBars = new Border[3];
        private TextBlock[] _navTexts = new TextBlock[3];
        private System.Windows.Shapes.Path[] _navIcons = new System.Windows.Shapes.Path[3];
        private Border[] _navBadges = new Border[3];
        private TextBlock[] _navBadgeTexts = new TextBlock[3];

        private Border _segThemeWrap;
        private Button _segDarkBtn;
        private Button _segLightBtn;

        private Border _statusCard;
        private System.Windows.Shapes.Ellipse _statusDot;
        private TextBlock _statusLabel;
        private TextBlock _statusAddr;
        private Border _statusPill;
        private TextBlock _statusPillText;
        private Button _statusToggleBtn;

        private TextBlock _headerTitle;
        private TextBlock _headerSub;
        private Border _toastPill;
        private TextBlock _toastText;
        private Button _headerActionBtn;

        private Grid _contentHost;
        private Grid[] _tabViews = new Grid[3];

        // Receive Tab Controls
        private Border _recvLeftCard;
        private Border _recvRightCard;
        private Border _recvTierPill;
        private TextBlock _recvTierText;
        private CheckBox _p2pApSwitch;
        private TextBlock _p2pHintText;
        private Border _qrStepWrap;
        private Button _qrStep1Btn;
        private Button _qrStep2Btn;
        private Border _qrWhiteBox;
        private Image _qrImage;
        private TextBlock _qrSubLabel;
        private Border _qrUrlPill;
        private TextBlock _qrUrlText;
        private Button _qrCopyBtn;
        private Button _qrOpenDlBtn;
        private Button _qrNextBtn;
        private StackPanel _qrActivePanel;
        private StackPanel _qrPausedPanel;
        private CheckBox _autoAcceptSwitch;
        private TextBlock _saveFolderSub;
        private StackPanel _recentListPanel;

        // Send Tab Controls
        private Border _sendLeftCard;
        private Border _sendRightCard;
        private Border _queuePill;
        private TextBlock _queuePillText;
        private Button _clearFilesBtn;
        private Border _dropZone;
        private TextBlock _dropTitle;
        private TextBlock _dropSub;
        private StackPanel _queuedFilesPanel;
        private Border _sendStageBanner;
        private TextBlock _sendStageText;
        private Button _sendFilesBtn;
        private TextBox _textInputBox;
        private Button _sendTextBtn;
        private Button _scanBtn;
        private TextBox _targetInputBox;
        private StackPanel _peersListPanel;

        // Settings Tab Controls
        private Border _settingsLeftCard;
        private Border _settingsRightCard;
        private TextBox _deviceNameBox;
        private Button _applyNameBtn;
        private CheckBox _lightModeSwitch;
        private CheckBox _closeToTraySwitch;
        private CheckBox _startupSwitch;
        private CheckBox _autoAcceptSettingsSwitch;
        private CheckBox _preferP2pSwitch;
        private CheckBox _osWifiSwitch;
        private TextBlock _settingsFolderText;
        private StackPanel _ifacesPanel;
        private Border _logConsoleBox;
        private StackPanel _logsPanel;
        private ScrollViewer _logsScroll;

        // Consent Modal
        private Grid _consentOverlay;
        private Border _consentCard;
        private TextBlock _consentFrom;
        private TextBlock _consentPin;
        private TextBlock _consentSummary;

        // Gemini AirDrop Animations & Live Transfer HUD
        private Border _auroraBar;
        private Border _transferHud;
        private System.Windows.Shapes.Path _hudArcPath;
        private System.Windows.Shapes.Ellipse _hudSpinRing;
        private System.Windows.Shapes.Ellipse _hudBurstRing;
        private TextBlock _hudPctText;
        private TextBlock _hudTitleText;
        private TextBlock _hudFileText;
        private TextBlock _hudBytesText;
        private TextBlock _hudSpeedText;
        private TextBlock _hudEtaText;
        private Border _hudBarTrack;
        private Border _hudBarFill;
        private Storyboard _hudSpinSb;
        private DispatcherTimer _hudHoldTimer;
        private bool _wasTransferActive = false;

        // AirDrop Radar Hero (Send Tab)
        private Border _radarCard;
        private TextBlock _radarStatusText;
        private Storyboard _radarSb;
        private bool _radarRunning = false;
        private bool _hudSpinRunning = false;

        // Theme Palette
        private SolidColorBrush _bgWindow, _bgSidebar, _bgCard, _bgElevated, _bgInput, _bgBtn, _bgBtnHover;
        private SolidColorBrush _borderCard, _borderSubtle, _textPrimary, _textMuted, _textFaint;
        private SolidColorBrush _accentTeal, _accentEmerald, _accentAmber, _accentCoral, _btnTextOnAccent;
        private SolidColorBrush _navActiveBg, _navActiveBorder, _peerSelectedBg;
        private SolidColorBrush _pillP2pBg, _pillLanBg, _pillOtherBg, _switchOffBg, _dropHoverBg;

        private Dictionary<string, object> _lastState;
        private bool _updatingSwitches = false;

        public MainWindow(bool startHidden, string pipeName, string[] initialSendFiles)
        {
            _startHidden = startHidden;
            _pipeName = pipeName;
            _initialSendFiles = initialSendFiles ?? new string[0];

            Title = "QuickShare RS";
            Width = 1040;
            Height = 700;
            MinWidth = 840;
            MinHeight = 560;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            FontFamily = new FontFamily("Segoe UI");
            AllowDrop = true;
            TextOptions.SetTextFormattingMode(this, TextFormattingMode.Display);
            TextOptions.SetTextRenderingMode(this, TextRenderingMode.ClearType);

            try
            {
                string icoPath = FindIconPath();
                if (icoPath != null)
                {
                    Icon = LoadBestIconFrame(icoPath);
                }
                else
                {
                    using (var exeIco = Drawing.Icon.ExtractAssociatedIcon(Process.GetCurrentProcess().MainModule.FileName))
                    {
                        if (exeIco != null)
                        {
                            Icon = Imaging.CreateBitmapSourceFromHIcon(
                                exeIco.Handle,
                                Int32Rect.Empty,
                                BitmapSizeOptions.FromEmptyOptions());
                        }
                    }
                }
            }
            catch { }

            PreviewDragOver += (s, e) =>
            {
                e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop)
                    ? DragDropEffects.Copy
                    : DragDropEffects.None;
                e.Handled = true;
            };
            Drop += async (s, e) =>
            {
                if (e.Data.GetDataPresent(DataFormats.FileDrop))
                {
                    var dropped = (string[])e.Data.GetData(DataFormats.FileDrop);
                    await AddFilesAsync(dropped);
                    SelectTab(1);
                }
            };

            Closing += (s, e) =>
            {
                if (!_reallyClose && _closeToTray)
                {
                    e.Cancel = true;
                    Hide();
                }
            };
            Closed += (s, e) => ShutdownAll();

            _toastTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(4) };
            _toastTimer.Tick += (s, e) =>
            {
                _toastTimer.Stop();
                _toastPill.Visibility = Visibility.Collapsed;
                _headerActionBtn.Visibility = Visibility.Visible;
            };

            _hudHoldTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1800) };
            _hudHoldTimer.Tick += (s, e) =>
            {
                _hudHoldTimer.Stop();
                if (!_wasTransferActive) _transferHud.Visibility = Visibility.Collapsed;
            };

            IsVisibleChanged += (s, e) => SyncAnimationVisibility();
            StateChanged += (s, e) => SyncAnimationVisibility();

            BuildResources();
            BuildVisualTree();
            ApplyPalette(false);
            SetupTray();
            StartPipeServer();

            Loaded += (s, e) => ApplyDwmChrome();
            StartDaemonAndListen();
        }

        private void ApplyDwmChrome()
        {
            try
            {
                IntPtr hwnd = new WindowInteropHelper(this).Handle;
                if (hwnd == IntPtr.Zero) return;
                int dark = _lightMode ? 0 : 1;
                DwmSetWindowAttribute(hwnd, 20, ref dark, sizeof(int));
                int corner = 2; // DWMWCP_ROUND
                DwmSetWindowAttribute(hwnd, 33, ref corner, sizeof(int));
            }
            catch { }
        }

        private string FindIconPath()
        {
            string exeDir = AppDomain.CurrentDomain.BaseDirectory;
            string[] cands = {
                Path.Combine(exeDir, "assets", "quickshare.ico"),
                Path.GetFullPath(Path.Combine(exeDir, "..", "..", "assets", "quickshare.ico")),
                Path.Combine(Directory.GetCurrentDirectory(), "assets", "quickshare.ico")
            };
            foreach (string c in cands)
            {
                if (File.Exists(c)) return c;
            }
            return null;
        }

        private string FindDaemonExe()
        {
            string exeDir = AppDomain.CurrentDomain.BaseDirectory;
            string p1 = Path.Combine(exeDir, "quickshare-rs.exe");
            if (File.Exists(p1)) return p1;
            string p2 = Path.GetFullPath(Path.Combine(exeDir, "..", "..", "target", "release", "quickshare-rs.exe"));
            if (File.Exists(p2)) return p2;
            return "quickshare-rs.exe";
        }

        private void SetupTray()
        {
            _tray = new Forms.NotifyIcon();
            _tray.Text = "QuickShare RS — Background Service";
            try
            {
                string ico = FindIconPath();
                _tray.Icon = ico != null ? new Drawing.Icon(ico) : Drawing.SystemIcons.Application;
            }
            catch
            {
                _tray.Icon = Drawing.SystemIcons.Application;
            }
            var menu = new Forms.ContextMenuStrip();
            menu.Items.Add("Open QuickShare RS", null, (s, e) => Dispatcher.Invoke(BringToFront));
            menu.Items.Add("Send Files…", null, (s, e) => Dispatcher.Invoke(async () =>
            {
                BringToFront();
                SelectTab(1);
                var dlg = new Forms.OpenFileDialog { Multiselect = true, Title = "Select files to share" };
                if (dlg.ShowDialog() == Forms.DialogResult.OK)
                {
                    await AddFilesAsync(dlg.FileNames);
                    await ApiPostAsync("/api/scan", "");
                }
            }));
            menu.Items.Add("Send Clipboard Text", null, (s, e) => Dispatcher.Invoke(async () =>
            {
                BringToFront();
                SelectTab(1);
                try
                {
                    if (Clipboard.ContainsText())
                    {
                        string clip = Clipboard.GetText();
                        if (!string.IsNullOrWhiteSpace(clip))
                        {
                            _textInputBox.Text = clip;
                            await ApiPostAsync("/api/scan", "");
                            ShowToast("Clipboard text ready to send", false);
                        }
                    }
                    else
                    {
                        ShowToast("Clipboard does not contain text", true);
                    }
                }
                catch { }
            }));
            menu.Items.Add(new Forms.ToolStripSeparator());
            menu.Items.Add("Pause / Resume Receiver", null, async (s, e) => await ToggleReceiverAsync());
            menu.Items.Add("Open Downloads", null, (s, e) => OpenDownloads());
            menu.Items.Add(new Forms.ToolStripSeparator());
            menu.Items.Add("Quit QuickShare RS", null, (s, e) => Dispatcher.Invoke(() =>
            {
                _reallyClose = true;
                Close();
                Application.Current.Shutdown();
            }));
            _tray.ContextMenuStrip = menu;
            _tray.DoubleClick += (s, e) => Dispatcher.Invoke(BringToFront);
            _tray.Visible = true;
        }

        private void BringToFront()
        {
            if (!IsVisible) Show();
            if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
            Activate();
            Topmost = true;
            Topmost = false;
            Focus();
        }

        private void StartPipeServer()
        {
            var t = new Thread(() =>
            {
                while (!_quitting)
                {
                    try
                    {
                        using (var srv = new NamedPipeServerStream(_pipeName, PipeDirection.In))
                        {
                            srv.WaitForConnection();
                            string msg = "";
                            using (var sr = new StreamReader(srv, Encoding.UTF8))
                            {
                                msg = sr.ReadToEnd();
                            }
                            if (msg.StartsWith("SEND\n"))
                            {
                                var paths = new List<string>();
                                foreach (string line in msg.Substring(5).Split('\n'))
                                {
                                    string p = line.Trim();
                                    if (!string.IsNullOrEmpty(p)) paths.Add(p);
                                }
                                Dispatcher.Invoke(async () =>
                                {
                                    BringToFront();
                                    SelectTab(1);
                                    if (paths.Count > 0)
                                    {
                                        await AddFilesAsync(paths.ToArray());
                                        var peers = _lastState != null ? _lastState["peers"] as System.Collections.ArrayList : null;
                                        if (peers == null || peers.Count == 0) await ApiPostAsync("/api/scan", "");
                                    }
                                });
                            }
                            else
                            {
                                Dispatcher.Invoke(BringToFront);
                            }
                        }
                    }
                    catch { Thread.Sleep(200); }
                }
            });
            t.IsBackground = true;
            t.Start();
        }

        private void StartDaemonAndListen()
        {
            var t = new Thread(() =>
            {
                try
                {
                    string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
                    string daemonFile = Path.Combine(appData, "QuickShareRS", "daemon.json");
                    try { if (File.Exists(daemonFile)) File.Delete(daemonFile); } catch { }

                    string exe = FindDaemonExe();
                    var psi = new ProcessStartInfo(exe, "daemon")
                    {
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        WorkingDirectory = Path.GetDirectoryName(exe) ?? AppDomain.CurrentDomain.BaseDirectory
                    };
                    _daemonProc = Process.Start(psi);

                    var ser = new JavaScriptSerializer();
                    for (int i = 0; i < 125 && !_quitting; i++)
                    {
                        if (_daemonProc == null || _daemonProc.HasExited) break;
                        if (File.Exists(daemonFile))
                        {
                            try
                            {
                                string raw = File.ReadAllText(daemonFile, Encoding.UTF8);
                                var obj = ser.Deserialize<Dictionary<string, object>>(raw);
                                if (obj != null && obj.ContainsKey("port") && obj.ContainsKey("token"))
                                {
                                    _port = Convert.ToInt32(obj["port"]);
                                    _token = obj["token"] as string ?? "";
                                    if (_port > 0 && !string.IsNullOrEmpty(_token)) break;
                                }
                            }
                            catch { }
                        }
                        Thread.Sleep(40);
                    }
                }
                catch (Exception ex)
                {
                    Dispatcher.Invoke(() => ShowToast("Daemon failed: " + ex.Message, true));
                    return;
                }

                if (_port > 0)
                {
                    Dispatcher.Invoke(async () =>
                    {
                        await RefreshStateAsync();
                        if (_initialSendFiles.Length > 0)
                        {
                            SelectTab(1);
                            await AddFilesAsync(_initialSendFiles);
                            await ApiPostAsync("/api/scan", "");
                        }
                    });
                    ListenSseLoop();
                }
                else
                {
                    Dispatcher.Invoke(() => ShowToast("Daemon did not start in time", true));
                }
            });
            t.IsBackground = true;
            t.Start();
        }

        private void ListenSseLoop()
        {
            while (!_quitting)
            {
                try
                {
                    var req = (HttpWebRequest)WebRequest.Create(
                        string.Format("http://127.0.0.1:{0}/api/events?token={1}", _port, _token));
                    req.Timeout = Timeout.Infinite;
                    req.ReadWriteTimeout = Timeout.Infinite;
                    using (var resp = (HttpWebResponse)req.GetResponse())
                    using (var reader = new StreamReader(resp.GetResponseStream()))
                    {
                        string line;
                        while (!_quitting && (line = reader.ReadLine()) != null)
                        {
                            if (line.StartsWith("data:"))
                            {
                                Dispatcher.BeginInvoke(new Action(async () => await RefreshStateAsync()));
                            }
                        }
                    }
                }
                catch
                {
                    if (_quitting) break;
                    Thread.Sleep(500);
                }
            }
        }

        private void ShutdownAll()
        {
            _quitting = true;
            if (_tray != null)
            {
                _tray.Visible = false;
                _tray.Dispose();
                _tray = null;
            }
            try
            {
                if (_port > 0)
                {
                    var req = (HttpWebRequest)WebRequest.Create(string.Format("http://127.0.0.1:{0}/api/shutdown", _port));
                    req.Method = "POST";
                    req.Headers["X-Token"] = _token;
                    req.Timeout = 500;
                    using (req.GetResponse()) { }
                }
            }
            catch { }
            try
            {
                if (_daemonProc != null && !_daemonProc.HasExited)
                {
                    if (!_daemonProc.WaitForExit(1000)) _daemonProc.Kill();
                }
            }
            catch { }
        }

        private async Task<string> ApiGetAsync(string path)
        {
            if (_port == 0) return null;
            return await Task.Run(() =>
            {
                var req = (HttpWebRequest)WebRequest.Create(string.Format("http://127.0.0.1:{0}{1}", _port, path));
                req.Method = "GET";
                req.Headers["X-Token"] = _token;
                using (var resp = (HttpWebResponse)req.GetResponse())
                using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    return sr.ReadToEnd();
                }
            });
        }

        private async Task<byte[]> ApiGetBytesAsync(string path)
        {
            if (_port == 0) return null;
            return await Task.Run(() =>
            {
                var req = (HttpWebRequest)WebRequest.Create(string.Format("http://127.0.0.1:{0}{1}", _port, path));
                req.Method = "GET";
                req.Headers["X-Token"] = _token;
                using (var resp = (HttpWebResponse)req.GetResponse())
                using (var ms = new MemoryStream())
                {
                    resp.GetResponseStream().CopyTo(ms);
                    return ms.ToArray();
                }
            });
        }

        private async Task ApiPostAsync(string path, string body)
        {
            if (_port == 0) return;
            await Task.Run(() =>
            {
                var req = (HttpWebRequest)WebRequest.Create(string.Format("http://127.0.0.1:{0}{1}", _port, path));
                req.Method = "POST";
                req.Headers["X-Token"] = _token;
                byte[] bytes = Encoding.UTF8.GetBytes(body ?? "");
                req.ContentLength = bytes.Length;
                using (var s = req.GetRequestStream())
                {
                    if (bytes.Length > 0) s.Write(bytes, 0, bytes.Length);
                }
                using (req.GetResponse()) { }
            });
        }

        private async Task RefreshStateAsync()
        {
            try
            {
                string json = await ApiGetAsync("/api/state");
                if (string.IsNullOrEmpty(json)) return;
                var ser = new JavaScriptSerializer();
                var st = ser.Deserialize<Dictionary<string, object>>(json);
                _lastState = st;
                ApplyStateToUi(st);
            }
            catch { }
        }

        private void ApplyStateToUi(Dictionary<string, object> st)
        {
            var cfg = st["config"] as Dictionary<string, object>;
            bool light = Convert.ToBoolean(cfg["light_mode"]);
            if (light != _lightMode)
            {
                ApplyPalette(light);
            }
            _closeToTray = Convert.ToBoolean(cfg["close_to_tray"]);

            bool running = Convert.ToBoolean(st["running"]);
            string addr = st["receiver_addr"] as string ?? "—";
            bool isP2p = Convert.ToBoolean(st["is_p2p"]);
            string p2pSsid = st["p2p_ssid"] as string;
            string p2pPass = st["p2p_pass"] as string;
            string qrUrl = st["qr_url"] as string;
            bool scanning = Convert.ToBoolean(st["scanning"]);
            bool sending = Convert.ToBoolean(st["sending"]);
            string sendStage = st["send_stage"] as string;
            string lastWarn = st.ContainsKey("last_warning") ? st["last_warning"] as string : null;
            if (!string.IsNullOrEmpty(lastWarn) && lastWarn != _lastWarning)
            {
                _lastWarning = lastWarn;
                ShowToast(lastWarn, true);
            }

            // Sidebar status card
            _statusDot.Fill = running ? _accentEmerald : _textFaint;
            _statusLabel.Text = running ? "Receiving" : "Paused";
            _statusAddr.Text = addr;
            _statusToggleBtn.Content = running ? "Pause" : "Start";
            if (running)
            {
                _statusPill.Visibility = Visibility.Visible;
                _statusPill.Background = isP2p ? _pillP2pBg : _pillLanBg;
                _statusPillText.Text = isP2p ? "DIRECT P2P (No Router)" : "Wi-Fi LAN (via Router)";
                _statusPillText.Foreground = isP2p ? _accentAmber : _accentTeal;
            }
            else
            {
                _statusPill.Visibility = Visibility.Collapsed;
            }

            // Receive tab
            bool hasP2pAp = !string.IsNullOrEmpty(p2pSsid);
            _recvTierPill.Background = hasP2pAp ? _pillP2pBg : _pillLanBg;
            _recvTierText.Text = hasP2pAp ? "DIRECT P2P" : "Wi-Fi LAN";
            _recvTierText.Foreground = hasP2pAp ? _accentAmber : _accentTeal;
            _p2pHintText.Text = hasP2pAp
                ? "Direct Wi-Fi radio link active — bypasses your router."
                : "Using local Wi-Fi router. Enable Direct P2P above to bypass router.";
            _p2pHintText.Foreground = hasP2pAp ? _accentAmber : _textMuted;
            _qrStepWrap.Visibility = Visibility.Collapsed;
            UpdateQrSegmentedVisual();

            if (!running || (string.IsNullOrEmpty(qrUrl) && !hasP2pAp))
            {
                _qrActivePanel.Visibility = Visibility.Collapsed;
                _qrPausedPanel.Visibility = Visibility.Visible;
            }
            else
            {
                _qrActivePanel.Visibility = Visibility.Visible;
                _qrPausedPanel.Visibility = Visibility.Collapsed;
                bool showWifi = hasP2pAp && _qrViewWifi;
                string qrKey = (showWifi ? "wifi:" + p2pSsid : "drop:" + qrUrl);
                if (qrKey != _lastQrKey)
                {
                    _lastQrKey = qrKey;
                    LoadQrBitmapAsync(showWifi ? "wifi" : "drop");
                }
                if (showWifi)
                {
                    _qrSubLabel.Text = "Scan with phone camera to join PC directly";
                    _qrSubLabel.Visibility = Visibility.Visible;
                    _qrUrlText.Text = string.Format("SSID: {0}   Pass: {1}", p2pSsid, p2pPass);
                    _qrUrlText.Foreground = _accentAmber;
                    _qrCopyBtn.Visibility = Visibility.Collapsed;
                    _qrNextBtn.Content = "Need browser upload? Show Drop Page QR →";
                    _qrNextBtn.Visibility = Visibility.Visible;
                }
                else
                {
                    _qrSubLabel.Text = hasP2pAp ? "Scan to open browser Drop Page" : "";
                    _qrSubLabel.Visibility = hasP2pAp ? Visibility.Visible : Visibility.Collapsed;
                    _qrUrlText.Text = qrUrl ?? "";
                    _qrUrlText.Foreground = _accentTeal;
                    _qrCopyBtn.Visibility = Visibility.Visible;
                    _qrNextBtn.Content = "← Back to Join Wi-Fi Direct";
                    _qrNextBtn.Visibility = hasP2pAp ? Visibility.Visible : Visibility.Collapsed;
                }
            }

            string outDir = cfg["out_dir"] as string ?? "";
            _saveFolderSub.Text = "Saving to " + outDir;
            _settingsFolderText.Text = "Save Folder: " + outDir;

            // Recent items
            var recent = st["recent"] as System.Collections.ArrayList;
            int rCount = recent != null ? recent.Count : 0;
            UpdateBadge(0, rCount);
            if (_lastRecentCount >= 0 && rCount > _lastRecentCount && recent.Count > 0)
            {
                var newest = recent[0] as Dictionary<string, object>;
                string title = newest["title"] as string ?? "";
                string sub = newest["subtitle"] as string ?? "";
                ShowToast("Received " + title, false);
                if (_tray != null) _tray.ShowBalloonTip(3000, "QuickShare RS — Received", title + " (" + sub + ")", Forms.ToolTipIcon.Info);
            }
            _lastRecentCount = rCount;
            RebuildRecentList(recent);

            // Queued files
            var qFiles = st["queued_files"] as System.Collections.ArrayList;
            int qCount = qFiles != null ? qFiles.Count : 0;
            UpdateBadge(1, qCount);
            RebuildQueuedFiles(qFiles);

            // Send stage + buttons
            _sendStageBanner.Visibility = (sending && !string.IsNullOrEmpty(sendStage)) ? Visibility.Visible : Visibility.Collapsed;
            _sendStageText.Text = sendStage ?? "";
            _sendFilesBtn.Content = sending ? "Sending…" : "Send Files";
            _sendFilesBtn.IsEnabled = !sending && qCount > 0 && !string.IsNullOrWhiteSpace(_targetInputBox.Text);
            _sendTextBtn.IsEnabled = !sending && !string.IsNullOrWhiteSpace(_textInputBox.Text) && !string.IsNullOrWhiteSpace(_targetInputBox.Text);

            // Peers
            _scanBtn.IsEnabled = !scanning;
            _scanBtn.Content = scanning ? "Scanning…" : "Scan";
            var peers = st["peers"] as System.Collections.ArrayList;
            if (string.IsNullOrWhiteSpace(_targetInputBox.Text) && peers != null && peers.Count > 0)
            {
                var first = peers[0] as Dictionary<string, object>;
                string firstAddr = first["addr"] as string ?? "";
                if (!string.IsNullOrEmpty(firstAddr))
                {
                    _targetInputBox.Text = firstAddr;
                    _selectedTarget = firstAddr;
                }
            }
            RebuildPeersList(peers);

            // Settings switches (prevent feedback loop)
            _updatingSwitches = true;
            if (!_deviceNameBox.IsKeyboardFocusWithin) _deviceNameBox.Text = cfg["device_name"] as string ?? "";
            _p2pApSwitch.IsChecked = Convert.ToBoolean(cfg["p2p_ap_enabled"]);
            _autoAcceptSwitch.IsChecked = Convert.ToBoolean(cfg["auto_accept"]);
            _autoAcceptSettingsSwitch.IsChecked = Convert.ToBoolean(cfg["auto_accept"]);
            _lightModeSwitch.IsChecked = light;
            _closeToTraySwitch.IsChecked = _closeToTray;
            _startupSwitch.IsChecked = Convert.ToBoolean(st["startup_enabled"]);
            _preferP2pSwitch.IsChecked = Convert.ToBoolean(cfg["prefer_p2p"]);
            _osWifiSwitch.IsChecked = Convert.ToBoolean(cfg["os_wifi_connect"]);
            _updatingSwitches = false;

            // Interfaces & Logs
            RebuildInterfaces(st["interfaces"] as System.Collections.ArrayList);
            RebuildLogs(st["logs"] as System.Collections.ArrayList);

            // Pending Consent Modal
            var consent = st["pending_consent"] as Dictionary<string, object>;
            if (consent != null)
            {
                _consentFrom.Text = "From: " + (consent["remote_name"] as string ?? "");
                _consentPin.Text = consent["pin"] as string ?? "";
                _consentSummary.Text = consent["summary"] as string ?? "";
                if (_consentOverlay.Visibility != Visibility.Visible)
                {
                    _consentOverlay.Visibility = Visibility.Visible;
                    AnimateConsentOpen();
                }
                BringToFront();
            }
            else
            {
                _consentOverlay.Visibility = Visibility.Collapsed;
            }

            // Live Transfer Progress & Speed HUD + AirDrop Radar
            var xfer = st.ContainsKey("active_transfer") ? st["active_transfer"] as Dictionary<string, object> : null;
            UpdateTransferHud(xfer);
            UpdateRadarState(scanning);
        }

        private async void LoadQrBitmapAsync(string kind)
        {
            try
            {
                byte[] bmpBytes = await ApiGetBytesAsync("/api/qr.bmp?kind=" + kind);
                if (bmpBytes == null || bmpBytes.Length == 0) return;
                var bi = new BitmapImage();
                using (var ms = new MemoryStream(bmpBytes))
                {
                    bi.BeginInit();
                    bi.CacheOption = BitmapCacheOption.OnLoad;
                    bi.StreamSource = ms;
                    bi.EndInit();
                    bi.Freeze();
                }
                _qrImage.Source = bi;
            }
            catch { }
        }

        private async Task ToggleReceiverAsync()
        {
            bool running = _lastState != null && Convert.ToBoolean(_lastState["running"]);
            await ApiPostAsync(running ? "/api/receiver/stop" : "/api/receiver/start", "");
        }

        private async Task AddFilesAsync(string[] newPaths)
        {
            var list = new List<string>();
            var existing = _lastState != null ? _lastState["queued_files"] as System.Collections.ArrayList : null;
            if (existing != null)
            {
                foreach (Dictionary<string, object> item in existing)
                {
                    string p = item["path"] as string;
                    if (!string.IsNullOrEmpty(p)) list.Add(p);
                }
            }
            foreach (string np in newPaths)
            {
                if (!string.IsNullOrEmpty(np) && !list.Contains(np)) list.Add(np);
            }
            await ApiPostAsync("/api/files/set", string.Join("\n", list));
        }

        private async Task SaveConfigFieldAsync(string key, string val)
        {
            if (_updatingSwitches) return;
            await ApiPostAsync("/api/config", key + "=" + val);
        }

        private void OpenDownloads()
        {
            try
            {
                var cfg = _lastState != null ? _lastState["config"] as Dictionary<string, object> : null;
                string dir = cfg != null ? cfg["out_dir"] as string : null;
                if (string.IsNullOrEmpty(dir))
                    dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
                Process.Start("explorer.exe", dir);
            }
            catch { }
        }

        private void ShowToast(string msg, bool isError)
        {
            _toastText.Text = msg.Length > 54 ? msg.Substring(0, 54) + "…" : msg;
            _toastText.Foreground = isError ? _accentCoral : _accentEmerald;
            _toastPill.BorderBrush = isError ? _accentCoral : _accentTeal;
            _toastPill.Visibility = Visibility.Visible;
            _headerActionBtn.Visibility = Visibility.Collapsed;
            _toastTimer.Stop();
            _toastTimer.Start();
        }

        // =================== THEME & VISUAL TREE ===================

        private static void Bind(FrameworkElement el, DependencyProperty prop, string key)
        {
            el.SetResourceReference(prop, key);
        }

        private void BuildResources()
        {
            ApplyBrushSet(false);
        }

        private static Color C(byte r, byte g, byte b) { return Color.FromRgb(r, g, b); }
        private static SolidColorBrush B(byte r, byte g, byte b) { return new SolidColorBrush(Color.FromRgb(r, g, b)); }

        private void ApplyBrushSet(bool light)
        {
            _lightMode = light;
            if (light)
            {
                _bgWindow = B(241, 245, 249);
                _bgSidebar = B(232, 238, 246);
                _bgCard = new SolidColorBrush(Colors.White);
                _bgElevated = B(241, 245, 249);
                _bgInput = B(241, 245, 249);
                _bgBtn = B(226, 232, 240);
                _bgBtnHover = B(203, 213, 225);
                _borderCard = B(203, 213, 225);
                _borderSubtle = B(226, 232, 240);
                _textPrimary = B(15, 23, 42);
                _textMuted = B(71, 85, 105);
                _textFaint = B(100, 116, 139);
                _accentTeal = B(26, 115, 232);    // Gemini Blue
                _accentEmerald = B(124, 58, 237); // Gemini Violet
                _accentAmber = B(190, 24, 93);    // Gemini Rose-Magenta
                _accentCoral = B(185, 28, 28);
                _btnTextOnAccent = new SolidColorBrush(Colors.White);
                _navActiveBg = B(224, 236, 255);
                _navActiveBorder = B(96, 165, 250);
                _peerSelectedBg = B(238, 242, 255);
                _pillP2pBg = B(243, 232, 255);
                _pillLanBg = B(219, 234, 254);
                _pillOtherBg = B(226, 232, 240);
                _switchOffBg = B(148, 163, 184);
                _dropHoverBg = B(238, 242, 255);
            }
            else
            {
                _bgWindow = B(19, 19, 20);
                _bgSidebar = B(24, 25, 27);
                _bgCard = new SolidColorBrush(Color.FromArgb(228, 30, 31, 34));
                _bgElevated = B(39, 41, 44);
                _bgInput = B(22, 23, 25);
                _bgBtn = B(42, 44, 48);
                _bgBtnHover = B(54, 57, 62);
                _borderCard = B(52, 54, 58);
                _borderSubtle = B(40, 42, 46);
                _textPrimary = B(236, 238, 241);
                _textMuted = B(160, 164, 172);
                _textFaint = B(112, 116, 124);
                _accentTeal = B(66, 133, 244);    // Gemini Blue
                _accentEmerald = B(167, 139, 250); // Gemini Violet
                _accentAmber = B(236, 107, 148);  // Gemini Rose
                _accentCoral = B(248, 113, 113);
                _btnTextOnAccent = new SolidColorBrush(Colors.White);
                _navActiveBg = B(38, 42, 54);
                _navActiveBorder = B(96, 148, 244);
                _peerSelectedBg = B(38, 42, 52);
                _pillP2pBg = B(48, 34, 52);
                _pillLanBg = B(32, 42, 56);
                _pillOtherBg = B(40, 42, 46);
                _switchOffBg = B(66, 69, 75);
                _dropHoverBg = B(36, 40, 50);
            }

            if (_darkGlowLayer != null)
            {
                _darkGlowLayer.Visibility = light ? Visibility.Collapsed : Visibility.Visible;
            }

            Resources["BgWindow"] = _bgWindow;
            Resources["BgSidebar"] = _bgSidebar;
            Resources["BgCard"] = _bgCard;
            Resources["BgElevated"] = _bgElevated;
            Resources["BgInput"] = _bgInput;
            Resources["BgBtn"] = _bgBtn;
            Resources["BgBtnHover"] = _bgBtnHover;
            Resources["BorderCard"] = _borderCard;
            Resources["BorderSubtle"] = _borderSubtle;
            Resources["TextPrimary"] = _textPrimary;
            Resources["TextMuted"] = _textMuted;
            Resources["TextFaint"] = _textFaint;
            Resources["AccentTeal"] = _accentTeal;
            Resources["AccentEmerald"] = _accentEmerald;
            Resources["AccentAmber"] = _accentAmber;
            Resources["AccentCoral"] = _accentCoral;
            Resources["SwitchOffBg"] = _switchOffBg;
            Resources["BtnTextOnAccent"] = _btnTextOnAccent;
        }

        private void ApplyPalette(bool light)
        {
            ApplyBrushSet(light);
            UpdateNavVisuals();
            UpdateThemeSegmentedVisual();
            UpdateQrSegmentedVisual();
            ApplyDwmChrome();
            if (_lastState != null) ApplyStateToUi(_lastState);
        }

        private Style MakeButtonStyle(bool primary)
        {
            string xaml = string.Format(@"
<Style xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
       xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'
       TargetType='Button'>
    <Setter Property='Background' Value='{{DynamicResource {0}}}'/>
    <Setter Property='Foreground' Value='{{DynamicResource {1}}}'/>
    <Setter Property='BorderBrush' Value='{{DynamicResource {2}}}'/>
    <Setter Property='BorderThickness' Value='1'/>
    <Setter Property='Padding' Value='14,7'/>
    <Setter Property='FontWeight' Value='{3}'/>
    <Setter Property='Cursor' Value='Hand'/>
    <Setter Property='Template'>
        <Setter.Value>
            <ControlTemplate TargetType='Button'>
                <Border x:Name='bd' Background='{{TemplateBinding Background}}'
                        BorderBrush='{{TemplateBinding BorderBrush}}'
                        BorderThickness='{{TemplateBinding BorderThickness}}'
                        CornerRadius='8' Padding='{{TemplateBinding Padding}}'>
                    <ContentPresenter HorizontalAlignment='Center' VerticalAlignment='Center'/>
                </Border>
                <ControlTemplate.Triggers>
                    <Trigger Property='IsMouseOver' Value='True'>
                        <Setter TargetName='bd' Property='Opacity' Value='0.88'/>
                    </Trigger>
                    <Trigger Property='IsEnabled' Value='False'>
                        <Setter TargetName='bd' Property='Opacity' Value='0.42'/>
                    </Trigger>
                </ControlTemplate.Triggers>
            </ControlTemplate>
        </Setter.Value>
    </Setter>
</Style>",
                primary ? "AccentTeal" : "BgBtn",
                primary ? "BtnTextOnAccent" : "TextPrimary",
                primary ? "AccentTeal" : "BorderSubtle",
                primary ? "SemiBold" : "Normal");
            return (Style)XamlReader.Parse(xaml);
        }

        private Style MakeSwitchStyle()
        {
            string xaml = @"
<Style xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
       xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'
       TargetType='CheckBox'>
    <Setter Property='Cursor' Value='Hand'/>
    <Setter Property='Template'>
        <Setter.Value>
            <ControlTemplate TargetType='CheckBox'>
                <Border x:Name='track' Width='40' Height='22' CornerRadius='11'
                        Background='{DynamicResource SwitchOffBg}'>
                    <Ellipse x:Name='knob' Width='16' Height='16' Fill='White'
                             HorizontalAlignment='Left' Margin='3,0,0,0'/>
                </Border>
                <ControlTemplate.Triggers>
                    <Trigger Property='IsChecked' Value='True'>
                        <Setter TargetName='track' Property='Background' Value='{DynamicResource AccentTeal}'/>
                        <Setter TargetName='knob' Property='HorizontalAlignment' Value='Right'/>
                        <Setter TargetName='knob' Property='Margin' Value='0,0,3,0'/>
                    </Trigger>
                </ControlTemplate.Triggers>
            </ControlTemplate>
        </Setter.Value>
    </Setter>
</Style>";
            return (Style)XamlReader.Parse(xaml);
        }

        private Style MakeTextBoxStyle()
        {
            string xaml = @"
<Style xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
       xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'
       TargetType='TextBox'>
    <Setter Property='Background' Value='{DynamicResource BgInput}'/>
    <Setter Property='Foreground' Value='{DynamicResource TextPrimary}'/>
    <Setter Property='CaretBrush' Value='{DynamicResource AccentTeal}'/>
    <Setter Property='BorderBrush' Value='{DynamicResource BorderCard}'/>
    <Setter Property='BorderThickness' Value='1'/>
    <Setter Property='Padding' Value='10,7'/>
    <Setter Property='Template'>
        <Setter.Value>
            <ControlTemplate TargetType='TextBox'>
                <Border x:Name='bd' Background='{TemplateBinding Background}'
                        BorderBrush='{TemplateBinding BorderBrush}'
                        BorderThickness='{TemplateBinding BorderThickness}'
                        CornerRadius='8'>
                    <ScrollViewer x:Name='PART_ContentHost' Margin='2,1'/>
                </Border>
                <ControlTemplate.Triggers>
                    <Trigger Property='IsKeyboardFocused' Value='True'>
                        <Setter TargetName='bd' Property='BorderBrush' Value='{DynamicResource AccentTeal}'/>
                    </Trigger>
                </ControlTemplate.Triggers>
            </ControlTemplate>
        </Setter.Value>
    </Setter>
</Style>";
            return (Style)XamlReader.Parse(xaml);
        }

        private void BuildVisualTree()
        {
            Resources[typeof(Button)] = MakeButtonStyle(false);
            Resources["PrimaryBtn"] = MakeButtonStyle(true);
            Resources["SwitchStyle"] = MakeSwitchStyle();
            Resources[typeof(TextBox)] = MakeTextBoxStyle();

            _rootGrid = new Grid();
            Bind(_rootGrid, Panel.BackgroundProperty, "BgWindow");
            _rootGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(228) });
            _rootGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1) });
            _rootGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            // Sidebar
            _sidebarBorder = new Border { Padding = new Thickness(14, 18, 14, 16) };
            Bind(_sidebarBorder, Border.BackgroundProperty, "BgSidebar");
            Grid.SetColumn(_sidebarBorder, 0);
            _sidebarBorder.Child = BuildSidebar();
            _rootGrid.Children.Add(_sidebarBorder);

            _sidebarHairline = new Border();
            Bind(_sidebarHairline, Border.BackgroundProperty, "BorderCard");
            Grid.SetColumn(_sidebarHairline, 1);
            _rootGrid.Children.Add(_sidebarHairline);

            // Main Right Area (with subtle ambient Gemini glow in dark mode)
            var rightShell = new Grid { ClipToBounds = true };
            Grid.SetColumn(rightShell, 2);

            _darkGlowLayer = new Grid
            {
                IsHitTestVisible = false,
                ClipToBounds = true,
                Visibility = _lightMode ? Visibility.Collapsed : Visibility.Visible
            };
            var glowTopRight = new RadialGradientBrush
            {
                Center = new Point(0.86, 0.08),
                GradientOrigin = new Point(0.86, 0.08),
                RadiusX = 0.58,
                RadiusY = 0.62
            };
            glowTopRight.GradientStops.Add(new GradientStop(Color.FromArgb(48, 66, 133, 244), 0.0));
            glowTopRight.GradientStops.Add(new GradientStop(Color.FromArgb(22, 155, 114, 203), 0.45));
            glowTopRight.GradientStops.Add(new GradientStop(Color.FromArgb(0, 19, 19, 20), 1.0));
            _darkGlowLayer.Children.Add(new Border { Background = glowTopRight });

            var glowBottomLeft = new RadialGradientBrush
            {
                Center = new Point(0.14, 0.94),
                GradientOrigin = new Point(0.14, 0.94),
                RadiusX = 0.56,
                RadiusY = 0.58
            };
            glowBottomLeft.GradientStops.Add(new GradientStop(Color.FromArgb(38, 155, 114, 203), 0.0));
            glowBottomLeft.GradientStops.Add(new GradientStop(Color.FromArgb(18, 217, 101, 112), 0.48));
            glowBottomLeft.GradientStops.Add(new GradientStop(Color.FromArgb(0, 19, 19, 20), 1.0));
            _darkGlowLayer.Children.Add(new Border { Background = glowBottomLeft });
            rightShell.Children.Add(_darkGlowLayer);

            var rightHost = new DockPanel();

            _auroraBar = new Border
            {
                Height = 3,
                Background = MakeGeminiGradient(),
                Opacity = 0.85
            };
            DockPanel.SetDock(_auroraBar, Dock.Top);
            rightHost.Children.Add(_auroraBar);

            var mainDock = new DockPanel { Margin = new Thickness(22, 16, 22, 20) };

            var header = BuildTopHeader();
            DockPanel.SetDock(header, Dock.Top);
            mainDock.Children.Add(header);

            _transferHud = BuildTransferHud();
            _transferHud.Visibility = Visibility.Collapsed;
            DockPanel.SetDock(_transferHud, Dock.Top);
            mainDock.Children.Add(_transferHud);

            _contentHost = new Grid { Margin = new Thickness(0, 14, 0, 0) };
            _tabViews[0] = BuildReceiveTab();
            _tabViews[1] = BuildSendTab();
            _tabViews[2] = BuildSettingsTab();
            for (int i = 0; i < 3; i++)
            {
                _tabViews[i].Visibility = i == 0 ? Visibility.Visible : Visibility.Collapsed;
                _tabViews[i].RenderTransform = new TranslateTransform(0, 0);
                _contentHost.Children.Add(_tabViews[i]);
            }
            mainDock.Children.Add(_contentHost);
            rightHost.Children.Add(mainDock);
            rightShell.Children.Add(rightHost);
            _rootGrid.Children.Add(rightShell);

            // Consent Overlay
            _consentOverlay = BuildConsentOverlay();
            Grid.SetColumnSpan(_consentOverlay, 3);
            _consentOverlay.Visibility = Visibility.Collapsed;
            _rootGrid.Children.Add(_consentOverlay);

            Content = _rootGrid;
        }

        private static BitmapSource LoadBestIconFrame(string icoPath)
        {
            var dec = new IconBitmapDecoder(
                new Uri(icoPath, UriKind.Absolute),
                BitmapCreateOptions.PreservePixelFormat,
                BitmapCacheOption.OnLoad);
            BitmapFrame best = null;
            foreach (var frame in dec.Frames)
            {
                if (best == null || frame.PixelWidth > best.PixelWidth)
                {
                    best = frame;
                }
            }
            if (best != null && best.CanFreeze) best.Freeze();
            return best;
        }

        private UIElement BuildSidebar()
        {
            var dock = new DockPanel();

            // Brand Header
            var brand = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(2, 0, 0, 18) };
            string icoFile = FindIconPath();
            if (icoFile != null)
            {
                var brandImg = new Image
                {
                    Width = 34,
                    Height = 34,
                    Source = LoadBestIconFrame(icoFile),
                    VerticalAlignment = VerticalAlignment.Center,
                    SnapsToDevicePixels = true,
                    UseLayoutRounding = true
                };
                RenderOptions.SetBitmapScalingMode(brandImg, BitmapScalingMode.Fant);
                brand.Children.Add(brandImg);
            }
            else
            {
                var squircle = new Border
                {
                    Width = 34,
                    Height = 34,
                    CornerRadius = new CornerRadius(9),
                    VerticalAlignment = VerticalAlignment.Center
                };
                Bind(squircle, Border.BackgroundProperty, "AccentTeal");
                var canvas = new Canvas { Width = 34, Height = 34 };
                var arrowPath = new System.Windows.Shapes.Path
                {
                    Data = Geometry.Parse("M 9,12 L 25,12 M 20,7 L 25,12 L 20,17 M 25,22 L 9,22 M 14,17 L 9,22 L 14,27"),
                    StrokeThickness = 2.0,
                    StrokeStartLineCap = PenLineCap.Round,
                    StrokeEndLineCap = PenLineCap.Round,
                    StrokeLineJoin = PenLineJoin.Round
                };
                Bind(arrowPath, System.Windows.Shapes.Shape.StrokeProperty, "BtnTextOnAccent");
                canvas.Children.Add(arrowPath);
                squircle.Child = canvas;
                brand.Children.Add(squircle);
            }
            var brandText = new StackPanel { Margin = new Thickness(10, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
            _brandTitle = new TextBlock { Text = "QuickShare RS", FontSize = 16, FontWeight = FontWeights.SemiBold };
            Bind(_brandTitle, TextBlock.ForegroundProperty, "TextPrimary");
            _brandSub = new TextBlock { Text = "NO ACCOUNT • P2P", FontSize = 10, FontWeight = FontWeights.Bold };
            Bind(_brandSub, TextBlock.ForegroundProperty, "AccentTeal");
            brandText.Children.Add(_brandTitle);
            brandText.Children.Add(_brandSub);
            brand.Children.Add(brandText);
            DockPanel.SetDock(brand, Dock.Top);
            dock.Children.Add(brand);

            // Bottom Status Card + Theme Segmented Toggle
            var bottomPanel = new StackPanel();
            DockPanel.SetDock(bottomPanel, Dock.Bottom);

            // Segmented Dark | Light
            _segThemeWrap = new Border
            {
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(9),
                Padding = new Thickness(3),
                Margin = new Thickness(0, 0, 0, 10)
            };
            Bind(_segThemeWrap, Border.BackgroundProperty, "BgInput");
            Bind(_segThemeWrap, Border.BorderBrushProperty, "BorderCard");
            var segGrid = new Grid();
            segGrid.ColumnDefinitions.Add(new ColumnDefinition());
            segGrid.ColumnDefinitions.Add(new ColumnDefinition());
            _segDarkBtn = MakeSegButton("Dark", async () => { ApplyPalette(false); await SaveConfigFieldAsync("light_mode", "false"); });
            _segLightBtn = MakeSegButton("Light", async () => { ApplyPalette(true); await SaveConfigFieldAsync("light_mode", "true"); });
            Grid.SetColumn(_segDarkBtn, 0);
            Grid.SetColumn(_segLightBtn, 1);
            segGrid.Children.Add(_segDarkBtn);
            segGrid.Children.Add(_segLightBtn);
            _segThemeWrap.Child = segGrid;
            bottomPanel.Children.Add(_segThemeWrap);

            // Status Card
            _statusCard = new Border
            {
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(11),
                Padding = new Thickness(12)
            };
            Bind(_statusCard, Border.BackgroundProperty, "BgCard");
            Bind(_statusCard, Border.BorderBrushProperty, "BorderCard");
            var stStack = new StackPanel();
            var stTop = new Grid();
            var stLeft = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _statusDot = new System.Windows.Shapes.Ellipse { Width = 8, Height = 8, Fill = _accentEmerald, Margin = new Thickness(0, 0, 7, 0) };
            _statusLabel = new TextBlock { Text = "Receiving", FontWeight = FontWeights.SemiBold, FontSize = 13 };
            Bind(_statusLabel, TextBlock.ForegroundProperty, "TextPrimary");
            stLeft.Children.Add(_statusDot);
            stLeft.Children.Add(_statusLabel);
            _statusToggleBtn = new Button { Content = "Pause", Padding = new Thickness(10, 3, 10, 3), FontSize = 11.5, HorizontalAlignment = HorizontalAlignment.Right };
            _statusToggleBtn.Click += async (s, e) => await ToggleReceiverAsync();
            stTop.Children.Add(stLeft);
            stTop.Children.Add(_statusToggleBtn);
            stStack.Children.Add(stTop);

            _statusAddr = new TextBlock
            {
                Text = "—",
                FontFamily = new FontFamily("Consolas"),
                FontSize = 11.5,
                Margin = new Thickness(0, 5, 0, 6)
            };
            Bind(_statusAddr, TextBlock.ForegroundProperty, "TextMuted");
            stStack.Children.Add(_statusAddr);

            _statusPill = new Border
            {
                Background = _pillLanBg,
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(8, 3, 8, 3),
                HorizontalAlignment = HorizontalAlignment.Left
            };
            _statusPillText = new TextBlock { Text = "Wi-Fi LAN (via Router)", FontSize = 10.5, FontWeight = FontWeights.SemiBold, Foreground = _accentTeal };
            _statusPill.Child = _statusPillText;
            stStack.Children.Add(_statusPill);
            _statusCard.Child = stStack;
            bottomPanel.Children.Add(_statusCard);
            dock.Children.Add(bottomPanel);

            // Nav Items
            var navStack = new StackPanel();
            string[] labels = { "Receive & QR", "Send", "Settings & Logs" };
            string[] geoms = {
                "M 8,2 L 8,11 M 4,7 L 8,11 L 12,7 M 2,14 L 14,14",
                "M 8,13 L 8,3 M 4,7 L 8,3 L 12,7",
                "M 2,4 L 14,4 M 2,8 L 14,8 M 2,12 L 14,12 M 5,2 L 5,6 M 11,6 L 11,10 M 7,10 L 7,14"
            };
            for (int i = 0; i < 3; i++)
            {
                int idx = i;
                var btn = new Button
                {
                    Margin = new Thickness(0, 0, 0, 4),
                    Padding = new Thickness(0),
                    HorizontalContentAlignment = HorizontalAlignment.Stretch,
                    Cursor = Cursors.Hand
                };
                btn.Template = MakeNavButtonTemplate();
                var row = new Grid { Height = 38 };
                _navBars[i] = new Border { Width = 3, Height = 20, CornerRadius = new CornerRadius(1.5), HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(3, 0, 0, 0) };
                var inner = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(14, 0, 36, 0) };
                _navIcons[i] = new System.Windows.Shapes.Path
                {
                    Data = Geometry.Parse(geoms[i]),
                    StrokeThickness = 1.6,
                    StrokeStartLineCap = PenLineCap.Round,
                    StrokeEndLineCap = PenLineCap.Round,
                    StrokeLineJoin = PenLineJoin.Round,
                    Stretch = Stretch.Uniform,
                    Width = 15,
                    Height = 15,
                    Margin = new Thickness(0, 0, 10, 0),
                    VerticalAlignment = VerticalAlignment.Center
                };
                _navTexts[i] = new TextBlock { Text = labels[i], FontSize = 13.5, VerticalAlignment = VerticalAlignment.Center };
                inner.Children.Add(_navIcons[i]);
                inner.Children.Add(_navTexts[i]);

                _navBadges[i] = new Border
                {
                    CornerRadius = new CornerRadius(9),
                    Padding = new Thickness(7, 1, 7, 1),
                    HorizontalAlignment = HorizontalAlignment.Right,
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(0, 0, 10, 0),
                    Visibility = Visibility.Collapsed
                };
                _navBadgeTexts[i] = new TextBlock { FontSize = 11, FontWeight = FontWeights.SemiBold };
                _navBadges[i].Child = _navBadgeTexts[i];

                row.Children.Add(_navBars[i]);
                row.Children.Add(inner);
                row.Children.Add(_navBadges[i]);
                btn.Content = row;
                btn.Click += (s, e) => SelectTab(idx);
                _navBtns[i] = btn;
                navStack.Children.Add(btn);
            }
            dock.Children.Add(navStack);
            return dock;
        }

        private ControlTemplate MakeNavButtonTemplate()
        {
            string xaml = @"
<ControlTemplate xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' TargetType='Button'>
    <Border Background='{TemplateBinding Background}' BorderBrush='{TemplateBinding BorderBrush}'
            BorderThickness='{TemplateBinding BorderThickness}' CornerRadius='9'>
        <ContentPresenter/>
    </Border>
</ControlTemplate>";
            return (ControlTemplate)XamlReader.Parse(xaml);
        }

        private Button MakeSegButton(string text, Action onClick)
        {
            var b = new Button
            {
                Content = text,
                FontSize = 12,
                Padding = new Thickness(6, 5, 6, 5),
                BorderThickness = new Thickness(1),
                Cursor = Cursors.Hand
            };
            b.Click += (s, e) => onClick();
            return b;
        }

        private void SelectTab(int idx)
        {
            if (_activeTab == idx && _tabViews[idx].Visibility == Visibility.Visible) return;
            _activeTab = idx;
            for (int i = 0; i < 3; i++)
            {
                _tabViews[i].Visibility = i == idx ? Visibility.Visible : Visibility.Collapsed;
            }
            try
            {
                var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
                _tabViews[idx].BeginAnimation(OpacityProperty, new DoubleAnimation(0.0, 1.0, TimeSpan.FromMilliseconds(180)) { EasingFunction = ease });
                var tt = _tabViews[idx].RenderTransform as TranslateTransform;
                if (tt != null)
                {
                    tt.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(10.0, 0.0, TimeSpan.FromMilliseconds(180)) { EasingFunction = ease });
                }
            }
            catch { }
            string[] titles = { "Receive & QR Drop", "Send Files & Text", "Settings & Activity Log" };
            string[] subs = {
                "Accept native Quick Share or scan QR from any phone",
                "Share directly to nearby Quick Share devices or via QR Drop",
                "Configure background service, direct P2P radio, and inspect stages"
            };
            _headerTitle.Text = titles[idx];
            _headerSub.Text = subs[idx];
            UpdateNavVisuals();
        }

        private void UpdateNavVisuals()
        {
            for (int i = 0; i < 3; i++)
            {
                bool active = i == _activeTab;
                _navBtns[i].Background = active ? _navActiveBg : Brushes.Transparent;
                _navBtns[i].BorderBrush = active ? _navActiveBorder : Brushes.Transparent;
                _navBtns[i].BorderThickness = new Thickness(1);
                _navBars[i].Background = active ? _accentTeal : Brushes.Transparent;
                _navTexts[i].Foreground = active ? _accentTeal : _textMuted;
                _navTexts[i].FontWeight = active ? FontWeights.SemiBold : FontWeights.Normal;
                _navIcons[i].Stroke = active ? _accentTeal : _textMuted;
                _navBadges[i].Background = _pillLanBg;
                _navBadgeTexts[i].Foreground = _accentTeal;
            }
        }

        private void UpdateBadge(int navIdx, int count)
        {
            _navBadges[navIdx].Visibility = count > 0 ? Visibility.Visible : Visibility.Collapsed;
            _navBadgeTexts[navIdx].Text = count.ToString();
        }

        private void UpdateThemeSegmentedVisual()
        {
            _segDarkBtn.Background = !_lightMode ? _navActiveBg : Brushes.Transparent;
            _segDarkBtn.BorderBrush = !_lightMode ? _navActiveBorder : Brushes.Transparent;
            _segDarkBtn.Foreground = !_lightMode ? _accentTeal : _textMuted;
            _segDarkBtn.FontWeight = !_lightMode ? FontWeights.SemiBold : FontWeights.Normal;

            _segLightBtn.Background = _lightMode ? _navActiveBg : Brushes.Transparent;
            _segLightBtn.BorderBrush = _lightMode ? _navActiveBorder : Brushes.Transparent;
            _segLightBtn.Foreground = _lightMode ? _accentTeal : _textMuted;
            _segLightBtn.FontWeight = _lightMode ? FontWeights.SemiBold : FontWeights.Normal;
        }

        private void UpdateQrSegmentedVisual()
        {
            if (_qrStep1Btn == null || _qrStep2Btn == null) return;
            _qrStep1Btn.Background = _qrViewWifi ? _navActiveBg : Brushes.Transparent;
            _qrStep1Btn.BorderBrush = _qrViewWifi ? _navActiveBorder : Brushes.Transparent;
            _qrStep1Btn.Foreground = _qrViewWifi ? _accentTeal : _textMuted;
            _qrStep1Btn.FontWeight = _qrViewWifi ? FontWeights.SemiBold : FontWeights.Normal;

            _qrStep2Btn.Background = !_qrViewWifi ? _navActiveBg : Brushes.Transparent;
            _qrStep2Btn.BorderBrush = !_qrViewWifi ? _navActiveBorder : Brushes.Transparent;
            _qrStep2Btn.Foreground = !_qrViewWifi ? _accentTeal : _textMuted;
            _qrStep2Btn.FontWeight = !_qrViewWifi ? FontWeights.SemiBold : FontWeights.Normal;
        }

        private UIElement BuildTopHeader()
        {
            var g = new Grid();
            var left = new StackPanel();
            _headerTitle = new TextBlock { Text = "Receive & QR Drop", FontSize = 20, FontWeight = FontWeights.SemiBold };
            Bind(_headerTitle, TextBlock.ForegroundProperty, "TextPrimary");
            _headerSub = new TextBlock { Text = "Accept native Quick Share or scan QR from any phone", FontSize = 12.5, Margin = new Thickness(0, 2, 0, 0) };
            Bind(_headerSub, TextBlock.ForegroundProperty, "TextMuted");
            left.Children.Add(_headerTitle);
            left.Children.Add(_headerSub);

            var right = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Center };
            _toastPill = new Border
            {
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(14),
                Padding = new Thickness(12, 5, 10, 5),
                Visibility = Visibility.Collapsed
            };
            Bind(_toastPill, Border.BackgroundProperty, "BgElevated");
            Bind(_toastPill, Border.BorderBrushProperty, "AccentTeal");
            var toastRow = new StackPanel { Orientation = Orientation.Horizontal };
            _toastText = new TextBlock { FontSize = 12, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
            var closeToast = new Button { Content = "×", Padding = new Thickness(6, 0, 6, 0), Margin = new Thickness(6, 0, 0, 0), Background = Brushes.Transparent, BorderThickness = new Thickness(0) };
            closeToast.Click += (s, e) =>
            {
                _toastTimer.Stop();
                _toastPill.Visibility = Visibility.Collapsed;
                _headerActionBtn.Visibility = Visibility.Visible;
            };
            toastRow.Children.Add(_toastText);
            toastRow.Children.Add(closeToast);
            _toastPill.Child = toastRow;

            _headerActionBtn = new Button { Content = "Open Downloads" };
            _headerActionBtn.Click += (s, e) => OpenDownloads();

            right.Children.Add(_toastPill);
            right.Children.Add(_headerActionBtn);
            g.Children.Add(left);
            g.Children.Add(right);
            return g;
        }

        private Border MakeCard()
        {
            var card = new Border
            {
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(12),
                Padding = new Thickness(20)
            };
            Bind(card, Border.BackgroundProperty, "BgCard");
            Bind(card, Border.BorderBrushProperty, "BorderCard");
            return card;
        }

        private Grid MakeTwoColGrid(out Border leftCard, out Border rightCard)
        {
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition());
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
            g.ColumnDefinitions.Add(new ColumnDefinition());
            leftCard = MakeCard();
            rightCard = MakeCard();
            Grid.SetColumn(leftCard, 0);
            Grid.SetColumn(rightCard, 2);
            g.Children.Add(leftCard);
            g.Children.Add(rightCard);
            return g;
        }

        private Grid BuildReceiveTab()
        {
            var g = MakeTwoColGrid(out _recvLeftCard, out _recvRightCard);

            // Left Card: QR Drop
            var leftDock = new DockPanel();
            var topStack = new StackPanel();
            DockPanel.SetDock(topStack, Dock.Top);

            var hdr = new Grid();
            var qrTitleTb = new TextBlock { Text = "QR Drop", FontSize = 16, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
            Bind(qrTitleTb, TextBlock.ForegroundProperty, "TextPrimary");
            hdr.Children.Add(qrTitleTb);
            _recvTierPill = new Border { CornerRadius = new CornerRadius(10), Padding = new Thickness(9, 3, 9, 3), HorizontalAlignment = HorizontalAlignment.Right };
            _recvTierText = new TextBlock { FontSize = 11, FontWeight = FontWeights.SemiBold };
            _recvTierPill.Child = _recvTierText;
            hdr.Children.Add(_recvTierPill);
            topStack.Children.Add(hdr);

            _p2pApSwitch = new CheckBox { Style = (Style)Resources["SwitchStyle"] };
            _p2pApSwitch.Checked += async (s, e) => await SaveConfigFieldAsync("p2p_ap_enabled", "true");
            _p2pApSwitch.Unchecked += async (s, e) => await SaveConfigFieldAsync("p2p_ap_enabled", "false");
            var p2pRow = MakeSwitchRow("Direct P2P (No Router)", _p2pApSwitch);
            p2pRow.Margin = new Thickness(0, 10, 0, 2);
            topStack.Children.Add(p2pRow);

            _p2pHintText = new TextBlock { FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) };
            Bind(_p2pHintText, TextBlock.ForegroundProperty, "TextMuted");
            topStack.Children.Add(_p2pHintText);

            _qrStepWrap = new Border
            {
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(9),
                Padding = new Thickness(3),
                Margin = new Thickness(0, 0, 0, 12),
                Visibility = Visibility.Collapsed
            };
            Bind(_qrStepWrap, Border.BackgroundProperty, "BgInput");
            Bind(_qrStepWrap, Border.BorderBrushProperty, "BorderCard");
            var qrSegGrid = new Grid();
            qrSegGrid.ColumnDefinitions.Add(new ColumnDefinition());
            qrSegGrid.ColumnDefinitions.Add(new ColumnDefinition());
            _qrStep1Btn = MakeSegButton("1. Join Wi-Fi Direct", () => { _qrViewWifi = true; _lastQrKey = ""; if (_lastState != null) ApplyStateToUi(_lastState); });
            _qrStep2Btn = MakeSegButton("2. Open Drop Page", () => { _qrViewWifi = false; _lastQrKey = ""; if (_lastState != null) ApplyStateToUi(_lastState); });
            Grid.SetColumn(_qrStep1Btn, 0);
            Grid.SetColumn(_qrStep2Btn, 1);
            qrSegGrid.Children.Add(_qrStep1Btn);
            qrSegGrid.Children.Add(_qrStep2Btn);
            _qrStepWrap.Child = qrSegGrid;
            topStack.Children.Add(_qrStepWrap);
            leftDock.Children.Add(topStack);

            var centerGrid = new Grid();
            _qrActivePanel = new StackPanel { VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Center };
            _qrWhiteBox = new Border
            {
                Background = Brushes.White,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(14),
                Padding = new Thickness(12),
                HorizontalAlignment = HorizontalAlignment.Center
            };
            Bind(_qrWhiteBox, Border.BorderBrushProperty, "BorderCard");
            _qrImage = new Image { Width = 192, Height = 192 };
            RenderOptions.SetBitmapScalingMode(_qrImage, BitmapScalingMode.NearestNeighbor);
            _qrWhiteBox.Child = _qrImage;
            _qrActivePanel.Children.Add(_qrWhiteBox);

            _qrSubLabel = new TextBlock { FontSize = 12, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 10, 0, 2) };
            Bind(_qrSubLabel, TextBlock.ForegroundProperty, "TextMuted");
            _qrActivePanel.Children.Add(_qrSubLabel);

            _qrUrlPill = new Border
            {
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(12, 6, 12, 6),
                Margin = new Thickness(0, 8, 0, 10),
                MaxWidth = 340
            };
            Bind(_qrUrlPill, Border.BackgroundProperty, "BgInput");
            Bind(_qrUrlPill, Border.BorderBrushProperty, "BorderSubtle");
            _qrUrlText = new TextBlock { FontFamily = new FontFamily("Consolas"), FontSize = 12, TextTrimming = TextTrimming.CharacterEllipsis, HorizontalAlignment = HorizontalAlignment.Center };
            _qrUrlPill.Child = _qrUrlText;
            _qrActivePanel.Children.Add(_qrUrlPill);

            var btnRow = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Center };
            _qrCopyBtn = new Button { Content = "Copy Link", Style = (Style)Resources["PrimaryBtn"], Margin = new Thickness(0, 0, 8, 0) };
            _qrCopyBtn.Click += (s, e) =>
            {
                Clipboard.SetText(_qrUrlText.Text ?? "");
                ShowToast("Link copied to clipboard", false);
            };
            _qrNextBtn = new Button
            {
                Content = "Need browser upload? Show Drop Page QR →",
                FontSize = 11.5,
                Padding = new Thickness(8, 3, 8, 3),
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                Cursor = Cursors.Hand,
                Margin = new Thickness(0, 10, 0, 0),
                HorizontalAlignment = HorizontalAlignment.Center,
                Visibility = Visibility.Collapsed
            };
            Bind(_qrNextBtn, Button.ForegroundProperty, "TextMuted");
            _qrNextBtn.Click += (s, e) => { _qrViewWifi = !_qrViewWifi; _lastQrKey = ""; if (_lastState != null) ApplyStateToUi(_lastState); };
            _qrOpenDlBtn = new Button { Content = "Open Downloads" };
            _qrOpenDlBtn.Click += (s, e) => OpenDownloads();
            btnRow.Children.Add(_qrCopyBtn);
            btnRow.Children.Add(_qrOpenDlBtn);
            _qrActivePanel.Children.Add(btnRow);
            _qrActivePanel.Children.Add(_qrNextBtn);

            _qrPausedPanel = new StackPanel { VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Center, Visibility = Visibility.Collapsed };
            var pausedTitle = new TextBlock { Text = "Receiver is paused", FontSize = 15, FontWeight = FontWeights.SemiBold, HorizontalAlignment = HorizontalAlignment.Center };
            Bind(pausedTitle, TextBlock.ForegroundProperty, "TextPrimary");
            var pausedSub = new TextBlock { Text = "Start the receiver to advertise Quick Share & QR Drop.", FontSize = 12, Margin = new Thickness(0, 4, 0, 12) };
            Bind(pausedSub, TextBlock.ForegroundProperty, "TextMuted");
            _qrPausedPanel.Children.Add(pausedTitle);
            _qrPausedPanel.Children.Add(pausedSub);
            var startBtn = new Button { Content = "Start Receiver", Style = (Style)Resources["PrimaryBtn"], HorizontalAlignment = HorizontalAlignment.Center };
            startBtn.Click += async (s, e) => await ToggleReceiverAsync();
            _qrPausedPanel.Children.Add(startBtn);

            centerGrid.Children.Add(_qrActivePanel);
            centerGrid.Children.Add(_qrPausedPanel);
            leftDock.Children.Add(centerGrid);
            _recvLeftCard.Child = leftDock;

            // Right Card: Recent Received
            var rightDock = new DockPanel();
            var rHdr = new StackPanel();
            DockPanel.SetDock(rHdr, Dock.Top);
            var rTop = new Grid();
            var recentTitleTb = new TextBlock { Text = "Recent Received", FontSize = 16, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
            Bind(recentTitleTb, TextBlock.ForegroundProperty, "TextPrimary");
            rTop.Children.Add(recentTitleTb);
            var autoStack = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Center };
            var autoLbl = new TextBlock { Text = "Auto-Accept", FontSize = 12, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 8, 0) };
            Bind(autoLbl, TextBlock.ForegroundProperty, "TextMuted");
            autoStack.Children.Add(autoLbl);
            _autoAcceptSwitch = new CheckBox { Style = (Style)Resources["SwitchStyle"] };
            _autoAcceptSwitch.Checked += async (s, e) => await SaveConfigFieldAsync("auto_accept", "true");
            _autoAcceptSwitch.Unchecked += async (s, e) => await SaveConfigFieldAsync("auto_accept", "false");
            autoStack.Children.Add(_autoAcceptSwitch);
            rTop.Children.Add(autoStack);
            rHdr.Children.Add(rTop);

            _saveFolderSub = new TextBlock { FontSize = 11.5, TextTrimming = TextTrimming.CharacterEllipsis, Margin = new Thickness(0, 4, 0, 10) };
            Bind(_saveFolderSub, TextBlock.ForegroundProperty, "TextMuted");
            rHdr.Children.Add(_saveFolderSub);
            var rDiv = new Border { Height = 1, Margin = new Thickness(0, 0, 0, 10) };
            Bind(rDiv, Border.BackgroundProperty, "BorderSubtle");
            rHdr.Children.Add(rDiv);
            rightDock.Children.Add(rHdr);

            _recentListPanel = new StackPanel();
            var recentScroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Content = _recentListPanel };
            rightDock.Children.Add(recentScroll);
            _recvRightCard.Child = rightDock;
            return g;
        }

        private Grid BuildSendTab()
        {
            var g = MakeTwoColGrid(out _sendLeftCard, out _sendRightCard);

            // Left Card: Files & Text
            var leftDock = new DockPanel();
            var top = new StackPanel();
            DockPanel.SetDock(top, Dock.Top);

            var hdr = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            var hdrLeft = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            var filesTitleTb = new TextBlock { Text = "Files & Text", FontSize = 16, FontWeight = FontWeights.SemiBold };
            Bind(filesTitleTb, TextBlock.ForegroundProperty, "TextPrimary");
            hdrLeft.Children.Add(filesTitleTb);
            _queuePill = new Border { CornerRadius = new CornerRadius(10), Padding = new Thickness(8, 2, 8, 2), Margin = new Thickness(8, 0, 0, 0), Visibility = Visibility.Collapsed };
            _queuePillText = new TextBlock { FontSize = 11, FontWeight = FontWeights.SemiBold };
            _queuePill.Child = _queuePillText;
            hdrLeft.Children.Add(_queuePill);
            _clearFilesBtn = new Button { Content = "Clear", Padding = new Thickness(10, 4, 10, 4), FontSize = 11.5, HorizontalAlignment = HorizontalAlignment.Right, Visibility = Visibility.Collapsed };
            _clearFilesBtn.Click += async (s, e) => await ApiPostAsync("/api/files/set", "");
            hdr.Children.Add(hdrLeft);
            hdr.Children.Add(_clearFilesBtn);
            top.Children.Add(hdr);

            _dropZone = new Border
            {
                BorderThickness = new Thickness(1.5),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(14),
                Cursor = Cursors.Hand,
                Margin = new Thickness(0, 0, 0, 8)
            };
            Bind(_dropZone, Border.BackgroundProperty, "BgInput");
            Bind(_dropZone, Border.BorderBrushProperty, "BorderCard");
            _dropZone.MouseEnter += (s, e) => { _dropZone.BorderBrush = _accentTeal; _dropZone.Background = _dropHoverBg; };
            _dropZone.MouseLeave += (s, e) => { Bind(_dropZone, Border.BorderBrushProperty, "BorderCard"); Bind(_dropZone, Border.BackgroundProperty, "BgInput"); };
            _dropZone.MouseLeftButtonUp += async (s, e) =>
            {
                var dlg = new Forms.OpenFileDialog { Multiselect = true, Title = "Select files to share" };
                if (dlg.ShowDialog() == Forms.DialogResult.OK) await AddFilesAsync(dlg.FileNames);
            };
            var dzStack = new StackPanel { HorizontalAlignment = HorizontalAlignment.Center };
            _dropTitle = new TextBlock { Text = "Click to pick files", FontWeight = FontWeights.SemiBold, FontSize = 13.5, HorizontalAlignment = HorizontalAlignment.Center };
            Bind(_dropTitle, TextBlock.ForegroundProperty, "AccentTeal");
            _dropSub = new TextBlock { Text = "or drag & drop anywhere (also shared via QR Drop)", FontSize = 11.5, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 2, 0, 0) };
            Bind(_dropSub, TextBlock.ForegroundProperty, "TextMuted");
            dzStack.Children.Add(_dropTitle);
            dzStack.Children.Add(_dropSub);
            _dropZone.Child = dzStack;
            top.Children.Add(_dropZone);
            leftDock.Children.Add(top);

            var bot = new StackPanel();
            DockPanel.SetDock(bot, Dock.Bottom);
            _sendStageBanner = new Border
            {
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 4, 0, 8),
                Visibility = Visibility.Collapsed
            };
            Bind(_sendStageBanner, Border.BackgroundProperty, "BgElevated");
            Bind(_sendStageBanner, Border.BorderBrushProperty, "AccentTeal");
            _sendStageText = new TextBlock { FontSize = 12, TextTrimming = TextTrimming.CharacterEllipsis };
            Bind(_sendStageText, TextBlock.ForegroundProperty, "AccentTeal");
            _sendStageBanner.Child = _sendStageText;
            bot.Children.Add(_sendStageBanner);

            _sendFilesBtn = new Button { Content = "Send Files", Style = (Style)Resources["PrimaryBtn"], Height = 36, IsEnabled = false };
            _sendFilesBtn.Click += async (s, e) => await ApiPostAsync("/api/send/files", _targetInputBox.Text.Trim());
            bot.Children.Add(_sendFilesBtn);

            var sDiv1 = new Border { Height = 1, Margin = new Thickness(0, 12, 0, 10) };
            Bind(sDiv1, Border.BackgroundProperty, "BorderSubtle");
            bot.Children.Add(sDiv1);
            var shareTxtLbl = new TextBlock { Text = "Share Text or URL", FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 6) };
            Bind(shareTxtLbl, TextBlock.ForegroundProperty, "TextPrimary");
            bot.Children.Add(shareTxtLbl);
            _textInputBox = new TextBox { AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, Height = 72, VerticalContentAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 0, 0, 8) };
            _textInputBox.TextChanged += (s, e) =>
            {
                bool sending = _lastState != null && Convert.ToBoolean(_lastState["sending"]);
                _sendTextBtn.IsEnabled = !sending && !string.IsNullOrWhiteSpace(_textInputBox.Text) && !string.IsNullOrWhiteSpace(_targetInputBox.Text);
            };
            bot.Children.Add(_textInputBox);

            _sendTextBtn = new Button { Content = "Send Text", Style = (Style)Resources["PrimaryBtn"], Height = 36, IsEnabled = false };
            _sendTextBtn.Click += async (s, e) => await ApiPostAsync("/api/send/text", _targetInputBox.Text.Trim() + "\n" + _textInputBox.Text);
            bot.Children.Add(_sendTextBtn);
            leftDock.Children.Add(bot);

            _queuedFilesPanel = new StackPanel();
            leftDock.Children.Add(new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Content = _queuedFilesPanel });
            _sendLeftCard.Child = leftDock;

            // Right Card: Peers
            var rightDock = new DockPanel();
            var pTop = new StackPanel();
            DockPanel.SetDock(pTop, Dock.Top);
            var pHdr = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            var peersTitleTb = new TextBlock { Text = "Nearby Quick Share Devices", FontSize = 16, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
            Bind(peersTitleTb, TextBlock.ForegroundProperty, "TextPrimary");
            pHdr.Children.Add(peersTitleTb);
            _scanBtn = new Button { Content = "Scan", HorizontalAlignment = HorizontalAlignment.Right };
            _scanBtn.Click += async (s, e) => await ApiPostAsync("/api/scan", "");
            pHdr.Children.Add(_scanBtn);
            pTop.Children.Add(pHdr);

            _targetInputBox = new TextBox { FontFamily = new FontFamily("Consolas"), Margin = new Thickness(0, 0, 0, 10) };
            _targetInputBox.TextChanged += (s, e) =>
            {
                _selectedTarget = _targetInputBox.Text;
                if (_lastState != null) ApplyStateToUi(_lastState);
            };
            pTop.Children.Add(_targetInputBox);
            _radarCard = BuildRadarHero();
            pTop.Children.Add(_radarCard);
            var pDiv = new Border { Height = 1, Margin = new Thickness(0, 0, 0, 10) };
            Bind(pDiv, Border.BackgroundProperty, "BorderSubtle");
            pTop.Children.Add(pDiv);
            rightDock.Children.Add(pTop);

            _peersListPanel = new StackPanel();
            rightDock.Children.Add(new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Content = _peersListPanel });
            _sendRightCard.Child = rightDock;
            return g;
        }

        private Grid BuildSettingsTab()
        {
            var g = MakeTwoColGrid(out _settingsLeftCard, out _settingsRightCard);

            // Left Card: Preferences
            var prefsStack = new StackPanel();
            prefsStack.Children.Add(MakeSectionLabel("IDENTITY"));
            var nameRow = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            nameRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            nameRow.ColumnDefinitions.Add(new ColumnDefinition());
            nameRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var nl = new TextBlock { Text = "Device Name", VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 0) };
            Bind(nl, TextBlock.ForegroundProperty, "TextPrimary");
            _deviceNameBox = new TextBox { Margin = new Thickness(0, 0, 8, 0) };
            _applyNameBtn = new Button { Content = "Apply" };
            _applyNameBtn.Click += async (s, e) =>
            {
                await SaveConfigFieldAsync("device_name", _deviceNameBox.Text.Trim());
                ShowToast("Device name updated", false);
            };
            Grid.SetColumn(nl, 0); Grid.SetColumn(_deviceNameBox, 1); Grid.SetColumn(_applyNameBtn, 2);
            nameRow.Children.Add(nl); nameRow.Children.Add(_deviceNameBox); nameRow.Children.Add(_applyNameBtn);
            prefsStack.Children.Add(nameRow);

            _lightModeSwitch = MakeBoundSwitch("light_mode");
            prefsStack.Children.Add(MakeSwitchRow("Light Mode", _lightModeSwitch));

            prefsStack.Children.Add(MakeSectionLabel("BACKGROUND SERVICE", 12));
            _closeToTraySwitch = MakeBoundSwitch("close_to_tray");
            _startupSwitch = MakeBoundSwitch("startup_enabled");
            _autoAcceptSettingsSwitch = MakeBoundSwitch("auto_accept");
            prefsStack.Children.Add(MakeSwitchRow("Close to System Tray (Background Service)", _closeToTraySwitch));
            prefsStack.Children.Add(MakeSwitchRow("Start Silently with Windows (Tray Service)", _startupSwitch));
            prefsStack.Children.Add(MakeSwitchRow("Auto-Accept Incoming Quick Share", _autoAcceptSettingsSwitch));

            prefsStack.Children.Add(MakeSectionLabel("TRANSPORT", 12));
            _preferP2pSwitch = MakeBoundSwitch("prefer_p2p");
            _osWifiSwitch = MakeBoundSwitch("os_wifi_connect");
            prefsStack.Children.Add(MakeSwitchRow("Prefer Direct P2P (Wi-Fi Direct / Hotspot)", _preferP2pSwitch));
            prefsStack.Children.Add(MakeSwitchRow("Auto-Join P2P Wi-Fi SSID when offered", _osWifiSwitch));

            prefsStack.Children.Add(MakeSectionLabel("STORAGE", 12));
            _settingsFolderText = new TextBlock { FontSize = 11.5, TextTrimming = TextTrimming.CharacterEllipsis, Margin = new Thickness(0, 0, 0, 6) };
            Bind(_settingsFolderText, TextBlock.ForegroundProperty, "TextMuted");
            prefsStack.Children.Add(_settingsFolderText);
            var folderBtns = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 4) };
            var chgFolder = new Button { Content = "Change Folder…", Margin = new Thickness(0, 0, 8, 0) };
            chgFolder.Click += async (s, e) =>
            {
                var dlg = new Forms.FolderBrowserDialog();
                if (dlg.ShowDialog() == Forms.DialogResult.OK) await SaveConfigFieldAsync("out_dir", dlg.SelectedPath);
            };
            var opFolder = new Button { Content = "Open Folder" };
            opFolder.Click += (s, e) => OpenDownloads();
            folderBtns.Children.Add(chgFolder); folderBtns.Children.Add(opFolder);
            prefsStack.Children.Add(folderBtns);

            var ifHdr = new Grid { Margin = new Thickness(0, 12, 0, 4) };
            ifHdr.Children.Add(MakeSectionLabel("ACTIVE INTERFACES", 0));
            var refIfBtn = new Button { Content = "Refresh", Padding = new Thickness(10, 3, 10, 3), FontSize = 11.5, HorizontalAlignment = HorizontalAlignment.Right };
            refIfBtn.Click += async (s, e) => await ApiPostAsync("/api/interfaces/refresh", "");
            ifHdr.Children.Add(refIfBtn);
            prefsStack.Children.Add(ifHdr);
            _ifacesPanel = new StackPanel();
            prefsStack.Children.Add(_ifacesPanel);

            _settingsLeftCard.Child = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Content = prefsStack };

            // Right Card: Activity Log
            var logDock = new DockPanel();
            var logHdr = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            DockPanel.SetDock(logHdr, Dock.Top);
            var logTitleTb = new TextBlock { Text = "Activity Log", FontSize = 16, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
            Bind(logTitleTb, TextBlock.ForegroundProperty, "TextPrimary");
            logHdr.Children.Add(logTitleTb);
            var logBtns = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
            var copyLogBtn = new Button { Content = "Copy All", Padding = new Thickness(10, 4, 10, 4), FontSize = 11.5, Margin = new Thickness(0, 0, 6, 0) };
            copyLogBtn.Click += (s, e) =>
            {
                var sb = new StringBuilder();
                foreach (TextBlock tb in _logsPanel.Children) sb.AppendLine(tb.Text);
                Clipboard.SetText(sb.ToString());
                ShowToast("Activity log copied to clipboard", false);
            };
            var clrLogBtn = new Button { Content = "Clear", Padding = new Thickness(10, 4, 10, 4), FontSize = 11.5 };
            clrLogBtn.Click += async (s, e) => await ApiPostAsync("/api/logs/clear", "");
            logBtns.Children.Add(copyLogBtn); logBtns.Children.Add(clrLogBtn);
            logHdr.Children.Add(logBtns);
            logDock.Children.Add(logHdr);

            _logConsoleBox = new Border
            {
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(10)
            };
            Bind(_logConsoleBox, Border.BackgroundProperty, "BgInput");
            Bind(_logConsoleBox, Border.BorderBrushProperty, "BorderSubtle");
            _logsPanel = new StackPanel();
            _logsScroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Content = _logsPanel };
            _logConsoleBox.Child = _logsScroll;
            logDock.Children.Add(_logConsoleBox);
            _settingsRightCard.Child = logDock;
            return g;
        }

        private Grid BuildConsentOverlay()
        {
            var ov = new Grid { Background = new SolidColorBrush(Color.FromArgb(150, 5, 8, 14)) };
            _consentCard = new Border
            {
                BorderThickness = new Thickness(1.5),
                CornerRadius = new CornerRadius(14),
                Padding = new Thickness(24),
                Width = 390,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Center
            };
            Bind(_consentCard, Border.BackgroundProperty, "BgCard");
            Bind(_consentCard, Border.BorderBrushProperty, "AccentTeal");
            var st = new StackPanel();
            var cTitle = new TextBlock { Text = "Incoming Quick Share", FontSize = 13, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 4) };
            Bind(cTitle, TextBlock.ForegroundProperty, "AccentTeal");
            st.Children.Add(cTitle);
            _consentFrom = new TextBlock { FontSize = 18, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 10) };
            Bind(_consentFrom, TextBlock.ForegroundProperty, "TextPrimary");
            st.Children.Add(_consentFrom);

            var pinBox = new Border
            {
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(14, 10, 14, 10),
                Margin = new Thickness(0, 0, 0, 10)
            };
            Bind(pinBox, Border.BackgroundProperty, "BgInput");
            Bind(pinBox, Border.BorderBrushProperty, "BorderCard");
            var pinStack = new StackPanel { HorizontalAlignment = HorizontalAlignment.Center };
            var pinHdr = new TextBlock { Text = "VERIFICATION PIN", FontSize = 10, FontWeight = FontWeights.Bold, HorizontalAlignment = HorizontalAlignment.Center };
            Bind(pinHdr, TextBlock.ForegroundProperty, "TextMuted");
            pinStack.Children.Add(pinHdr);
            _consentPin = new TextBlock { FontFamily = new FontFamily("Consolas"), FontSize = 30, FontWeight = FontWeights.Bold, HorizontalAlignment = HorizontalAlignment.Center };
            Bind(_consentPin, TextBlock.ForegroundProperty, "AccentTeal");
            pinStack.Children.Add(_consentPin);
            pinBox.Child = pinStack;
            st.Children.Add(pinBox);

            _consentSummary = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 16) };
            Bind(_consentSummary, TextBlock.ForegroundProperty, "TextMuted");
            st.Children.Add(_consentSummary);

            var btns = new Grid();
            btns.ColumnDefinitions.Add(new ColumnDefinition());
            btns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            btns.ColumnDefinitions.Add(new ColumnDefinition());
            var accBtn = new Button { Content = "Accept", Height = 36, FontWeight = FontWeights.SemiBold };
            Bind(accBtn, Control.BackgroundProperty, "AccentEmerald");
            Bind(accBtn, Control.BorderBrushProperty, "AccentEmerald");
            Bind(accBtn, Control.ForegroundProperty, "BtnTextOnAccent");
            accBtn.Click += async (s, e) => await ApiPostAsync("/api/consent", "accept");
            var decBtn = new Button { Content = "Decline", Height = 36 };
            Bind(decBtn, Control.ForegroundProperty, "AccentCoral");
            decBtn.Click += async (s, e) => await ApiPostAsync("/api/consent", "decline");
            Grid.SetColumn(accBtn, 0); Grid.SetColumn(decBtn, 2);
            btns.Children.Add(accBtn); btns.Children.Add(decBtn);
            st.Children.Add(btns);
            _consentCard.Child = st;
            ov.Children.Add(_consentCard);
            return ov;
        }

        private CheckBox MakeBoundSwitch(string key)
        {
            var cb = new CheckBox { Style = (Style)Resources["SwitchStyle"] };
            cb.Checked += async (s, e) => await SaveConfigFieldAsync(key, "true");
            cb.Unchecked += async (s, e) => await SaveConfigFieldAsync(key, "false");
            return cb;
        }

        private Grid MakeSwitchRow(string label, CheckBox cb)
        {
            var g = new Grid { Margin = new Thickness(0, 4, 0, 4) };
            var tb = new TextBlock { Text = label, VerticalAlignment = VerticalAlignment.Center };
            Bind(tb, TextBlock.ForegroundProperty, "TextPrimary");
            g.Children.Add(tb);
            cb.HorizontalAlignment = HorizontalAlignment.Right;
            cb.VerticalAlignment = VerticalAlignment.Center;
            g.Children.Add(cb);
            return g;
        }

        private TextBlock MakeSectionLabel(string text, double topMargin = 0)
        {
            var tb = new TextBlock
            {
                Text = text,
                FontSize = 10.5,
                FontWeight = FontWeights.Bold,
                Margin = new Thickness(0, topMargin, 0, 6)
            };
            Bind(tb, TextBlock.ForegroundProperty, "TextFaint");
            return tb;
        }

        private void RebuildRecentList(System.Collections.ArrayList recent)
        {
            _recentListPanel.Children.Clear();
            if (recent == null || recent.Count == 0)
            {
                _recentListPanel.Children.Add(new TextBlock { Text = "Waiting for files or text…", FontWeight = FontWeights.SemiBold, Foreground = _textPrimary, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 70, 0, 4) });
                _recentListPanel.Children.Add(new TextBlock { Text = "Incoming Quick Share or QR Drop items appear here.", FontSize = 12, Foreground = _textMuted, HorizontalAlignment = HorizontalAlignment.Center });
                return;
            }
            foreach (Dictionary<string, object> item in recent)
            {
                string title = item["title"] as string ?? "";
                string sub = item["subtitle"] as string ?? "";
                string kind = item["kind"] as string ?? "file";
                string val = item["value"] as string ?? "";
                bool isFile = kind == "file";

                var row = new Border
                {
                    Background = _bgInput,
                    BorderBrush = _borderSubtle,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(9),
                    Padding = new Thickness(10),
                    Margin = new Thickness(0, 0, 0, 6)
                };
                var g = new Grid();
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                g.ColumnDefinitions.Add(new ColumnDefinition());
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var pill = new Border
                {
                    Background = isFile ? _pillLanBg : _pillP2pBg,
                    CornerRadius = new CornerRadius(8),
                    Padding = new Thickness(7, 2, 7, 2),
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(0, 0, 10, 0)
                };
                pill.Child = new TextBlock { Text = isFile ? "FILE" : "TEXT", FontSize = 10.5, FontWeight = FontWeights.Bold, Foreground = isFile ? _accentTeal : _accentAmber };
                Grid.SetColumn(pill, 0);

                var txt = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
                txt.Children.Add(new TextBlock { Text = title, FontWeight = FontWeights.SemiBold, Foreground = _textPrimary, TextTrimming = TextTrimming.CharacterEllipsis });
                txt.Children.Add(new TextBlock { Text = sub, FontSize = 11.5, Foreground = _textMuted, TextTrimming = TextTrimming.CharacterEllipsis });
                Grid.SetColumn(txt, 1);

                var btns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 0, 0, 0) };
                if (isFile)
                {
                    var op = new Button { Content = "Open", Padding = new Thickness(9, 4, 9, 4), FontSize = 11.5, Margin = new Thickness(0, 0, 4, 0) };
                    op.Click += (s, e) => { try { Process.Start(val); } catch { } };
                    var fd = new Button { Content = "Folder", Padding = new Thickness(9, 4, 9, 4), FontSize = 11.5 };
                    fd.Click += (s, e) => { try { Process.Start("explorer.exe", Path.GetDirectoryName(val)); } catch { } };
                    btns.Children.Add(op); btns.Children.Add(fd);
                }
                else
                {
                    var cp = new Button { Content = "Copy", Padding = new Thickness(9, 4, 9, 4), FontSize = 11.5 };
                    cp.Click += (s, e) => { Clipboard.SetText(val); ShowToast("Text copied to clipboard", false); };
                    btns.Children.Add(cp);
                }
                Grid.SetColumn(btns, 2);

                g.Children.Add(pill); g.Children.Add(txt); g.Children.Add(btns);
                row.Child = g;
                _recentListPanel.Children.Add(row);
            }
        }

        private void RebuildQueuedFiles(System.Collections.ArrayList qFiles)
        {
            _queuedFilesPanel.Children.Clear();
            int count = qFiles != null ? qFiles.Count : 0;
            _clearFilesBtn.Visibility = count > 0 ? Visibility.Visible : Visibility.Collapsed;
            _queuePill.Visibility = count > 0 ? Visibility.Visible : Visibility.Collapsed;
            if (count == 0) return;

            long total = 0;
            var allPaths = new List<string>();
            foreach (Dictionary<string, object> f in qFiles)
            {
                total += Convert.ToInt64(f["size"]);
                allPaths.Add(f["path"] as string ?? "");
            }
            _queuePill.Background = _pillLanBg;
            _queuePillText.Text = string.Format("{0} • {1}", count, HumanBytes(total));
            _queuePillText.Foreground = _accentTeal;

            for (int i = 0; i < qFiles.Count; i++)
            {
                var f = qFiles[i] as Dictionary<string, object>;
                int idx = i;
                var row = new Border
                {
                    Background = _bgInput,
                    BorderBrush = _borderSubtle,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(8),
                    Padding = new Thickness(10, 6, 10, 6),
                    Margin = new Thickness(0, 0, 0, 4)
                };
                var g = new Grid();
                g.ColumnDefinitions.Add(new ColumnDefinition());
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var fn = new TextBlock { Text = f["name"] as string ?? "", Foreground = _textPrimary, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center };
                var sz = new TextBlock { Text = f["size_human"] as string ?? "", FontSize = 11.5, Foreground = _textMuted, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 0, 8, 0) };
                var rm = new Button { Content = "×", Padding = new Thickness(7, 2, 7, 2), FontSize = 12 };
                rm.Click += async (s, e) =>
                {
                    allPaths.RemoveAt(idx);
                    await ApiPostAsync("/api/files/set", string.Join("\n", allPaths));
                };
                Grid.SetColumn(fn, 0); Grid.SetColumn(sz, 1); Grid.SetColumn(rm, 2);
                g.Children.Add(fn); g.Children.Add(sz); g.Children.Add(rm);
                row.Child = g;
                _queuedFilesPanel.Children.Add(row);
            }
        }

        private void RebuildPeersList(System.Collections.ArrayList peers)
        {
            _peersListPanel.Children.Clear();
            if (peers == null || peers.Count == 0)
            {
                _peersListPanel.Children.Add(new TextBlock { Text = "No peers discovered yet", FontWeight = FontWeights.SemiBold, Foreground = _textPrimary, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 70, 0, 4) });
                _peersListPanel.Children.Add(new TextBlock { Text = "Set phone Quick Share to Everyone and click Scan.", FontSize = 12, Foreground = _textMuted, HorizontalAlignment = HorizontalAlignment.Center });
                return;
            }
            foreach (Dictionary<string, object> p in peers)
            {
                string name = p["name"] as string ?? "";
                string addr = p["addr"] as string ?? "";
                string tier = p["tier"] as string ?? "WifiLan";
                bool sel = _targetInputBox.Text.Trim() == addr;

                var card = new Border
                {
                    Background = sel ? _peerSelectedBg : _bgInput,
                    BorderBrush = sel ? _accentTeal : _borderSubtle,
                    BorderThickness = new Thickness(sel ? 1.5 : 1),
                    CornerRadius = new CornerRadius(10),
                    Padding = new Thickness(11),
                    Margin = new Thickness(0, 0, 0, 6),
                    Cursor = Cursors.Hand
                };
                card.MouseLeftButtonUp += (s, e) => { _targetInputBox.Text = addr; };

                var g = new Grid();
                g.ColumnDefinitions.Add(new ColumnDefinition());
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var left = new StackPanel();
                left.Children.Add(new TextBlock { Text = name, FontWeight = FontWeights.SemiBold, Foreground = _textPrimary, TextTrimming = TextTrimming.CharacterEllipsis });
                left.Children.Add(new TextBlock { Text = addr, FontFamily = new FontFamily("Consolas"), FontSize = 11.5, Foreground = _textMuted });
                Grid.SetColumn(left, 0);

                var right = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
                bool isP2p = tier == "DirectP2p";
                var pill = new Border
                {
                    Background = isP2p ? _pillP2pBg : _pillLanBg,
                    CornerRadius = new CornerRadius(9),
                    Padding = new Thickness(8, 2, 8, 2)
                };
                pill.Child = new TextBlock { Text = isP2p ? "DIRECT P2P" : "Wi-Fi LAN", FontSize = 10.5, FontWeight = FontWeights.Bold, Foreground = isP2p ? _accentAmber : _accentTeal };
                right.Children.Add(pill);
                if (sel) right.Children.Add(new TextBlock { Text = "✓", FontWeight = FontWeights.Bold, Foreground = _accentTeal, Margin = new Thickness(8, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center });
                Grid.SetColumn(right, 1);

                g.Children.Add(left); g.Children.Add(right);
                card.Child = g;
                _peersListPanel.Children.Add(card);
            }
        }

        private void RebuildInterfaces(System.Collections.ArrayList ifaces)
        {
            _ifacesPanel.Children.Clear();
            if (ifaces == null) return;
            foreach (Dictionary<string, object> iface in ifaces)
            {
                string ip = iface["ip"] as string ?? "";
                string name = iface["name"] as string ?? "";
                string tier = iface["tier"] as string ?? "";
                bool isP2p = tier == "DirectP2p";

                var g = new Grid { Margin = new Thickness(0, 2, 0, 2) };
                g.ColumnDefinitions.Add(new ColumnDefinition());
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                var tb = new TextBlock { Text = ip + " — " + name, FontFamily = new FontFamily("Consolas"), FontSize = 11.5, Foreground = _textPrimary, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center };
                var pill = new Border { Background = isP2p ? _pillP2pBg : _pillLanBg, CornerRadius = new CornerRadius(8), Padding = new Thickness(7, 2, 7, 2), Margin = new Thickness(8, 0, 0, 0) };
                pill.Child = new TextBlock { Text = isP2p ? "DIRECT P2P" : "Wi-Fi LAN", FontSize = 10, FontWeight = FontWeights.Bold, Foreground = isP2p ? _accentAmber : _accentTeal };
                Grid.SetColumn(tb, 0); Grid.SetColumn(pill, 1);
                g.Children.Add(tb); g.Children.Add(pill);
                _ifacesPanel.Children.Add(g);
            }
        }

        private void RebuildLogs(System.Collections.ArrayList logs)
        {
            _logsPanel.Children.Clear();
            if (logs == null) return;
            foreach (string line in logs)
            {
                string low = line.ToLowerInvariant();
                Brush col = _textMuted;
                if (low.Contains("fail") || low.Contains("error") || low.Contains("rejected") || low.Contains("disconnected")) col = _accentCoral;
                else if (low.Contains("sent ") || low.Contains("received") || low.Contains("ok") || low.Contains("ready")) col = _accentEmerald;
                else if (low.Contains("p2p") || low.Contains("pin ") || low.Contains("hotspot")) col = _accentAmber;

                _logsPanel.Children.Add(new TextBlock
                {
                    Text = line,
                    FontFamily = new FontFamily("Consolas"),
                    FontSize = 11.5,
                    Foreground = col,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 1, 0, 1)
                });
            }
            _logsScroll.ScrollToEnd();
        }

        private static string HumanBytes(long b)
        {
            if (b >= 1024L * 1024L * 1024L) return string.Format("{0:F2} GB", b / (1024.0 * 1024.0 * 1024.0));
            if (b >= 1024L * 1024L) return string.Format("{0:F1} MB", b / (1024.0 * 1024.0));
            if (b >= 1024L) return string.Format("{0:F1} KB", b / 1024.0);
            return b + " B";
        }

        // =================== GEMINI AIRDROP ANIMATIONS & HUD ===================

        private static LinearGradientBrush MakeGeminiGradient()
        {
            var g = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(1, 1) };
            g.GradientStops.Add(new GradientStop(Color.FromRgb(66, 133, 244), 0.0));   // Gemini Blue
            g.GradientStops.Add(new GradientStop(Color.FromRgb(155, 114, 203), 0.36)); // Gemini Violet
            g.GradientStops.Add(new GradientStop(Color.FromRgb(217, 101, 112), 0.68)); // Gemini Rose
            g.GradientStops.Add(new GradientStop(Color.FromRgb(122, 168, 255), 1.0));  // Gemini Sky Blue
            g.Freeze();
            return g;
        }

        private Border BuildTransferHud()
        {
            var card = new Border
            {
                BorderBrush = MakeGeminiGradient(),
                BorderThickness = new Thickness(1.5),
                CornerRadius = new CornerRadius(14),
                Padding = new Thickness(16, 12, 16, 12),
                Margin = new Thickness(0, 12, 0, 0)
            };
            Bind(card, Border.BackgroundProperty, "BgCard");
            card.Effect = new DropShadowEffect { Color = Color.FromRgb(66, 133, 244), BlurRadius = 18, ShadowDepth = 0, Opacity = 0.22 };

            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(68) });
            g.ColumnDefinitions.Add(new ColumnDefinition());
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            // Left: 64x64 AirDrop Ring
            var ringHost = new Grid { Width = 60, Height = 60, HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center };
            var trackRing = new System.Windows.Shapes.Ellipse { Width = 56, Height = 56, StrokeThickness = 4.5 };
            Bind(trackRing, System.Windows.Shapes.Shape.StrokeProperty, "BorderCard");

            _hudSpinRing = new System.Windows.Shapes.Ellipse
            {
                Width = 60,
                Height = 60,
                Stroke = MakeGeminiGradient(),
                StrokeThickness = 1.6,
                StrokeDashArray = new DoubleCollection { 4, 4 },
                Opacity = 0.75,
                RenderTransformOrigin = new Point(0.5, 0.5),
                RenderTransform = new RotateTransform(0)
            };
            _hudSpinSb = new Storyboard { RepeatBehavior = RepeatBehavior.Forever };
            var spinAnim = new DoubleAnimation(0, 360, TimeSpan.FromSeconds(3.2));
            Storyboard.SetTarget(spinAnim, _hudSpinRing);
            Storyboard.SetTargetProperty(spinAnim, new PropertyPath("(UIElement.RenderTransform).(RotateTransform.Angle)"));
            _hudSpinSb.Children.Add(spinAnim);

            _hudBurstRing = new System.Windows.Shapes.Ellipse
            {
                Width = 56,
                Height = 56,
                Stroke = _accentEmerald,
                StrokeThickness = 2.5,
                Opacity = 0,
                RenderTransformOrigin = new Point(0.5, 0.5),
                RenderTransform = new ScaleTransform(1, 1)
            };

            _hudArcPath = new System.Windows.Shapes.Path
            {
                Stroke = MakeGeminiGradient(),
                StrokeThickness = 4.5,
                StrokeStartLineCap = PenLineCap.Round,
                StrokeEndLineCap = PenLineCap.Round,
                Width = 60,
                Height = 60
            };

            _hudPctText = new TextBlock
            {
                Text = "0%",
                FontSize = 13,
                FontWeight = FontWeights.Bold,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                RenderTransformOrigin = new Point(0.5, 0.5),
                RenderTransform = new ScaleTransform(1, 1)
            };
            Bind(_hudPctText, TextBlock.ForegroundProperty, "TextPrimary");

            ringHost.Children.Add(_hudSpinRing);
            ringHost.Children.Add(trackRing);
            ringHost.Children.Add(_hudBurstRing);
            ringHost.Children.Add(_hudArcPath);
            ringHost.Children.Add(_hudPctText);
            Grid.SetColumn(ringHost, 0);

            // Middle: Title + File + Gemini Progress Bar + Bytes
            var mid = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(12, 0, 16, 0) };
            _hudTitleText = new TextBlock { FontSize = 13.5, FontWeight = FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis };
            Bind(_hudTitleText, TextBlock.ForegroundProperty, "TextPrimary");
            _hudFileText = new TextBlock { FontSize = 11.5, TextTrimming = TextTrimming.CharacterEllipsis, Margin = new Thickness(0, 1, 0, 6) };
            Bind(_hudFileText, TextBlock.ForegroundProperty, "TextMuted");

            _hudBarTrack = new Border { Height = 7, CornerRadius = new CornerRadius(3.5), ClipToBounds = true };
            Bind(_hudBarTrack, Border.BackgroundProperty, "BgInput");
            _hudBarFill = new Border { Height = 7, CornerRadius = new CornerRadius(3.5), Background = MakeGeminiGradient(), HorizontalAlignment = HorizontalAlignment.Left, Width = 0 };
            _hudBarTrack.Child = _hudBarFill;

            _hudBytesText = new TextBlock { FontFamily = new FontFamily("Consolas"), FontSize = 11, Margin = new Thickness(0, 5, 0, 0) };
            Bind(_hudBytesText, TextBlock.ForegroundProperty, "TextMuted");

            mid.Children.Add(_hudTitleText);
            mid.Children.Add(_hudFileText);
            mid.Children.Add(_hudBarTrack);
            mid.Children.Add(_hudBytesText);
            Grid.SetColumn(mid, 1);

            // Right: Live Speed Pill + ETA
            var right = new StackPanel { VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Right };
            var speedPill = new Border { CornerRadius = new CornerRadius(10), Padding = new Thickness(10, 4, 10, 4), HorizontalAlignment = HorizontalAlignment.Right };
            speedPill.Background = new SolidColorBrush(Color.FromArgb(34, 66, 133, 244));
            speedPill.BorderBrush = MakeGeminiGradient();
            speedPill.BorderThickness = new Thickness(1);
            _hudSpeedText = new TextBlock { Text = "0.0 MB/s", FontFamily = new FontFamily("Consolas"), FontSize = 13, FontWeight = FontWeights.Bold };
            Bind(_hudSpeedText, TextBlock.ForegroundProperty, "AccentTeal");
            speedPill.Child = _hudSpeedText;
            _hudEtaText = new TextBlock { FontSize = 11, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 4, 2, 0) };
            Bind(_hudEtaText, TextBlock.ForegroundProperty, "TextMuted");
            right.Children.Add(speedPill);
            right.Children.Add(_hudEtaText);
            Grid.SetColumn(right, 2);

            g.Children.Add(ringHost);
            g.Children.Add(mid);
            g.Children.Add(right);
            card.Child = g;
            return card;
        }

        private Border BuildRadarHero()
        {
            var card = new Border
            {
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Height = 112,
                Margin = new Thickness(0, 0, 0, 10),
                ClipToBounds = true
            };
            Bind(card, Border.BackgroundProperty, "BgInput");
            Bind(card, Border.BorderBrushProperty, "BorderSubtle");

            var g = new Grid();
            var ringsHost = new Grid { Width = 96, Height = 96, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
            _radarSb = new Storyboard { RepeatBehavior = RepeatBehavior.Forever };

            Brush[] ringBrushes = {
                new SolidColorBrush(Color.FromRgb(66, 133, 244)),
                new SolidColorBrush(Color.FromRgb(155, 114, 203)),
                new SolidColorBrush(Color.FromRgb(122, 168, 255))
            };
            for (int i = 0; i < 3; i++)
            {
                var ring = new System.Windows.Shapes.Ellipse
                {
                    Width = 84,
                    Height = 84,
                    Stroke = ringBrushes[i],
                    StrokeThickness = 1.6,
                    Opacity = 0.0,
                    RenderTransformOrigin = new Point(0.5, 0.5),
                    RenderTransform = new ScaleTransform(0.3, 0.3)
                };
                TimeSpan begin = TimeSpan.FromMilliseconds(i * 650);
                TimeSpan dur = TimeSpan.FromMilliseconds(1950);
                var ease = new QuadraticEase { EasingMode = EasingMode.EaseOut };

                var sx = new DoubleAnimation(0.28, 1.45, dur) { BeginTime = begin, EasingFunction = ease };
                var sy = new DoubleAnimation(0.28, 1.45, dur) { BeginTime = begin, EasingFunction = ease };
                var op = new DoubleAnimation(0.8, 0.0, dur) { BeginTime = begin, EasingFunction = ease };
                Storyboard.SetTarget(sx, ring);
                Storyboard.SetTargetProperty(sx, new PropertyPath("(UIElement.RenderTransform).(ScaleTransform.ScaleX)"));
                Storyboard.SetTarget(sy, ring);
                Storyboard.SetTargetProperty(sy, new PropertyPath("(UIElement.RenderTransform).(ScaleTransform.ScaleY)"));
                Storyboard.SetTarget(op, ring);
                Storyboard.SetTargetProperty(op, new PropertyPath("Opacity"));
                _radarSb.Children.Add(sx);
                _radarSb.Children.Add(sy);
                _radarSb.Children.Add(op);
                ringsHost.Children.Add(ring);
            }

            // Center Gemini Sparkle
            var sparkle = new System.Windows.Shapes.Path
            {
                Data = Geometry.Parse("M 13,0 Q 13,13 26,13 Q 13,13 13,26 Q 13,13 0,13 Q 13,13 13,0 Z"),
                Fill = MakeGeminiGradient(),
                Width = 26,
                Height = 26,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                RenderTransformOrigin = new Point(0.5, 0.5),
                RenderTransform = new ScaleTransform(1, 1)
            };
            var pulseX = new DoubleAnimation(0.9, 1.12, TimeSpan.FromMilliseconds(950)) { AutoReverse = true };
            var pulseY = new DoubleAnimation(0.9, 1.12, TimeSpan.FromMilliseconds(950)) { AutoReverse = true };
            Storyboard.SetTarget(pulseX, sparkle);
            Storyboard.SetTargetProperty(pulseX, new PropertyPath("(UIElement.RenderTransform).(ScaleTransform.ScaleX)"));
            Storyboard.SetTarget(pulseY, sparkle);
            Storyboard.SetTargetProperty(pulseY, new PropertyPath("(UIElement.RenderTransform).(ScaleTransform.ScaleY)"));
            _radarSb.Children.Add(pulseX);
            _radarSb.Children.Add(pulseY);
            ringsHost.Children.Add(sparkle);

            _radarStatusText = new TextBlock
            {
                Text = "Ready to scan nearby",
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Bottom,
                Margin = new Thickness(0, 0, 0, 6)
            };
            Bind(_radarStatusText, TextBlock.ForegroundProperty, "TextMuted");

            g.Children.Add(ringsHost);
            g.Children.Add(_radarStatusText);
            card.Child = g;
            return card;
        }

        private void UpdateTransferHud(Dictionary<string, object> xfer)
        {
            if (xfer != null)
            {
                _hudHoldTimer.Stop();
                _wasTransferActive = true;
                _transferHud.Visibility = Visibility.Visible;

                string dir = xfer["direction"] as string ?? "send";
                string fname = xfer["file_name"] as string ?? "file";
                string peer = xfer["peer_name"] as string ?? "";
                string doneH = xfer["bytes_done_human"] as string ?? "0 B";
                string totH = xfer["total_bytes_human"] as string ?? "0 B";
                double pct = Convert.ToDouble(xfer["percent"]);
                string spd = xfer["speed_human"] as string ?? "0 B/s";
                double eta = Convert.ToDouble(xfer["eta_secs"]);

                _hudTitleText.Text = dir == "receive"
                    ? ("Receiving from " + peer)
                    : ("Sending to " + peer);
                _hudFileText.Text = fname;
                _hudBytesText.Text = string.Format("{0} / {1}", doneH, totH);
                _hudSpeedText.Text = spd;
                _hudEtaText.Text = eta >= 1.0 ? string.Format("{0:F0}s left", eta) : "Almost done";
                _hudPctText.Text = string.Format("{0:F0}%", pct);

                UpdateTransferRing(pct, false);
                double trackW = _hudBarTrack.ActualWidth > 20 ? _hudBarTrack.ActualWidth : 340;
                double targetW = Math.Max(6, trackW * Math.Min(1.0, pct / 100.0));
                _hudBarFill.BeginAnimation(WidthProperty, new DoubleAnimation(targetW, TimeSpan.FromMilliseconds(95)));

                if (!_hudSpinRunning && IsVisible && WindowState != WindowState.Minimized)
                {
                    _hudSpinSb.Begin();
                    _hudSpinRunning = true;
                }
            }
            else if (_wasTransferActive)
            {
                _wasTransferActive = false;
                if (_hudSpinRunning)
                {
                    _hudSpinSb.Stop();
                    _hudSpinRunning = false;
                }
                UpdateTransferRing(100.0, true);
                _hudPctText.Text = "✓";
                _hudSpeedText.Text = "Done";
                _hudEtaText.Text = "Complete";
                double trackW = _hudBarTrack.ActualWidth > 20 ? _hudBarTrack.ActualWidth : 340;
                _hudBarFill.BeginAnimation(WidthProperty, new DoubleAnimation(trackW, TimeSpan.FromMilliseconds(160)));
                PlayCompletionBurst();
                _hudHoldTimer.Stop();
                _hudHoldTimer.Start();
            }
        }

        private void UpdateTransferRing(double pct, bool completed)
        {
            _hudArcPath.Stroke = completed ? (Brush)_accentEmerald : MakeGeminiGradient();
            double p = Math.Max(0.0, Math.Min(99.9, pct));
            if (completed) p = 99.99;
            if (p < 0.5)
            {
                _hudArcPath.Data = Geometry.Empty;
                return;
            }
            double r = 27.75;
            double cx = 30.0, cy = 30.0;
            double angle = (p / 100.0) * 2.0 * Math.PI - Math.PI / 2.0;
            double x0 = cx, y0 = cy - r;
            double x1 = cx + r * Math.Cos(angle);
            double y1 = cy + r * Math.Sin(angle);
            bool largeArc = p > 50.0;
            string geom = string.Format(
                System.Globalization.CultureInfo.InvariantCulture,
                "M {0:F2},{1:F2} A {2:F2},{2:F2} 0 {3} 1 {4:F2},{5:F2}",
                x0, y0, r, largeArc ? 1 : 0, x1, y1);
            _hudArcPath.Data = Geometry.Parse(geom);
        }

        private void PlayCompletionBurst()
        {
            try
            {
                var ease = new BackEase { EasingMode = EasingMode.EaseOut, Amplitude = 0.6 };
                var st = _hudPctText.RenderTransform as ScaleTransform;
                if (st != null)
                {
                    st.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(0.5, 1.15, TimeSpan.FromMilliseconds(260)) { EasingFunction = ease });
                    st.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(0.5, 1.15, TimeSpan.FromMilliseconds(260)) { EasingFunction = ease });
                }
                var bt = _hudBurstRing.RenderTransform as ScaleTransform;
                if (bt != null)
                {
                    bt.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(1.0, 1.55, TimeSpan.FromMilliseconds(550)));
                    bt.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(1.0, 1.55, TimeSpan.FromMilliseconds(550)));
                }
                _hudBurstRing.BeginAnimation(OpacityProperty, new DoubleAnimation(0.85, 0.0, TimeSpan.FromMilliseconds(550)));
            }
            catch { }
        }

        private void UpdateRadarState(bool scanning)
        {
            bool active = scanning && IsVisible && WindowState != WindowState.Minimized;
            _radarStatusText.Text = scanning ? "Scanning AirDrop / Quick Share nearby…" : "Ready to scan nearby";
            _radarStatusText.Foreground = scanning ? _accentTeal : _textMuted;
            if (active && !_radarRunning)
            {
                _radarSb.Begin();
                _radarRunning = true;
            }
            else if (!active && _radarRunning)
            {
                _radarSb.Stop();
                _radarRunning = false;
            }
        }

        private void SyncAnimationVisibility()
        {
            bool vis = IsVisible && WindowState != WindowState.Minimized;
            if (!vis)
            {
                if (_radarRunning) { _radarSb.Stop(); _radarRunning = false; }
                if (_hudSpinRunning) { _hudSpinSb.Stop(); _hudSpinRunning = false; }
            }
            else if (_lastState != null)
            {
                bool scanning = Convert.ToBoolean(_lastState["scanning"]);
                UpdateRadarState(scanning);
            }
        }

        private void AnimateConsentOpen()
        {
            try
            {
                _consentCard.RenderTransformOrigin = new Point(0.5, 0.5);
                var st = new ScaleTransform(0.92, 0.92);
                _consentCard.RenderTransform = st;
                var ease = new BackEase { EasingMode = EasingMode.EaseOut, Amplitude = 0.35 };
                st.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(0.92, 1.0, TimeSpan.FromMilliseconds(220)) { EasingFunction = ease });
                st.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(0.92, 1.0, TimeSpan.FromMilliseconds(220)) { EasingFunction = ease });
                _consentOverlay.BeginAnimation(OpacityProperty, new DoubleAnimation(0.0, 1.0, TimeSpan.FromMilliseconds(180)));
            }
            catch { }
        }
    }
}
