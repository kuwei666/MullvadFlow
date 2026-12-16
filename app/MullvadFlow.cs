using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace MullvadFlow
{
    static class Program
    {
        // 自动定位 MullvadFlow 根目录（支持环境变量 MULLVADFLOW_ROOT、exe 同目录或上级目录）
        public static readonly string RootDir = ResolveRootDir();
        private static readonly object LogLock = new object();

        private static string ResolveRootDir()
        {
            try
            {
                string envRoot = Environment.GetEnvironmentVariable("MULLVADFLOW_ROOT");
                if (!string.IsNullOrEmpty(envRoot) && File.Exists(Path.Combine(envRoot, "Start-MullvadSmart.ps1")))
                    return envRoot;
                string exeDir = Path.GetDirectoryName(Application.ExecutablePath);
                if (!string.IsNullOrEmpty(exeDir))
                {
                    if (File.Exists(Path.Combine(exeDir, "Start-MullvadSmart.ps1")))
                        return exeDir;
                    DirectoryInfo parent = Directory.GetParent(exeDir);
                    if (parent != null && File.Exists(Path.Combine(parent.FullName, "Start-MullvadSmart.ps1")))
                        return parent.FullName;
                }
            }
            catch { }
            return AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
        }

        public static bool IsBlockedSsid(string ssid)
        {
            if (string.IsNullOrEmpty(ssid)) return false;
            try
            {
                string cfg = Path.Combine(RootDir, "config", "blocked-ssids.txt");
                if (!File.Exists(cfg)) return false;
                string lower = ssid.ToLowerInvariant();
                foreach (string raw in File.ReadAllLines(cfg, Encoding.UTF8))
                {
                    string pat = raw.Trim();
                    if (pat.Length == 0 || pat.StartsWith("#")) continue;
                    if (lower.Contains(pat.ToLowerInvariant())) return true;
                }
            }
            catch { }
            return false;
        }

        public static void Log(string s)
        {
            lock (LogLock)
            {
                try
                {
                    string appDir = Path.Combine(RootDir, "app");
                    if (!Directory.Exists(appDir)) Directory.CreateDirectory(appDir);
                    File.AppendAllText(Path.Combine(appDir, "run.log"),
                        DateTime.Now.ToString("HH:mm:ss.fff") + "  " + s + "\r\n", new UTF8Encoding(false));
                }
                catch { }
            }
        }
        [STAThread]
        static void Main()
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | SecurityProtocolType.Tls11;
            if (!IsAdmin())
            {
                if (WinActivate.Run()) return;
                // 计划任务路径在本机重启后会把 GUI 降级成 Low IL（改不了 DNS/代理/服务，也连不上 Mullvad daemon），
                // 所以一律走 UAC 提权：一次 UAC 换一个真正的 High IL 窗口。
                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo(Application.ExecutablePath);
                    psi.Verb = "runas";
                    psi.UseShellExecute = true;
                    Process.Start(psi);
                    Log("spawned elevated instance via UAC");
                }
                catch (Exception ex)
                {
                    Log("runas failed: " + ex.Message);
                    MessageBox.Show("需要管理员权限才能修改系统代理与 DNS。\r\n\r\n" + ex.Message,
                        "Mullvad 智能分流", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
                return;
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Log("entering Application.Run pid=" + Process.GetCurrentProcess().Id);
            Application.Run(new MainForm());
            Log("Application.Run returned pid=" + Process.GetCurrentProcess().Id);
        }

        public static bool IsAdmin()
        {
            try
            {
                WindowsPrincipal p = new WindowsPrincipal(WindowsIdentity.GetCurrent());
                return p.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }
    }

    internal static class WinActivate
    {
        [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private static extern IntPtr FindWindow(string cls, string title);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern bool ShowWindow(IntPtr h, int cmd);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern bool SetForegroundWindow(IntPtr h);

        public static bool Run()
        {
            IntPtr h = FindWindow(null, "Mullvad 智能分流");
            if (h == IntPtr.Zero) return false;
            ShowWindow(h, 9);
            SetForegroundWindow(h);
            return true;
        }
    }
    public class MainForm : Form
    {
        private Label lblState;
        private Label lblRoute;
        private Label lblInfo;
        private Label lblBusy;
        private Button btnOn;
        private Button btnOff;
        private Button btnRefresh;
        private RichTextBox txtLog;
        private System.Windows.Forms.Timer timer;
        private System.Windows.Forms.Timer actionTimer;

        private bool busy = false;
        private bool closing = false;
        private bool blockedBySsid = false;
        private volatile bool suppressCliPoll = false;
        private int refreshInFlight = 0;
        private int refreshVersion = 0;
        private readonly object cliPollLock = new object();
        private string pendingActionId = null;
        private string scriptPath;
        private string cachedExitInfo = "";
        private bool cachedExitOk = false;
        private DateTime lastExitCheckUtc = DateTime.MinValue;

        private const string ProxyHost = "127.0.0.1";
        private const int MainPort = 7890;
        private const int BridgePort = 17891;

        public MainForm()
        {
            scriptPath = Path.Combine(Program.RootDir, "Start-MullvadSmart.ps1");
            BuildUi();
            Append("就绪。目标：国内直连，国外走 Mullvad。", Color.DimGray);
            RefreshState();
            timer = new System.Windows.Forms.Timer();
            timer.Interval = 8000;
            timer.Tick += delegate { RefreshState(); };
            timer.Start();

            // 自动化动作钩子：非提权验收驱动无法跨 UIPI 点击提权窗口，
            // 由本进程（提权）每秒检查一次 app\ui-action.txt 并执行与手工点击完全相同的按钮处理器。
            actionTimer = new System.Windows.Forms.Timer();
            actionTimer.Interval = 1000;
            actionTimer.Tick += delegate { CheckActionFile(); };
            actionTimer.Start();
        }

        private void CheckActionFile()
        {
            try
            {
                if (closing) return;
                string actPath = Path.Combine(Program.RootDir, "app", "ui-action.txt");
                if (!File.Exists(actPath)) return;
                string raw = "";
                try { raw = File.ReadAllText(actPath, Encoding.UTF8).Trim(); } catch { return; }
                if (raw.Length == 0) { try { File.Delete(actPath); } catch { } return; }
                try { File.Delete(actPath); } catch { }

                string act = raw;
                string reqId = "";
                int sep = raw.IndexOf(':');
                if (sep >= 0)
                {
                    act = raw.Substring(0, sep).Trim().ToLowerInvariant();
                    reqId = raw.Substring(sep + 1).Trim();
                }
                else
                {
                    act = raw.ToLowerInvariant();
                }

                Program.Log("ui-action-received: " + act + " id=" + reqId + " busy=" + busy);
                if (busy || closing)
                {
                    Program.Log("ui-action-rejected: " + act + " id=" + reqId + " reason=" + (closing ? "closing" : "busy"));
                    return;
                }

                pendingActionId = reqId;
                try
                {
                    if (act == "open" && btnOn.Enabled)
                    {
                        btnOn.PerformClick();
                    }
                    else if (act == "close" && btnOff.Enabled)
                    {
                        btnOff.PerformClick();
                    }
                    else if (act == "refresh" && btnRefresh.Enabled)
                    {
                        btnRefresh.PerformClick();
                    }
                    else
                    {
                        Program.Log("ui-action-rejected: " + act + " id=" + reqId + " reason=disabled_or_unknown");
                    }
                }
                finally
                {
                    pendingActionId = null;
                }
            }
            catch (Exception ex) { Program.Log("ui-action check failed: " + ex.Message); }
        }

        private void BuildUi()
        {
            Text = "Mullvad 智能分流";
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(640, 620);
            MinimumSize = new Size(560, 560);
            Font = new Font("Microsoft YaHei UI", 9F);
            BackColor = Color.White;
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            lblState = new Label();
            lblState.Location = new Point(18, 14);
            lblState.Size = new Size(600, 40);
            lblState.Font = new Font("Microsoft YaHei UI", 18F, FontStyle.Bold);
            lblState.Text = "正在检测…";
            lblState.ForeColor = Color.Gray;

            lblRoute = new Label();
            lblRoute.Location = new Point(20, 56);
            lblRoute.Size = new Size(600, 22);
            lblRoute.Font = new Font("Microsoft YaHei UI", 9.5F);
            lblRoute.ForeColor = Color.DimGray;
            lblRoute.Text = "国内网站/软件 → 本地宽带直连     国外网站 → Mullvad 隧道";

            lblInfo = new Label();
            lblInfo.Location = new Point(20, 86);
            lblInfo.Size = new Size(600, 108);
            lblInfo.Font = new Font("Consolas", 9F);
            lblInfo.ForeColor = Color.FromArgb(40, 40, 40);

            btnOn = new Button();
            btnOn.Text = "一键开启分流";
            btnOn.Location = new Point(20, 204);
            btnOn.Size = new Size(190, 46);
            btnOn.Font = new Font("Microsoft YaHei UI", 11F, FontStyle.Bold);
            btnOn.BackColor = Color.FromArgb(22, 160, 133);
            btnOn.ForeColor = Color.White;
            btnOn.FlatStyle = FlatStyle.Flat;
            btnOn.FlatAppearance.BorderSize = 0;
            btnOn.Click += delegate { RunScript("-Start"); };

            btnOff = new Button();
            btnOff.Text = "关闭分流";
            btnOff.Location = new Point(224, 204);
            btnOff.Size = new Size(150, 46);
            btnOff.Font = new Font("Microsoft YaHei UI", 10F);
            btnOff.Click += delegate { RunScript("-FullExit"); };

            btnRefresh = new Button();
            btnRefresh.Text = "刷新状态";
            btnRefresh.Location = new Point(388, 204);
            btnRefresh.Size = new Size(120, 46);
            btnRefresh.Font = new Font("Microsoft YaHei UI", 10F);
            btnRefresh.Click += delegate { RefreshState(true); };

            lblBusy = new Label();
            lblBusy.Location = new Point(20, 258);
            lblBusy.Size = new Size(600, 20);
            lblBusy.ForeColor = Color.FromArgb(200, 120, 0);
            lblBusy.Text = "";

            txtLog = new RichTextBox();
            txtLog.Location = new Point(20, 282);
            txtLog.Size = new Size(600, 318);
            txtLog.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
            txtLog.ReadOnly = true;
            txtLog.BackColor = Color.FromArgb(248, 248, 248);
            txtLog.BorderStyle = BorderStyle.FixedSingle;
            txtLog.Font = new Font("Consolas", 8.5F);
            txtLog.WordWrap = true;

            Controls.Add(lblState);
            Controls.Add(lblRoute);
            Controls.Add(lblInfo);
            Controls.Add(btnOn);
            Controls.Add(btnOff);
            Controls.Add(btnRefresh);
            Controls.Add(lblBusy);
            Controls.Add(txtLog);
        }

        // ---------------- 状态检测（后台线程，单飞 + 版本号防乱序覆盖） ----------------

        private void RefreshState()
        {
            RefreshState(false);
        }

        private void RefreshState(bool forceExitCheck)
        {
            if (busy || closing) return;
            if (Interlocked.CompareExchange(ref refreshInFlight, 1, 0) != 0) return;
            int myVer = Interlocked.Increment(ref refreshVersion);
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    string ssid = GetSsid();
                    bool pMain = PortOpen(MainPort);
                    bool pBridge = PortOpen(BridgePort);
                    bool main = pMain || ProcOn("mihomo");
                    bool bridge = pBridge || ProcOn("mihomo-bridge");
                    int proxy = ProxyEnabled();
                    string dns = WlanDns();
                    string mv = MullvadStatus();
                    string exitInfo = "";
                    bool exitOk = false;

                    if (main && pMain && pBridge && !suppressCliPoll)
                    {
                        bool cacheValid = !forceExitCheck &&
                                          cachedExitInfo.Length > 0 &&
                                          (DateTime.UtcNow - lastExitCheckUtc).TotalSeconds < 30;
                        if (cacheValid)
                        {
                            exitInfo = cachedExitInfo;
                            exitOk = cachedExitOk;
                        }
                        else
                        {
                            exitInfo = ExitInfo(out exitOk);
                            cachedExitInfo = exitInfo;
                            cachedExitOk = exitOk;
                            lastExitCheckUtc = DateTime.UtcNow;
                        }
                    }
                    else
                    {
                        cachedExitInfo = "";
                        cachedExitOk = false;
                        lastExitCheckUtc = DateTime.MinValue;
                    }

                    if (myVer != Thread.VolatileRead(ref refreshVersion)) return;

                    try
                    {
                        BeginInvoke((MethodInvoker)delegate
                        {
                            if (closing || myVer != Thread.VolatileRead(ref refreshVersion)) return;
                            ApplyState(ssid, main, bridge, pMain, pBridge, proxy, dns, mv, exitInfo, exitOk);
                        });
                    }
                    catch { }
                }
                finally
                {
                    Interlocked.Exchange(ref refreshInFlight, 0);
                }
            });
        }

        private void ApplyState(string ssid, bool main, bool bridge, bool pMain, bool pBridge,
                                int proxy, string dns, string mv, string exitInfo, bool exitOk)
        {
            if (closing) return;
            bool full = main && bridge && pMain && pBridge && proxy == 1;
            bool none = !main && !bridge && proxy == 0;
            bool blocked = Program.IsBlockedSsid(ssid);

            blockedBySsid = blocked;

            if (blocked)
            {
                lblState.Text = "⛔ 当前 Wi-Fi 命中禁用名单 — 已禁用分流";
                lblState.ForeColor = Color.Firebrick;
            }
            else if (full && exitOk)
            {
                lblState.Text = "● 分流运行中";
                lblState.ForeColor = Color.FromArgb(22, 160, 133);
            }
            else if (full)
            {
                lblState.Text = "⚠ 代理端口在线但出口异常（建议点「刷新状态」或重连）";
                lblState.ForeColor = Color.DarkOrange;
            }
            else if (none)
            {
                lblState.Text = "○ 分流已关闭（全部直连）";
                lblState.ForeColor = Color.Gray;
            }
            else
            {
                lblState.Text = "⚠ 状态不完整，建议点「一键开启」";
                lblState.ForeColor = Color.DarkOrange;
            }

            StringBuilder sb = new StringBuilder();
            sb.AppendLine("当前网络    : " + (string.IsNullOrEmpty(ssid) ? "<未连接 WiFi / 有线>" : ssid));
            sb.AppendLine("Mullvad     : " + mv);
            sb.AppendLine("规则引擎    : 主实例 " + (main ? "运行" : "停止") + " / 桥实例 " + (bridge ? "运行" : "停止"));
            sb.AppendLine("监听端口    : 7890 " + (pMain ? "✓" : "✗") + "   17891 " + (pBridge ? "✓" : "✗"));
            sb.AppendLine("系统代理    : " + (proxy == 1 ? ProxyHost + ":" + MainPort : "关闭"));
            sb.AppendLine("WiFi DNS    : " + dns);
            if (exitInfo.Length > 0) sb.AppendLine("出口        : " + exitInfo);

            lblInfo.Text = sb.ToString();

            btnOn.Enabled = !busy && !closing && !blocked;
            btnOff.Enabled = !busy && !closing;
            btnRefresh.Enabled = !busy && !closing;
        }

        // ---------------- 执行脚本（单一后台线程管理完整生命周期） ----------------

        private void RunScript(string arg)
        {
            if (busy || closing) return;

            string reqId = pendingActionId ?? "";

            if (!File.Exists(scriptPath))
            {
                Program.Log("script-failed-start: " + arg + " id=" + reqId + " reason=script_missing");
                MessageBox.Show("找不到脚本：\r\n" + scriptPath, "Mullvad 智能分流",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            bool fullExit = (arg == "-FullExit");
            bool prevSuppress = suppressCliPoll;
            bool prevTimerRunning = (timer != null && timer.Enabled);

            // 立刻使在途刷新失效，并第一时间禁止完整退出期间的任何 CLI 轮询
            Interlocked.Increment(ref refreshVersion);
            busy = true;
            SetBusy(true);
            if (fullExit)
            {
                suppressCliPoll = true;
                if (timer != null) timer.Stop();
            }

            if (arg == "-Start") lblBusy.Text = "正在开启，等待 Mullvad 隧道就绪（约 30 秒）…";
            else if (fullExit) lblBusy.Text = "正在完整退出：停分流 → 断开 Mullvad → 退出托盘 → 停服务…";
            else lblBusy.Text = "正在关闭…";
            Append("", Color.Black);
            Append("> " + (arg == "-Start" ? "一键开启分流" : (fullExit ? "关闭分流（完整退出）" : "关闭引擎")), Color.FromArgb(90, 90, 90));

            ThreadPool.QueueUserWorkItem(delegate
            {
                // 仅 -Start 做 SSID 闸门检查，放到后台避免阻塞 UI 线程
                if (arg == "-Start")
                {
                    string ssid = GetSsid();
                    if (Program.IsBlockedSsid(ssid))
                    {
                        Program.Log("script-failed-start: " + arg + " id=" + reqId + " reason=ssid_blocked");
                        SafeUiInvoke(delegate
                        {
                            busy = false;
                            SetBusy(false);
                            lblBusy.Text = "";
                            MessageBox.Show("当前 Wi-Fi（" + ssid + "）命中 config\\blocked-ssids.txt，按配置不启动任何代理 / VPN 组件。\r\n请切换到其他网络或修改配置文件后再试。",
                                "Mullvad 智能分流", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        });
                        return;
                    }
                }

                // 完整退出启动脚本前，等待任何已进入 cliPollLock 的后台 mullvad status 结束，确保不会在停服后晚到拉活
                if (fullExit)
                {
                    lock (cliPollLock) { }
                }

                string cmd = "-NoProfile -ExecutionPolicy Bypass -Command \"[Console]::OutputEncoding=[Text.Encoding]::UTF8; & '" +
                             scriptPath + "' " + arg + "\"";

                ProcessStartInfo psi = new ProcessStartInfo("powershell.exe", cmd);
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                try
                {
                    psi.StandardOutputEncoding = Encoding.UTF8;
                    psi.StandardErrorEncoding = Encoding.UTF8;
                }
                catch { }

                int exitCode = -1;
                bool started = false;
                string startErr = null;

                using (ManualResetEventSlim outDone = new ManualResetEventSlim(false))
                using (ManualResetEventSlim errDone = new ManualResetEventSlim(false))
                using (Process p = new Process())
                {
                    p.StartInfo = psi;
                    p.OutputDataReceived += delegate (object s, DataReceivedEventArgs e)
                    {
                        if (e.Data == null) { try { outDone.Set(); } catch { } return; }
                        string t = e.Data.TrimStart();
                        Color c = Color.Black;
                        if (t.StartsWith("[FAIL]") || t.StartsWith("[X]")) c = Color.Firebrick;
                        else if (t.StartsWith("[OK]")) c = Color.FromArgb(22, 130, 60);
                        else if (t.StartsWith("[WARN]") || t.StartsWith("[!]")) c = Color.FromArgb(200, 120, 0);
                        Append(e.Data, c);
                    };
                    p.ErrorDataReceived += delegate (object s, DataReceivedEventArgs e)
                    {
                        if (e.Data == null) { try { errDone.Set(); } catch { } return; }
                        if (e.Data.Trim().Length > 0) Append(e.Data, Color.Firebrick);
                    };

                    try
                    {
                        p.Start();
                        started = true;
                        Program.Log("script-started: " + arg + " id=" + reqId + " pid=" + p.Id);
                        p.BeginOutputReadLine();
                        p.BeginErrorReadLine();
                        // 必须用带超时的 WaitForExit(int) 轮询：无参 WaitForExit() 会额外无限等待重定向管道 EOF，
                        // 而 Start-MullvadSmart.ps1 派生的常驻子进程（mihomo 等）若继承管道句柄会导致无参 WaitForExit() 永久挂死。
                        while (!p.WaitForExit(500)) { }
                        exitCode = p.ExitCode;
                        // 有界等待异步输出流冲净：若后代进程继承了句柄未关，不无限挂死 GUI
                        outDone.Wait(1500);
                        errDone.Wait(500);
                        try { p.CancelOutputRead(); } catch { }
                        try { p.CancelErrorRead(); } catch { }
                    }
                    catch (Exception ex)
                    {
                        startErr = ex.Message;
                        if (!started)
                        {
                            Program.Log("script-failed-start: " + arg + " id=" + reqId + " err=" + ex.Message);
                        }
                        else
                        {
                            Program.Log("script-wait-error: " + arg + " id=" + reqId + " err=" + ex.Message);
                        }
                    }
                }

                if (started)
                {
                    Program.Log("script-finished: " + arg + " id=" + reqId + " code=" + exitCode);
                }

                SafeUiInvoke(delegate
                {
                    if (!started)
                    {
                        busy = false;
                        suppressCliPoll = prevSuppress;
                        if (prevTimerRunning && timer != null && !timer.Enabled) timer.Start();
                        SetBusy(false);
                        lblBusy.Text = "";
                        Append("启动失败: " + (startErr ?? "未知错误"), Color.Firebrick);
                        return;
                    }

                    if (fullExit && exitCode == 0)
                    {
                        // 完整退出成功：保持 busy/closing 与所有按钮禁用直至窗口自退
                        closing = true;
                        busy = true;
                        suppressCliPoll = true;
                        SetBusy(true);
                        lblBusy.Text = "完整退出成功，窗口即将关闭…";
                        if (timer != null) timer.Stop();
                        if (actionTimer != null) actionTimer.Stop();
                        Append("> 完整退出成功：分流关闭、DNS 还原、Mullvad 已断开、托盘已退出、服务已停", Color.FromArgb(22, 130, 60));
                        Append("> 本窗口即将关闭。下次双击桌面「Mullvad 分流」即可重新开启。", Color.DimGray);
                        System.Windows.Forms.Timer t = new System.Windows.Forms.Timer();
                        t.Interval = 1500;
                        t.Tick += delegate { t.Stop(); t.Dispose(); Application.Exit(); };
                        t.Start();
                        return;
                    }

                    busy = false;
                    SetBusy(false);
                    lblBusy.Text = "";

                    if (fullExit)
                    {
                        // 失败留窗时保持停止轮询，避免 8 秒定时把服务拉活
                        suppressCliPoll = true;
                        if (timer != null) timer.Stop();
                        Append("> 完整退出未完成（脚本退出码 " + exitCode + "），本窗口保持打开；请按上方红色步骤处理后重试", Color.Firebrick);
                    }
                    else if (exitCode == 0)
                    {
                        suppressCliPoll = false;
                        if (timer != null && !timer.Enabled) timer.Start();
                        Append("> 完成", Color.FromArgb(90, 90, 90));
                    }
                    else
                    {
                        // -Start 等失败：保留之前的抑制状态，不擅自解除 FullExit 留下的轮询保护
                        suppressCliPoll = prevSuppress;
                        if (!suppressCliPoll && timer != null && !timer.Enabled) timer.Start();
                        Append("> 执行未完成（脚本退出码 " + exitCode + "），请查看上方红色提示", Color.Firebrick);
                    }
                    RefreshState(true);
                });
            });
        }

        private void SafeUiInvoke(MethodInvoker action)
        {
            try
            {
                if (IsDisposed || !IsHandleCreated) return;
                BeginInvoke(action);
            }
            catch { }
        }

        private void SetBusy(bool b)
        {
            btnOn.Enabled = !b && !closing && !blockedBySsid;
            btnOff.Enabled = !b && !closing;
            btnRefresh.Enabled = !b && !closing;
        }

        private void Append(string line, Color color)
        {
            try
            {
                if (IsDisposed) return;
                if (InvokeRequired)
                {
                    if (!IsHandleCreated) return;
                    BeginInvoke((MethodInvoker)delegate { Append(line, color); });
                    return;
                }
                if (txtLog.TextLength > 60000)
                {
                    txtLog.Clear();
                    txtLog.AppendText("…（日志过长，已清空前面的内容）\r\n");
                }
                txtLog.SelectionStart = txtLog.TextLength;
                txtLog.SelectionLength = 0;
                txtLog.SelectionColor = color;
                txtLog.AppendText(line + "\r\n");
                txtLog.ScrollToCaret();
            }
            catch { }
        }

        // ---------------- 系统探测 ----------------

        private static string RunCmd(string exe, string args, int timeoutMs)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(exe, args);
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.StandardOutputEncoding = Encoding.GetEncoding(936);
                psi.StandardErrorEncoding = Encoding.GetEncoding(936);

                StringBuilder sbOut = new StringBuilder();
                using (ManualResetEventSlim outDone = new ManualResetEventSlim(false))
                using (ManualResetEventSlim errDone = new ManualResetEventSlim(false))
                using (Process p = new Process())
                {
                    p.StartInfo = psi;
                    p.OutputDataReceived += delegate (object s, DataReceivedEventArgs e)
                    {
                        if (e.Data == null) { try { outDone.Set(); } catch { } return; }
                        lock (sbOut) { sbOut.AppendLine(e.Data); }
                    };
                    p.ErrorDataReceived += delegate (object s, DataReceivedEventArgs e)
                    {
                        if (e.Data == null) { try { errDone.Set(); } catch { } return; }
                    };
                    p.Start();
                    p.BeginOutputReadLine();
                    p.BeginErrorReadLine();
                    if (!p.WaitForExit(timeoutMs))
                    {
                        try { p.Kill(); } catch { }
                        p.WaitForExit(2000);
                    }
                    outDone.Wait(1500);
                    errDone.Wait(500);
                    try { p.CancelOutputRead(); } catch { }
                    try { p.CancelErrorRead(); } catch { }
                }
                lock (sbOut) { return sbOut.ToString(); }
            }
            catch (Exception ex) { Program.Log("RunCmd FAIL: " + exe + " :: " + ex.Message); return ""; }
        }

        private static string GetSsid()
        {
            // 提权后 netsh wlan 会被拒（WlanQueryInterface 错误 5: 拒绝访问），改用连接配置文件取 SSID
            string outp = RunCmd("powershell.exe",
                "-NoProfile -Command \"(Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -eq 'WLAN' } | Select-Object -First 1).Name\"",
                9000);
            return outp.Trim();
        }

        private static string WlanDns()
        {
            string outp = RunCmd("powershell.exe",
                "-NoProfile -Command \"(Get-DnsClientServerAddress -InterfaceAlias 'WLAN' -AddressFamily IPv4).ServerAddresses -join ','\"",
                6000);
            string v = outp.Trim();
            return v.Length == 0 ? "(未取到)" : v;
        }

        private string MullvadStatus()
        {
            // 串行化 CLI 查询与 -FullExit，且每次调用前重查抑制标志与服务状态：
            // MullvadVPN 非 Running 时绝不调 mullvad.exe，防止把已停服务拉活并触发托盘复活。
            lock (cliPollLock)
            {
                try
                {
                    using (ServiceController sc = new ServiceController("MullvadVPN"))
                    {
                        ServiceControllerStatus st = sc.Status;
                        if (st == ServiceControllerStatus.Stopped || st == ServiceControllerStatus.StopPending)
                            return "未连接（服务已停）";
                        if (st == ServiceControllerStatus.StartPending)
                            return "服务启动中";
                        if (st != ServiceControllerStatus.Running)
                            return "未连接（服务状态：" + st + "）";
                    }
                }
                catch (InvalidOperationException ex)
                {
                    Win32Exception w32 = ex.InnerException as Win32Exception;
                    if (w32 != null && w32.NativeErrorCode == 1060)
                        return "未安装（缺少 MullvadVPN 服务）";
                    Program.Log("ServiceController MullvadVPN check failed: " + ex.Message);
                    return "状态未知";
                }
                catch (Exception ex)
                {
                    Program.Log("ServiceController MullvadVPN check failed: " + ex.Message);
                    return "状态未知";
                }

                if (suppressCliPoll || closing) return "服务运行中（暂停轮询）";

                string cli = @"C:\Program Files\Mullvad VPN\resources\mullvad.exe";
                string outp = File.Exists(cli) ? RunCmd(cli, "status", 10000) : "";
                if (outp.IndexOf("Connecting", StringComparison.OrdinalIgnoreCase) >= 0) return "连接中";
                if (outp.IndexOf("Connected", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    outp.IndexOf("Disconnected", StringComparison.OrdinalIgnoreCase) < 0) return "已连接";
                if (outp.IndexOf("Disconnected", StringComparison.OrdinalIgnoreCase) >= 0) return "未连接";

                // CLI 拿不到输出时，回落到隧道网卡上的地址（只有连上才会分配 10.x/32）
                string ad = RunCmd("powershell.exe",
                    "-NoProfile -Command \"(Get-NetIPAddress -InterfaceAlias 'Mullvad' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress\"", 9000).Trim();
                return ad.Length == 0 ? "未连接" : "已连接";
            }
        }

        private static string ExitInfo(out bool exitOk)
        {
            exitOk = false;
            for (int attempt = 0; attempt < 2; attempt++)
            {
                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("https://am.i.mullvad.net/json");
                    req.Proxy = new WebProxy(ProxyHost, MainPort);
                    req.Timeout = 8000;
                    req.ReadWriteTimeout = 8000;
                    req.KeepAlive = false;
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    using (StreamReader sr = new StreamReader(resp.GetResponseStream()))
                    {
                        string body = sr.ReadToEnd();
                        Match isMv = Regex.Match(body, "\"mullvad_exit_ip\"\\s*:\\s*(true|false)", RegexOptions.IgnoreCase);
                        Match ip = Regex.Match(body, "\"ip\"\\s*:\\s*\"([^\"]+)\"");
                        Match host = Regex.Match(body, "\"mullvad_exit_ip_hostname\"\\s*:\\s*\"([^\"]+)\"");
                        Match country = Regex.Match(body, "\"country\"\\s*:\\s*\"([^\"]+)\"");
                        if (ip.Success)
                        {
                            exitOk = isMv.Success && isMv.Groups[1].Value.Equals("true", StringComparison.OrdinalIgnoreCase);
                            return ip.Groups[1].Value +
                                   (host.Success ? "  (" + host.Groups[1].Value + ")" : "") +
                                   (country.Success ? "  " + country.Groups[1].Value : "") +
                                   (exitOk ? "" : "  [非Mullvad出口]");
                        }
                    }
                }
                catch { if (attempt == 0) Thread.Sleep(900); }
            }
            return "取不到（隧道黑洞、刚起或正在重连）";
        }
        private static bool ProcOn(string name)
        {
            try { return Process.GetProcessesByName(name).Length > 0; }
            catch { return false; }
        }

        private static bool PortOpen(int port)
        {
            try
            {
                using (TcpClient c = new TcpClient())
                {
                    IAsyncResult ar = c.BeginConnect(ProxyHost, port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(400)) return false;
                    c.EndConnect(ar);
                    return true;
                }
            }
            catch { return false; }
        }

        private static int ProxyEnabled()
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(
                    @"Software\Microsoft\Windows\CurrentVersion\Internet Settings"))
                {
                    if (k == null) return 0;
                    object v = k.GetValue("ProxyEnable");
                    return v == null ? 0 : Convert.ToInt32(v);
                }
            }
            catch { return 0; }
        }
    }
}
