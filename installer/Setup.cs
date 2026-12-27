using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Principal;
using System.Threading.Tasks;
using System.Windows.Forms;

[assembly: AssemblyTitle("RdpLoginGuard Setup")]
[assembly: AssemblyProduct("RdpLoginGuard")]
[assembly: AssemblyCompany("RdpLoginGuard contributors")]
[assembly: AssemblyVersion("1.4.0.0")]
[assembly: AssemblyFileVersion("1.4.0.0")]

internal sealed class Setup : Form {
    const string Title = "RdpLoginGuard";
    static readonly Color Ink = Color.FromArgb(20, 41, 64);
    static readonly Color Accent = Color.FromArgb(0, 108, 92);
    readonly ComboBox lan = new ComboBox();
    readonly CheckBox confirm = new CheckBox { Name="Confirm" };
    readonly CheckBox useFeed = new CheckBox { Name="UseFeed" };
    readonly Button ok = new Button(), cancel = new Button();
    readonly bool removing;
    readonly Label status;
    bool busy;
    int result = 2;

    static IEnumerable<string> Networks() {
        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces()) {
            if (adapter.OperationalStatus != OperationalStatus.Up ||
                adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            foreach (var item in adapter.GetIPProperties().UnicastAddresses) {
                if (item.Address.AddressFamily != AddressFamily.InterNetwork || item.IPv4Mask == null
                    || item.IPv4Mask.ToString() != "255.255.255.0") continue;
                byte[] address = item.Address.GetAddressBytes();
                address[3] = 0;
                TrustedLan network;
                try { network = new TrustedLan(new System.Net.IPAddress(address).ToString()+"/24"); }
                catch (FormatException) { continue; }
                yield return network.Cidr;
            }
        }
    }

    Label Line(string text, int top, int height, float size, bool bold, Color color) {
        var label = new Label {
            Text = text, ForeColor = color, Bounds = new Rectangle(32, top, 546, height),
            Font = new Font("Malgun Gothic", size, bold ? FontStyle.Bold : FontStyle.Regular, GraphicsUnit.Pixel)
        };
        Controls.Add(label);
        return label;
    }
    internal Setup(bool uninstall, string[] candidates) {
        removing = uninstall;
        SuspendLayout();
        AutoScaleDimensions = new SizeF(96F,96F);
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = Title + (uninstall ? " 제거" : " 설치");
        Font = new Font("Malgun Gothic",15,FontStyle.Regular,GraphicsUnit.Pixel);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        BackColor = Color.White; ForeColor = Ink;
        StartPosition = FormStartPosition.CenterScreen;
        MaximizeBox = false;
        ClientSize = new Size(610, 466);
        Controls.Add(new Panel { BackColor = Accent, Bounds = new Rectangle(0,0,610,6) });
        Line("RdpLoginGuard    /    "+WindowsHost.Version+"    •    Windows x64", 26, 24,14,true,Accent);
        Line(uninstall ? "원격 접속 보호 제거" : "원격 접속 보호 설정", 55, 43,26,true,Ink);
        if (!uninstall) {
            Line("같은 IP에서 60초 안에 3회 로그인에 실패하면 RDP 접속을 차단합니다.\n처음에는 1시간, 반복하면 24시간 또는 7일 동안 차단합니다.",107,58,15,false,Ink);
            Line("자동 차단에서 제외할 내부망",177,26,16,true,Ink);
            lan.Bounds = new Rectangle(35,211,535,30);
            lan.MaxLength = 18;
            lan.Font = new Font("Consolas",19,FontStyle.Regular,GraphicsUnit.Pixel);
            lan.Items.AddRange(candidates);
            if (candidates.Length == 1) lan.SelectedIndex = 0;
            lan.TextChanged += delegate { confirm.Checked = false; };
            Controls.Add(lan);
            Line("목록에서 선택하거나 사설 IPv4 대역을 입력하세요.   예) 10.77.42.0/24",252,28,14,false,Color.SlateGray);
            Line("감시·정리·복구를 등록합니다. 계정 정책과 공유기 설정은 유지됩니다.",282,27,14,false,Ink);
            useFeed.Text="IPsum 선제 차단 사용  ·  GitHub에서 IPv4 목록 자동 갱신 (RDP 전용)";
            useFeed.Bounds=new Rectangle(35,313,550,32);
            useFeed.CheckedChanged+=delegate {confirm.Checked=false;};
            Controls.Add(useFeed);
            confirm.Text = "내부망을 확인했고 접속이 끊겨도 PC를 직접 관리할 수 있습니다.";
        } else {
            Line("제거하기 전에 RdpLoginGuard 관리 화면을 닫아 주세요.",110,52,16,false,Ink);
            Line("제거할 항목",174,28,16,true,Ink);
            Line("•  로그인 감시, 만료 정리와 독립 복구 작업\n•  이 프로그램이 만든 자동·영구·선제 차단 규칙\n•  프로그램 파일, 내부망 설정, 차단 이력과 시작 메뉴 바로 가기",211,82,15,false,Ink);
            Line("수동 차단 규칙과 Windows 이벤트 로그는 유지됩니다.\n일부 파일은 PC를 다시 시작할 때 삭제됩니다.",296,54,15,false,Ink);
            confirm.Text = "자동·영구·선제 차단이 해제되고 프로그램의 로컬 기록이 삭제됨을 이해했습니다.";
        }
        confirm.Bounds = new Rectangle(35,349,550,32);
        confirm.CheckedChanged += delegate { ok.Enabled = confirm.Checked; };
        Controls.Add(confirm);
        status = Line("",407,50,14,true,Accent);
        status.Width = 300;
        ok.Text = uninstall ? "제거" : "설치";
        ok.Bounds = new Rectangle(462,397,112,44);
        ok.ForeColor = Color.White; ok.BackColor = uninstall ? Color.Firebrick : Accent;
        ok.FlatStyle = FlatStyle.Flat; ok.FlatAppearance.BorderSize = 0;
        ok.Enabled = false; ok.Click += Run;
        cancel.Text = "취소"; cancel.Bounds = new Rectangle(342,397,108,44);
        cancel.FlatStyle = FlatStyle.Flat; cancel.FlatAppearance.BorderColor = Color.LightSlateGray;
        cancel.Click += delegate { Close(); };
        CancelButton = cancel;
        Controls.Add(cancel); Controls.Add(ok);
        FormClosing += (s,e) => { e.Cancel = busy; };
        ResumeLayout(false);
    }

    async void Run(object sender, EventArgs args) {
        if (busy || !confirm.Checked) return;
        bool feed=useFeed.Checked;
        useFeed.Enabled=false;
        busy = true; ok.Enabled = cancel.Enabled = lan.Enabled = confirm.Enabled = false;
        status.Text = removing ? "등록된 항목을 정리하고 있습니다…" : "설치와 작동 상태를 확인하고 있습니다…";
        try {
            TrustedLan network = removing ? null : new TrustedLan(lan.Text.Trim());
            bool reboot = await Task.Run(() => {
                var host = new WindowsHost();
                if (removing) return host.Uninstall();
                host.Install(network,feed);
                return false;
            });
            string message = removing
                ? "RdpLoginGuard를 제거했습니다."+(reboot ? "\n남은 파일을 삭제하려면 PC를 다시 시작하세요." : "")
                : "감시, 만료 정리와 독립 복구 작업이 시작되었습니다.\n\n자동 차단 예외    "+network.Cidr+
                  "\n시작 메뉴에서 RdpLoginGuard를 열어 ‘동작 점검’을 확인하세요.";
            MessageBox.Show(this,message,Title,MessageBoxButtons.OK,MessageBoxIcon.Information);
            result = 0;
        } catch (Exception ex) {
            MessageBox.Show(this,ex.Message,Text,MessageBoxButtons.OK,MessageBoxIcon.Warning);
            result = 1;
        } finally {
            busy = false; status.Text = "";
            if (result == 0) Close();
            else { useFeed.Enabled = cancel.Enabled = lan.Enabled = confirm.Enabled = true; confirm.Checked = false; }
        }
    }
    [STAThread] static int Main(string[] args) {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        try {
            if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
                throw new InvalidOperationException("관리자 권한이 필요합니다.");
            bool uninstall = args.Length == 1 && args[0] == "--uninstall";
            if (args.Length != 0 && !uninstall) return 2;
            if (!uninstall && Directory.Exists(WindowsHost.Root))
                throw new InvalidOperationException("기존 설치 폴더가 있습니다. 기존 보호 설정과 기록은 덮어쓰지 않습니다.\n제거 직후라면 PC를 다시 시작해 주세요.");
            string[] choices = new string[0];
            if (!uninstall) {
                try { choices = Networks().Distinct().OrderBy(x=>x).ToArray(); }
                catch (NetworkInformationException) { }
            }
            using (var screen = new Setup(uninstall,choices)) {
                Application.Run(screen);
                return screen.result;
            }
        } catch (Exception ex) {
            MessageBox.Show(ex.Message,Title,MessageBoxButtons.OK,MessageBoxIcon.Warning);
            return 1;
        }
    }
}
