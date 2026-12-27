using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32;

internal sealed class WindowsHost {
    internal const string Version = "1.4.0";
    internal const string Root = @"C:\Program Files\RdpLoginGuard";
    const string Product = "RdpLoginGuard";
    const string Monitor = Product, Expiry = Product + "Expiry", Watch = Product + "Watchdog";
    const string Guard = "RdpLoginGuard.exe", Cleaner = "RdpGuardExpiry.exe";
    const string Panel = "RdpGuardPanel.exe", Remove = "Uninstall.exe";
    const string RegPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\" + Product;
    const string Channel = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational";
    const string Rule = RdpPort.Tag;
    const string AdminAcl = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    const string SharedAcl = AdminAcl+"(A;OICI;0x1200a9;;;BU)";
    const string UninstallLine = "\""+Root+"\\"+Remove+"\" --uninstall";
    static readonly string Shortcut = Path.Combine(Environment.GetFolderPath(
        Environment.SpecialFolder.CommonPrograms), Product+".lnk");
    static readonly string[] Tasks = { Monitor, Expiry, Watch };
    static readonly string[] DataFiles = {
        "activity.log", "activity.log.1", "bans.tsv", "bans.tsv.invalid",
        "watchdog.state", "enabled-utc.txt", "running.lock", "status.txt", "update.lock"
    };
    static readonly string[] ViewFiles = {
        "watchdog.txt", "rdp.port", "active.tsv", "health.txt", "cleanup.txt", "state-warning.txt", "history.tsv"
    };
    readonly dynamic service, folder, firewall;
    internal WindowsHost() {
        string files = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        Require(Same(Path.Combine(files,Product), Root) && Directory.Exists(files) &&
            !Reparse(files) && Path.IsPathRooted(Shortcut), @"C:\Program Files 기본 경로가 필요합니다.");
        service = Com("Schedule.Service");
        service.Connect();
        folder = service.GetFolder(@"\");
        firewall = Com("HNetCfg.FwPolicy2");
    }
    static object Com(string name) { return Activator.CreateInstance(Type.GetTypeFromProgID(name,true)); }
    static bool Reparse(string path) { return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0; }
    static bool Same(string a,string b) { return String.Equals(a,b,StringComparison.OrdinalIgnoreCase); }
    static string At(string name) { return Path.Combine(Root,name); }
    static void Require(bool ok,string reason) { if (!ok) throw new InvalidOperationException(reason); }
    static void Conflict(string name) {
        throw new InvalidOperationException("기존 항목을 덮어쓸 수 없습니다.\n"+name);
    }
    static object Lookup(Func<object> lookup) {
        try { return lookup(); }
        catch (FileNotFoundException) { return null; }
        catch (COMException e) { if (e.ErrorCode == unchecked((int)0x80070002)) return null; throw; }
    }
    static bool IsOwnedRule(dynamic item, int protocol) {
        return (string)item.Grouping == Product && (int)item.Protocol == protocol &&
            RdpPort.Number((string)item.LocalPorts) && (int)item.Action == 0 &&
            (int)item.Direction == 1 && (int)item.Profiles == Int32.MaxValue;
    }
    void CheckRules(bool installing, bool delete) {
        dynamic rules = firewall.Rules;
        foreach (int protocol in new int[]{6,17}) {
            string name = Rule + (protocol == 6 ? "TCP" : "UDP");
            dynamic item = Lookup(() => rules.Item(name));
            if (item == null) continue;
            if (installing || !IsOwnedRule(item,protocol)) Conflict(name);
            if (delete) rules.Remove(name);
        }
        for(int i=0;i<FeedRules.Slots;i++)foreach(int proto in FeedRules.Protocols){
            string name=FeedRules.Name(proto,i);
            dynamic item=Lookup(()=>rules.Item(name));
            if(item==null)continue;
            if(installing || !FeedRules.Owned((IGuardRule)item,proto,i))Conflict(name);
            if(delete)rules.Remove(name);
        }
    }
    static string TaskPath(string name) { return At(name == Monitor ? Guard : Cleaner); }
    static string Arguments(string name) { return name == Monitor ? "--monitor" : name == Watch ? "--watchdog" : "--expire"; }
    static void CheckTask(dynamic task, string name) {
        dynamic actions = task.Definition.Actions;
        if ((int)actions.Count != 1 || (int)actions.Item(1).Type != 0 ||
            !Same((string)actions.Item(1).Path,TaskPath(name)) ||
            (string)actions.Item(1).Arguments != Arguments(name)) Conflict(name);
    }
    void CheckWindows() {
        if (Directory.Exists(Root) || File.Exists(Root)) Conflict(Root);
        if (File.Exists(Shortcut) || Directory.Exists(Shortcut)) Conflict(Shortcut);
        using (var key = Registry.LocalMachine.OpenSubKey(RegPath)) if (key != null) Conflict(Product);
        foreach (string name in Tasks) if (Lookup(() => folder.GetTask(name)) != null) Conflict(name);
        CheckRules(true,false);
        Require(Convert.ToInt32(Registry.GetValue(
            @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full","Release",0)) >= 528040,
            ".NET Framework 4.8 이상이 필요합니다.");
        RdpPort.Configured();
        using (var log = new EventLogConfiguration(Channel))
            Require(log.IsEnabled,"RdpCoreTS/Operational 이벤트 로그가 꺼져 있습니다.");
        int active = firewall.CurrentProfileTypes;
        Require(active != 0,"활성 네트워크를 확인할 수 없습니다.");
        foreach (int profile in new int[]{1,2,4})
            if ((active & profile) != 0)
                Require((bool)firewall.FirewallEnabled(profile),"현재 네트워크의 Windows 방화벽이 꺼져 있습니다.");
    }
    static void CreateFolder(string path, string sddl) {
        var acl = new DirectorySecurity();
        acl.SetSecurityDescriptorSddlForm(sddl);
        Directory.CreateDirectory(path,acl);
        Require(!Reparse(path) && Directory.GetAccessControl(path).AreAccessRulesProtected,
                "설치 폴더 접근 권한을 확인할 수 없습니다.");
    }
    static void WriteStream(string path, Stream source) {
        using (source)
        using (var dest = new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
            source.CopyTo(dest);
        }
    }
    static void WriteFiles(TrustedLan network) {
        string sid = WindowsIdentity.GetCurrent().User.Value;
        CreateFolder(At("Data"),AdminAcl);
        CreateFolder(At("View"),AdminAcl+"(A;OICI;0x1200a9;;;"+sid+")");
        Assembly bundle = Assembly.GetExecutingAssembly();
        WriteStream(At(Remove),File.OpenRead(bundle.Location));
        WriteStream(At(TrustedLan.FileName),new MemoryStream(Encoding.ASCII.GetBytes(network.Cidr)));
        WriteStream(At(Guard),bundle.GetManifestResourceStream(Guard));
        WriteStream(At(Cleaner),bundle.GetManifestResourceStream(Guard));
        WriteStream(At(Panel),bundle.GetManifestResourceStream(Panel));
    }
    void AddTask(string name) {
        bool longRunning = name == Monitor;
        dynamic def = service.NewTask(0);
        def.RegistrationInfo.Description = longRunning ? "RdpLoginGuard 로그인 실패 감시" : name == Watch ? "RdpLoginGuard 감시 상태 확인 및 복구" : "RdpLoginGuard 만료 차단 정리";
        def.Principal.UserId = "SYSTEM";
        def.Principal.LogonType = 5; // TASK_LOGON_SERVICE_ACCOUNT
        def.Principal.RunLevel = 1;
        dynamic settings = def.Settings;
        settings.MultipleInstances = 2; // TASK_INSTANCES_IGNORE_NEW
        settings.StartWhenAvailable = true;
        settings.DisallowStartIfOnBatteries = false;
        settings.StopIfGoingOnBatteries = false;
        settings.ExecutionTimeLimit = longRunning ? "PT0S" : "PT55S";
        if (longRunning) { settings.RestartInterval = "PT1M"; settings.RestartCount = 3; }
        def.Triggers.Create(8); // boot
        dynamic timer = def.Triggers.Create(1);
        timer.StartBoundary = DateTime.Now.AddMinutes(1).ToString("yyyy-MM-dd'T'HH:mm:ss",CultureInfo.InvariantCulture);
        timer.Repetition.Interval = longRunning ? "PT5M" : "PT1M";
        dynamic action = def.Actions.Create(0);
        action.Path = TaskPath(name);
        action.WorkingDirectory = Root;
        action.Arguments = Arguments(name);
        // TASK_CREATE, never update an existing task.
        folder.RegisterTaskDefinition(name,def,2,"SYSTEM",null,5,null);
    }
    void StartAndCheck() {
        folder.GetTask(Expiry).Run(null);
        folder.GetTask(Monitor).Run(null);
        folder.GetTask(Watch).Run(null);
        for (int i=0;i<100;i++) {
            Thread.Sleep(250);
            string health = At(@"View\health.txt");
            if (File.Exists(At(@"View\watchdog.txt")) && File.ReadAllLines(At(@"View\watchdog.txt")).Any(x=>x=="State=ok" || x=="State=waiting") && File.Exists(At(@"View\cleanup.txt")) && File.Exists(At(Path.Combine("View",FeedRules.ViewFile))) && File.Exists(health) &&
                File.ReadAllLines(health).Contains("Health=ok") && (int)folder.GetTask(Monitor).State == 4)
                return;
        }
        throw new InvalidOperationException("감시 또는 만료 정리 작업의 시작을 확인할 수 없습니다.");
    }
    static void AddEntry() {
        using (var key = Registry.LocalMachine.CreateSubKey(RegPath)) {
            key.SetValue("DisplayName", Product);
            key.SetValue("DisplayVersion",Version);
            key.SetValue("Publisher","RdpLoginGuard contributors");
            key.SetValue("InstallLocation",Root);
            key.SetValue("UninstallString",UninstallLine);
            key.SetValue("DisplayIcon",At(Panel));
            key.SetValue("URLInfoAbout","https://github.com/herogate92/RdpLoginGuard");
            key.SetValue("NoModify",1); key.SetValue("NoRepair",1);
        }
    }
    static void Link(bool create) {
        if (create && File.Exists(Shortcut)) Conflict(Shortcut);
        if (!create && !File.Exists(Shortcut)) return;
        dynamic shell = Com("WScript.Shell");
        dynamic link = shell.CreateShortcut(Shortcut);
        if (create) {
            link.TargetPath = At(Panel);
            link.WorkingDirectory = Root;
            link.Description = "RdpLoginGuard 원격 접속 관리";
            link.Save();
            Require(File.Exists(Shortcut),"시작 메뉴 바로 가기를 만들 수 없습니다.");
        } else if (!Reparse(Shortcut) && Same((string)link.TargetPath,At(Panel))) {
            File.Delete(Shortcut);
        }
    }

    static void VerifyDirectories() {
        Require(Directory.Exists(Root) && !Reparse(Root),"설치 폴더를 확인할 수 없습니다.");
        foreach (string sub in new[]{"Data","View"})
            if (Directory.Exists(At(sub))) Require(!Reparse(At(sub)),"연결된 폴더는 정리하지 않습니다.");
    }
    void Retire(int count, bool started) {
        VerifyDirectories();
        // Check all targets before stopping the watchdog, expiry task and monitor.
        foreach (string name in Tasks.Take(count)) {
            dynamic existing = Lookup(() => folder.GetTask(name));
            if (existing != null) CheckTask(existing,name);
        }
        if (started) CheckRules(false,false);
        foreach (string name in Tasks.Take(count).Reverse()) {
            dynamic task = Lookup(() => folder.GetTask(name));
            if (task == null) continue;
            CheckTask(task,name);
            task.Enabled = false;
            if ((int)task.State == 4 || (int)task.GetInstances(0).Count > 0) task.Stop(0);
            for (int i=0;i<100 && (int)task.GetInstances(0).Count>0;i++) Thread.Sleep(100);
            Require((int)task.GetInstances(0).Count==0,"작업이 끝나지 않았습니다. 잠시 후 다시 시도하세요.");
            folder.DeleteTask(name,0);
        }
        if (started) {
            // Wait for both processes to release files before removing the rules.
            foreach (string file in new[]{Guard,Cleaner}) {
                if (!File.Exists(At(file))) continue;
                for (int i=0;;i++) {
                    try { using (File.Open(At(file),FileMode.Open,FileAccess.ReadWrite,FileShare.None)) break; }
                    catch (IOException) { if (i>=99) throw; Thread.Sleep(100); }
                }
            }
            CheckRules(false,true);
        }
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool MoveFileEx(string oldName, string newName, int flags);
    static void OnRestart(string path) {
        if (!MoveFileEx(path,null,4)) throw new Win32Exception(Marshal.GetLastWin32Error());
    }
    static void RemoveData(string sub, string[] files) {
        string dir = At(sub);
        if (!Directory.Exists(dir)) return;
        foreach (string name in files) {
            string path = Path.Combine(dir,name);
            File.Delete(path);
            File.Delete(path+".new");
        }
        // Leave any unrelated files in place.
        if (!Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir);
    }
    static bool RemoveFiles(bool entry) {
        VerifyDirectories();
        RemoveData("Data",DataFiles.Concat(FeedRules.DataFiles).ToArray());
        RemoveData("View",ViewFiles.Concat(new[]{FeedRules.ViewFile}).ToArray());
        foreach (string name in new[]{Panel,Guard,Cleaner,TrustedLan.FileName}) File.Delete(At(name));
        bool reboot = Same(Assembly.GetExecutingAssembly().Location,At(Remove));
        if (reboot) {
            OnRestart(At(Remove));
            OnRestart(Root); // Windows only removes an empty directory.
        } else {
            File.Delete(At(Remove));
            if (!Directory.EnumerateFileSystemEntries(Root).Any()) Directory.Delete(Root);
        }
        if (entry) Registry.LocalMachine.DeleteSubKey(RegPath,false);
        return reboot;
    }
    internal void Install(TrustedLan network,bool feed) {
        CheckWindows();
        int created = 0;
        bool started = false, entry = false;
        // Atomically claim a new directory. Never adopt a pre-existing deployment.
        string temp = Root+"-"+Guid.NewGuid().ToString("N");
        CreateFolder(temp,SharedAcl);
        try { Directory.Move(temp,Root); }
        catch { Directory.Delete(temp); throw; }
        try {
            WriteFiles(network);
            if(feed)WriteStream(At(Path.Combine("Data",FeedRules.Flag)),new MemoryStream(Encoding.UTF8.GetBytes(new PolicyState{Current=new Profile{Source="rdp"}}.Encode())));
            foreach (string name in Tasks) { AddTask(name); created++; }
            started = true;
            StartAndCheck();
            entry = true;
            AddEntry();
            Link(true);
        } catch (Exception failure) {
            try {
                Retire(created,started);
                if (entry) Link(false);
                RemoveFiles(entry);
            } catch (Exception cleanup) {
                throw new InvalidOperationException("설치 중단\n"+failure.Message+
                    "\n\n자동 복구 미완료. 작업 스케줄러와 RdpLoginGuard 규칙을 확인하세요.\n"+cleanup.Message);
            }
            throw new InvalidOperationException("설치를 취소하고 새 항목을 정리했습니다.\n"+failure.Message);
        }
    }
    internal bool Uninstall() {
        using (var key = Registry.LocalMachine.OpenSubKey(RegPath))
            Require(key != null && (string)key.GetValue("UninstallString") == UninstallLine &&
                    (string)key.GetValue("DisplayVersion") == Version,
                    "이 설치 프로그램으로 설치된 버전이 아닙니다. 기존 항목을 유지합니다.");
        VerifyDirectories();
        if (File.Exists(At(Panel))) {
            try { using (File.Open(At(Panel),FileMode.Open,FileAccess.ReadWrite,FileShare.None)) { } }
            catch (IOException) { throw new InvalidOperationException("관리 화면을 닫고 다시 시도하세요."); }
        }
        Retire(Tasks.Length,true);
        Link(false);
        return RemoveFiles(true);
    }
}
