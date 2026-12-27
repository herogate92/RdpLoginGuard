using System;
using System.IO;
using System.Threading;
using System.Linq;
using System.Globalization;

// This code runs only in the short-lived, separate --watchdog scheduled task.
// Never identify processes by PID or kill a process by its image name.
internal static class Watchdog {
    internal const long Sec=TimeSpan.TicksPerSecond;
    internal sealed class Memory {
        internal long Suspect,LastAttempt,Stamp;
        internal int Restarts;
        internal string Encode(){return String.Join("\t",Suspect,LastAttempt,Stamp,Restarts);}
        internal static Memory Read(string value){
            var v=value.Split('\t');
            if(v.Length!=4)throw new InvalidDataException("Watchdog state");
            return new Memory{Suspect=long.Parse(v[0]),LastAttempt=long.Parse(v[1]),Stamp=long.Parse(v[2]),Restarts=int.Parse(v[3])};
        }
    }
    internal interface IMonitor {
        bool Valid();
        bool Running();
        long LastRun();
        long LastWrite();
        IDisposable TryLock();
        void Stop();
        void Start();
    }
    internal static string Inspect(IMonitor task,Memory state,long now,Action persist){
        if(!task.Valid())return "disabled";
        long stamp=task.LastWrite();
        if(stamp>now+Sec || state.LastAttempt>now || state.Suspect>now)return "clock";
        bool running=task.Running();
        if(running && stamp>0 && now-stamp<=120*Sec){
            state.Suspect=0;state.Stamp=stamp;return "ok";
        }
        if(state.LastAttempt>0 && now-state.LastAttempt<600*Sec)return "cooldown";
        if(state.Suspect==0 || state.Stamp!=stamp || now-state.Suspect>300*Sec){
            state.Suspect=now;state.Stamp=stamp;return "waiting";
        }
        if(now-state.Suspect<45*Sec)return "waiting";
        using(var held=task.TryLock()){
            if(held==null)return "busy";
            if(!task.Valid() || stamp!=task.LastWrite() || running!=task.Running())return "changed";
            if(running && now-task.LastRun()<120*Sec)return "waiting";
            // Persist throttling BEFORE trying recovery, including failed attempts.
            state.LastAttempt=now;state.Suspect=0;
            persist();
            if(running)task.Stop();
        }
        if(!task.Valid())return "disabled";
        if(!task.Running())task.Start();
        state.Restarts++;
        return "restart";
    }
    sealed class Pair : IDisposable {
        internal FileStream State,Feed;
        public void Dispose(){if(Feed!=null)Feed.Dispose();if(State!=null)State.Dispose();}
    }
    sealed class Scheduled : IMonitor {
        readonly string root;
        dynamic folder;
        internal Scheduled(string dir){
            root=dir;
            dynamic scheduler=Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service",true));
            scheduler.Connect();folder=scheduler.GetFolder(@"\");
        }
        dynamic Job(){return folder.GetTask("RdpLoginGuard");}
        public bool Valid(){
            dynamic t=Job(),d=t.Definition;
            string user=(string)d.Principal.UserId;
            if(!(bool)t.Enabled || (int)d.Actions.Count!=1 ||
               !(user=="S-1-5-18" || String.Equals(user,"SYSTEM",StringComparison.OrdinalIgnoreCase) ||
                 String.Equals(user,@"NT AUTHORITY\SYSTEM",StringComparison.OrdinalIgnoreCase)))return false;
            dynamic a=d.Actions.Item(1);
            return (int)a.Type==0 && String.Equals((string)a.Path,Path.Combine(root,"RdpLoginGuard.exe"),StringComparison.OrdinalIgnoreCase)
                && (string)a.Arguments=="--monitor";
        }
        public bool Running(){return (int)Job().State==4;}
        public long LastRun(){return ((DateTime)Job().LastRunTime).ToUniversalTime().Ticks;}
        public long LastWrite(){
            string path=Path.Combine(root,"View","health.txt");
            return File.Exists(path)?File.GetLastWriteTimeUtc(path).Ticks:0;
        }
        public IDisposable TryLock(){
            var p=new Pair();
            try{
                p.State=File.Open(Path.Combine(root,"Data","update.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
                p.Feed=File.Open(Path.Combine(root,"Data","feed.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
                return p;
            }catch(IOException){p.Dispose();return null;}
            catch{p.Dispose();throw;}
        }
        public void Stop(){
            dynamic task=Job();
            if(!Valid())throw new InvalidOperationException("Changed task");
            task.Stop(0);
            for(int i=0;i<40;i++){
                if((int)task.State!=4 && (int)task.GetInstances(0).Count==0)return;
                Thread.Sleep(100);
            }
            throw new TimeoutException();
        }
        public void Start(){Job().Run(null);}
    }
    static void Save(string path,string value){
        string tmp=path+".new";File.WriteAllText(tmp,value);
        if(File.Exists(path))File.Replace(tmp,path,null);else File.Move(tmp,path);
    }
    internal static int Run(string root){
        string memo=Path.Combine(root,"Data","watchdog.state");
        string status=Path.Combine(root,"View","watchdog.txt");
        var m=new Memory();string outcome="error";
        try{
            if(File.Exists(memo))m=Memory.Read(File.ReadAllText(memo));
            Action store=()=>Save(memo,m.Encode());
            outcome=Inspect(new Scheduled(root),m,DateTime.UtcNow.Ticks,store);
            store();
            return 0;
        }finally{
            Save(status,"Utc="+DateTime.UtcNow.ToString("o",CultureInfo.InvariantCulture)+"\r\nState="+outcome+"\r\nRestarts="+m.Restarts+"\r\n");
        }
    }
}
