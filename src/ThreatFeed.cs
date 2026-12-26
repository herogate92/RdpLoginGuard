using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Threading;

[assembly:System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8")]

internal static class ThreatFeed {
    const string Meta="https://api.github.com/repos/stamparm/ipsum/commits?path=levels%2F6.txt&per_page=1";
    const string Raw="https://raw.githubusercontent.com/stamparm/ipsum/";
    const string Request="feed.request", Last="feed.last";
    const long Hour=TimeSpan.TicksPerHour;
    const int MaxBytes=96*1024;
    static readonly string Root=AppDomain.CurrentDomain.BaseDirectory;
    static readonly string View=Path.Combine(Root,"View",FeedRules.ViewFile);
    static string PathFor(string file){return Path.Combine(Root,"Data",file);}
    static readonly CultureInfo Inv=CultureInfo.InvariantCulture;
    static long Now(){return DateTime.UtcNow.Ticks;}

    [DataContract] sealed class Revision {
        [DataMember] public string sha {get;set;}
        [DataMember] public Commit commit {get;set;}
    }
    [DataContract] sealed class Commit { [DataMember] public Author committer {get;set;} }
    [DataContract] sealed class Author { [DataMember] public string date {get;set;} }
    internal sealed class ListData {
        internal long Published;
        internal string[] IPs;
        internal bool Fresh(long now){
            return Published>0 && Published<=now && now-Published<FeedRules.Lifetime;
        }
    }
    // Only these two fixed HTTPS endpoints. No local addresses or identifiers in requests.
    static byte[] Download(string url){
        ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
        var req=(HttpWebRequest)WebRequest.Create(url);
        req.Method="GET";req.UserAgent="RdpLoginGuard/1.3.1";
        req.AllowAutoRedirect=false;req.UseDefaultCredentials=false;req.Proxy=null;
        req.Timeout=12000;req.ReadWriteTimeout=10000;
        var timer=System.Diagnostics.Stopwatch.StartNew();
        using(var response=(HttpWebResponse)req.GetResponse()){
            if(response.StatusCode!=HttpStatusCode.OK || response.ContentLength>MaxBytes)
                throw new InvalidDataException();
            using(var input=response.GetResponseStream())
            using(var output=new MemoryStream()){
                var buf=new byte[4096];
                int read;
                while((read=input.Read(buf,0,buf.Length))>0){
                    if(output.Length+read>MaxBytes || timer.ElapsedMilliseconds>20000) throw new InvalidDataException();
                    output.Write(buf,0,read);
                }
                if(output.Length<1 || (response.ContentLength>=0 && output.Length!=response.ContentLength))
                    throw new InvalidDataException();
                return output.ToArray();
            }
        }
    }
    internal static ListData Fetch(int level=6){
        if(level<5 || level>7)throw new InvalidDataException();
        Revision[] rev;
        using(var input=new MemoryStream(Download(Meta.Replace("6.txt",level+".txt"))))
            rev=(Revision[])new DataContractJsonSerializer(typeof(Revision[])).ReadObject(input);
        if(rev==null || rev.Length!=1 || rev[0]==null || !ValidRevision(rev[0].sha))
            throw new InvalidDataException();
        var published=DateTime.ParseExact(rev[0].commit.committer.date,"yyyy-MM-dd'T'HH:mm:ss'Z'",Inv,
            DateTimeStyles.AssumeUniversal|DateTimeStyles.AdjustToUniversal);
        var data=new ListData { Published=published.Ticks };
        if(!data.Fresh(Now()))throw new InvalidDataException();
        string text=new UTF8Encoding(false,true).GetString(Download(Raw+rev[0].sha+"/levels/"+level+".txt"));
        data.IPs=Parse(text);
        return data;
    }
    internal static bool ValidRevision(string s){
        return s!=null && s.Length==40 && s.All(c=>(c>='0' && c<='9') || (c>='a' && c<='f'));
    }
    internal static string[] Parse(string text){
        if(String.IsNullOrEmpty(text) || text.Length>MaxBytes || !text.EndsWith("\n",StringComparison.Ordinal))
            throw new InvalidDataException();
        var ips=new HashSet<string>(StringComparer.Ordinal);
        foreach(string line in text.Replace("\r\n","\n").TrimEnd('\n').Split('\n')){
            if(!FeedRules.PublicIP(line) || !ips.Add(line) || ips.Count>FeedRules.Limit)
                throw new InvalidDataException();
        }
        if(ips.Count<32)throw new InvalidDataException();
        return ips.OrderBy(x=>x,StringComparer.Ordinal).ToArray();
    }
    static FileStream Lock(){
        for(int n=0;;n++){
            try{return new FileStream(PathFor("feed.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);}
            catch(IOException){if(n>=60)throw; Thread.Sleep(100);}
        }
    }
    static void Save(string path,string content){
        string temp=path+".new";
        File.WriteAllText(temp,content,new UTF8Encoding(false));
        if(File.Exists(path))File.Replace(temp,path,null);else File.Move(temp,path);
    }
    static string Read(string name){
        string file=PathFor(name);
        if(!File.Exists(file))return "";
        var f=new FileInfo(file);
        if(f.Length>(name==FeedRules.Flag?2*Profile.MaxBytes+64:MaxBytes+256) || (f.Attributes & FileAttributes.ReparsePoint)!=0)throw new InvalidDataException();
        using(var stream=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read|FileShare.Delete))
        using(var reader=new StreamReader(stream))return reader.ReadToEnd();
    }
    internal static string Encode(ListData data){
        return data.Published.ToString(Inv)+"\t"+data.IPs.Length.ToString(Inv)+"\n"+String.Join("\n",data.IPs)+"\n";
    }
    internal static ListData Decode(string raw){
        // Windows file writers use CRLF, while our cache writer uses LF.
        raw=raw.Replace("\r\n","\n");
        int pos=raw.IndexOf('\n');
        if(pos<=0)throw new InvalidDataException();
        string[] fields=raw.Substring(0,pos).Split('\t');
        string[] ips=Parse(raw.Substring(pos+1));
        long ticks;
        if(fields.Length!=2 || !long.TryParse(fields[0],out ticks) || ticks<1 || ticks>DateTime.MaxValue.Ticks ||
           fields[1]!=ips.Length.ToString(Inv))throw new InvalidDataException();
        return new ListData{Published=ticks,IPs=ips};
    }
    internal static string[] Select(ListData data,long now,HashSet<string> skip,HashSet<string> safe){
        if(data==null || !data.Fresh(now))return new string[0];
        return data.IPs.Where(ip=>!skip.Contains(ip) && !safe.Contains(ip)).ToArray();
    }
    static void Rule(IGuardRules rules,int protocol,int index,FeedRules.Plan plan){
        string[] chunk=plan==null?new string[0]:plan.IPs;
        string name=FeedRules.Name(protocol,index);
        IGuardRule item=null;
        try{
            item=Firewall.Find(rules,name);
            if(item!=null && !FeedRules.Owned(item,protocol,index))
                throw new InvalidOperationException("Conflicting feed rule");
            if(chunk.Length==0){if(item!=null)rules.Remove(name);return;}
            if(chunk.Length>FeedRules.Size || chunk.Any(x=>!FeedRules.PublicIP(x)))throw new InvalidDataException();
            if(item==null){
#if LIST_TEST
                item=new MockRule();
#else
                item=Firewall.NewRule();
#endif
                item.Name=name;item.Grouping=FeedRules.Owner;item.Description=FeedRules.Marker;
                item.Protocol=protocol;if(protocol!=FeedRules.Any)item.LocalPorts=plan.Ports;
                item.RemoteAddresses=String.Join(",",chunk);
                item.Direction=1;item.Profiles=Int32.MaxValue;item.Action=0;item.Enabled=true;
                rules.Add(item);
            }else{
                bool portsChanged=protocol!=FeedRules.Any && (string)item.LocalPorts!=plan.Ports;
                bool addressesChanged=!FeedRules.Matches(item.RemoteAddresses,chunk);
                if(!portsChanged && !addressesChanged && item.Enabled)return;
                if(portsChanged){
                    item.Enabled=false;
                    item.LocalPorts=plan.Ports;
                }
                if(addressesChanged)item.RemoteAddresses=String.Join(",",chunk);
                if(!(bool)item.Enabled)item.Enabled=true;
            }
            if(!plan.Correct(item))throw new InvalidDataException();
        }finally{Firewall.Free(item);}
    }
    static void Apply(Dictionary<string,FeedRules.Plan> plans){
        IGuardPolicy policy=null;IGuardRules rules=null;
        try{
#if LIST_TEST
            rules=MockRules.Instance;
#else
            policy=Firewall.Open();
            rules=policy.Rules;
#endif
            bool failed=false;
            var present=Firewall.ListNames(rules);
            for(int i=0;i<FeedRules.Slots;i++){
                foreach(int proto in FeedRules.Protocols)try{
                    FeedRules.Plan plan;
                    var key=FeedRules.Name(proto,i);
                    if(!plans.TryGetValue(key,out plan) && present!=null && !present.Contains(key))continue;
                    Rule(rules,proto,i,plan);
                }catch{failed=true;}
            }
            if(failed)throw new InvalidOperationException("Could not reconcile feed rules");
        }finally{Firewall.Free(rules);Firewall.Free(policy);}
    }
    static string Cache(int level){return "feed"+level+".cache";}
    static readonly SnapshotFile policyFile=new SnapshotFile();
    static byte[] lastBytes;
    static PolicyState validated;
    static PolicyState State(){
        lock(policyFile){
            try{
                byte[] bytes;
                try{bytes=policyFile.Read(PathFor(FeedRules.Flag),2*Profile.MaxBytes+64);}
                catch(FileNotFoundException){return new PolicyState();}
                if(!Object.ReferenceEquals(bytes,lastBytes)){
                    var decoded=PolicyState.Decode(SnapshotFile.Text(bytes));
                    validated=decoded;lastBytes=bytes;
                }
                // Readers expire or confirm their own envelope. Published profiles
                // are immutable; any edits are made to a separate copy.
                return new PolicyState{Current=validated.Current,Previous=validated.Previous,Deadline=validated.Deadline};
            }catch(Exception ex){
                if(ex is FormatException || ex is OverflowException || ex is ArgumentException || ex is IndexOutOfRangeException)
                    throw new InvalidDataException("Invalid policy",ex);
                throw;
            }
        }
    }
    static void Persist(PolicyState state){Save(PathFor(FeedRules.Flag),state.Encode());}
    internal static HashSet<string> Trusted(){
        var state=State();
        state.Expire(Now());
        return state.Current.Trust;
    }
    static long Attempt(int level,out string message){
        string[] info=Read(Last).Split('\t');
        long t;
        if(info.Length==3 && info[0]==level.ToString() && long.TryParse(info[1],out t) && t>0 && t<=Now()){
            message=info[2];return t;
        }
        message="waiting";return 0;
    }
    static void RestoreDue(PolicyState state){
        if(state.Expire(Now()))Persist(state);
    }
    static void Sync(PolicyState state){
        var p=state.Current;
        int port=RdpPort.Resolve(Root,false);
        var safe=RdpPort.Protected(port);
        long now=Now(),issued=0,attempt=0;
        string message="off";
        string[] feed=new string[0];
        if(p.Source!="off")try{
            attempt=Attempt(p.Level,out message);
            string raw=Read(Cache(p.Level));
            var data=raw==""?null:Decode(raw);
            if(data!=null)issued=data.Published;
            if(data!=null && !data.Fresh(now))message="stale";
            else if(File.Exists(PathFor(Request)))message="waiting";
            else if(data==null && message=="ok")message="error";
            feed=Select(data,now,p.Trust,safe);
        }catch{message="invalid";}
        bool failed=false;
        try{Apply(FeedRules.Plans(p,feed,port,now,safe));}catch{message="firewall";failed=true;}
        var view=new StringBuilder();
        view.AppendLine(String.Join("\t","2",message,now.ToString(Inv),issued.ToString(Inv),
            attempt.ToString(Inv),state.Deadline.ToString(Inv),port.ToString(Inv)));
        foreach(string ip in feed)view.AppendLine("F\t"+ip);
        foreach(string ip in p.Batches.SelectMany(b=>b.Rows.Keys).Distinct().Where(safe.Contains))
            view.AppendLine("S\t"+ip);
        view.Append(p.Store());
        Save(View,view.ToString());
        if(failed)throw new InvalidOperationException("List reconciliation failed");
    }
    internal static void Sweep(){
        using(Lock()){
            PolicyState s;
            try{s=State();}
            catch(InvalidDataException){Apply(new Dictionary<string,FeedRules.Plan>());throw;}
            RestoreDue(s);Sync(s);
        }
    }
    internal static int Configure(string[] args){
        using(Lock()){
            var s=State();
            RestoreDue(s);
            string action=args[0];
            if(action=="--feed-off" && args.Length==1){
                s.Revert();s.Current=s.Current.Copy();s.Current.Source="off";Persist(s);Sync(s);return 0;
            }
            if(action=="--feed-refresh" && args.Length==1){
                if(s.Current.Source=="off")return 4;
                Save(PathFor(Request),"1");Sync(s);return 0;
            }
            if(args.Length<2 || args[1]!=s.Current.Id())return 6;
            if(action=="--feed-apply" && args.Length==5){
                if(s.Pending)return 6;
                var next=Profile.Parse(Profile.Receive(args));
                if(next.Id()==s.Current.Id())return 4;
                var protectedNow=RdpPort.Protected(RdpPort.Resolve(Root,false));
                if(s.Current.Trust.Except(next.Trust).Any(protectedNow.Contains))return 7;
                bool update=next.Source!="off" && (s.Current.Level!=next.Level || s.Current.Source=="off");
                s.Change(next,Now());
                Persist(s);
                try{
                    if(update)Save(PathFor(Request),"1");
                    Sync(s);
                }catch{
                    s.Revert();Persist(s);Sync(s);throw;
                }
                return 0;
            }
            if(!s.Pending || args.Length!=3 || args[2]!=s.Deadline.ToString(Inv))return 6;
            if(action=="--feed-confirm"){
                Sync(s);
                if(s.Expire(Now())){Persist(s);Sync(s);return 6;}
                s.Confirm();
            }else if(action=="--feed-undo")s.Revert();
            else return 2;
            Persist(s);Sync(s);return 0;
        }
    }
    internal static bool CanReplace(ListData old,ListData next,long now){
        if(next==null || !next.Fresh(now))return false;
        if(old==null || !old.Fresh(now))return true;
        return next.Published>=old.Published && next.IPs.Length*4>=old.IPs.Length &&
            next.IPs.Length<=old.IPs.Length*4;
    }
    static void Refresh(){
        int level;
        using(Lock()){
            var s=State();
            if(s.Expire(Now())){Persist(s);Sync(s);}
            if(s.Current.Source=="off")return;
            level=s.Current.Level;
            string status;
            long attempt=Attempt(level,out status);
            if(!File.Exists(PathFor(Request)) && Now()-attempt<(status=="ok"?6:1)*Hour)return;
        }
        ListData next=null;
        try{next=Fetch(level);}catch{}
        using(Lock()){
            var s=State();
            RestoreDue(s);
            if(s.Current.Source=="off" || s.Current.Level!=level){Sync(s);return;}
            ListData old=null;
            try{old=Decode(Read(Cache(level)));}catch(InvalidDataException){}
            long now=Now();
            bool ok=CanReplace(old,next,now);
            if(ok)Save(PathFor(Cache(level)),Encode(next));
            Save(PathFor(Last),level+"\t"+now.ToString(Inv)+"\t"+(ok?"ok":"error"));
            File.Delete(PathFor(Request));Sync(s);
        }
    }
    internal static void Start(){
        var thread=new Thread(new ThreadStart(delegate{
            try{Sweep();}catch{}
            for(;;){
                try{Refresh();}catch{}
                Thread.Sleep(15000);
            }
        }));
        thread.IsBackground=true;
        thread.Name="IPsum updater";
        thread.Start();
    }
}
