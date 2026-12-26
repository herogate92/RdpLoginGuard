using System;
using System.Linq;
using System.IO;
using System.Collections.Generic;

// No firewall or registry calls. Only --online contacts the published feed.
class MockRule : IGuardRule {
    public string Name{get;set;} public string Grouping{get;set;} public string Description{get;set;}
    public string LocalPorts{get;set;} public string RemoteAddresses{get;set;} public int Protocol{get;set;}
    public int Profiles{get;set;} public int Action{get;set;} public int Direction{get;set;} public bool Enabled{get;set;}
}
class MockRules : IGuardRules {
    public static MockRules Instance=new MockRules();
    public Dictionary<string,MockRule> Rules=new Dictionary<string,MockRule>();
    public bool Unstable;
    public int Count {get{return Rules.Count+(Unstable?1:0);}}
    public object NewEnum(){return new Cursor(Rules.Values.ToArray());}
    sealed class Cursor : System.Runtime.InteropServices.ComTypes.IEnumVARIANT {
        readonly MockRule[] items;
        int offset;
        public Cursor(MockRule[] rules){items=rules;}
        public int Next(int count,object[] dest,IntPtr fetched){
            int n=Math.Min(items.Length-offset,count);
            Array.Copy(items,offset,dest,0,n);offset+=n;
            System.Runtime.InteropServices.Marshal.WriteInt32(fetched,n);
            return n==count?0:1;
        }
        public int Skip(int count){throw new NotSupportedException();}
        public int Reset(){offset=0;return 0;}
        public System.Runtime.InteropServices.ComTypes.IEnumVARIANT Clone(){throw new NotSupportedException();}
    }
    public int Item(string name,out IGuardRule rule){
        MockRule result;
        Rules.TryGetValue(name,out result);
        rule=result;return result==null?Firewall.Missing:0;
    }
    public void Add(IGuardRule item){Rules.Add(item.Name,(MockRule)item);}
    public void Remove(string name){Rules.Remove(name);}
}
class FeedTests {
    static void RejectPort(string raw){
        try{new PortScope(raw,40001);}catch(InvalidDataException){return;}
        throw new Exception("Port not rejected: "+raw);
    }
    static int Apply(Profile old,Profile next){
        string args;
        using(var map=Profile.Share(System.Text.Encoding.UTF8.GetBytes(next.Store()),out args))
            return ThreatFeed.Configure(("--feed-apply "+old.Id()+" "+args).Split(' '));
    }
    static void Optimizations(){
        foreach(var ip in new[]{null,"","1.2.03.4","1.2.3.900","1.2.3","1.2.3.4.","1.2.3.4/32",
            "１.2.3.4"," 1.2.3.4","1.2.3.4\n","10.0.0.1","127.0.0.1","192.168.0.1",
            "172.31.255.0","192.0.2.90","203.0.113.77","198.51.100.2","255.255.255.255"})
            Check(!FeedRules.PublicIP(ip),"non-public or non-canonical address");
        Check(FeedRules.PublicIP("172.32.0.0") && FeedRules.PublicIP("1.2.3.4"),"public addresses");
        var mock=new MockRules();
        for(int j=0;j<127;j++)mock.Add(new MockRule{Name="unrelated "+j});
        string last=FeedRules.Name(FeedRules.Any,FeedRules.Slots-1);
        mock.Add(new MockRule{Name=last});
        Check(Firewall.ListNames(mock).SetEquals(new[]{last}),"exact batch boundary");
        mock.Add(new MockRule{Name=FeedRules.Name(6,0)});
        Check(Firewall.ListNames(mock).Count==2,"partial last batch");
        mock.Unstable=true;
        Check(Firewall.ListNames(mock)==null,"full audit on collection change");
        Console.WriteLine("PASS: canonical IPv4, enumeration boundaries and fallback.");
    }
    static void Integration(){
        const int port=43989;
        long now=DateTime.UtcNow.Ticks;
        var safe=new HashSet<string>{"1.2.3.9"};
        foreach(string value in new[]{"tcp:0","all:80","udp:65536","tcp:22,21","both:80,80","udp:*,80","tcp:10-1","tcp:10-20,20","tcp:01","tcp:80\r\n"})
            RejectPort(value);
        Check(RdpPort.Choose(port,3389,true)==port && RdpPort.Choose(port,3389,false)==3389,"listener change");
        var text="\uFEFFip,memo,expires_at\r\n1.2.3.4,\"test, field\",\n1.2.3.4,,\n10.0.0.1,,\n1.2.3.9,,\n1.2.3.8,,2000-01-01T00:00:00Z\ninvalid,,\n1.2.3.7,,";
        var review=ImportReport.Read(text,safe,new HashSet<string>{"1.2.3.7"},now,DateTime.MaxValue.Ticks);
        Check(review.Total==7 && review.Duplicate==2 && review.Protected==2 && review.Errors==1 && review.Valid.Count==1 && review.Expired==1,"CSV checks");
        Check(ImportReport.Read("# comment\n1.2.3.4\n\n1.2.3.4\n",safe,new HashSet<string>(),now,now+1).Valid.Count==1,"plain text");
        Check(!LookupLink.Allowed("10.0.0.1") && !LookupLink.Allowed("2001:db8::1") && !LookupLink.Allowed("1.2.3.4/path") &&
            LookupLink.Url(2,"1.2.3.4").StartsWith("https://www.virustotal.com/"),"manual lookup scope");
        var off=new Profile();
        var p=new Profile{Source="rdp"};
        p.Trust.Add("1.2.3.8");
        var set=new Batch{Name="목록 1",Scope="both:22,443,8000-8010",Added=now};
        set.Rows.Add("1.2.3.4",DateTime.MaxValue.Ticks);
        set.Rows.Add("1.2.3.5",now-1);
        set.Rows.Add("1.2.3.8",DateTime.MaxValue.Ticks);
        p.Batches.Add(set);
        var plans=FeedRules.Plans(p,new[]{"1.2.3.6","1.2.3.8","1.2.3.9"},port,now,safe);
        Check(plans.Count==4 && plans.Values.All(x=>x.IPs.Length==1) && plans.Values.Count(x=>x.Ports=="43989")==2,"multi scope");
        var state=new PolicyState();state.Change(p,now);
        var copy=PolicyState.Decode(state.Encode());
        Check(copy.Current.Id()==p.Id() && !copy.Expire(now+1) && copy.Expire(now+TimeSpan.FromMinutes(5).Ticks) && copy.Current.Id()==off.Id(),"timer recovery");
        Check(state.Expire(now-1),"clock rollback recovery");
        Console.WriteLine("PASS: ports, listeners, CSV/TXT, lookup privacy, list merging, trust and rollback.");
#if LIST_TEST
        // Test output folder is unique. Never write to the installation path.
        var dir=AppDomain.CurrentDomain.BaseDirectory;
        if(!Path.GetFileName(dir.TrimEnd('\\')).StartsWith("check-"))throw new InvalidOperationException("Use Verify.ps1");
        var data=Directory.CreateDirectory(Path.Combine(dir,"Data")).FullName;
        Directory.CreateDirectory(Path.Combine(dir,"View"));
        var rules=MockRules.Instance.Rules;
        string file=Path.Combine(data,FeedRules.Flag);
        var snapshot=new SnapshotFile();
        var path=Path.Combine(data,"snapshot.test");
        File.WriteAllText(path,new string('a',8193));
        var stamp=File.GetLastWriteTimeUtc(path);
        var first=snapshot.Read(path,9000);
        Check(Object.ReferenceEquals(first,snapshot.Read(path,9000)),"unchanged data");
        File.WriteAllText(path,new string('a',8192)+"b");
        File.SetLastWriteTimeUtc(path,stamp);
        Check(snapshot.Read(path,9000)[8192]=='b' && first[8192]=='a',"same length and time, changed tail");
        var original=new ThreatFeed.ListData{Published=now,IPs=ThreatFeed.Parse(List(513))};
        File.WriteAllText(Path.Combine(data,"feed6.cache"),ThreatFeed.Encode(original));
        Check(Apply(off,p)==0 && rules.Count==8,"apply through memory transport");
        Check(Apply(off,p)==6 && ThreatFeed.Trusted().SetEquals(p.Trust),"stale settings");
        var saved=File.ReadAllText(file);
        File.WriteAllText(file,saved.Replace("1.2.3.8","1.2.3.9"));
        Check(ThreatFeed.Trusted().SetEquals(new[]{"1.2.3.9"}),"policy changed in place");
        File.WriteAllText(file,saved);
        Check(ThreatFeed.Trusted().SetEquals(p.Trust),"policy restored");
        var active=PolicyState.Decode(File.ReadAllText(file));
        Check(ThreatFeed.Configure(new[]{"--feed-confirm",p.Id(),active.Deadline.ToString()})==0,"keep");
        var all=p.Copy();all.Source="all";
        Check(Apply(p,all)==0 && rules.Count==5 && rules.Values.Any(x=>x.Protocol==256),"all protocol change");
        active=PolicyState.Decode(File.ReadAllText(file));active.Deadline=now-1;File.WriteAllText(file,active.Encode());
        ThreatFeed.Sweep();
        Check(rules.Count==8 && !rules.Values.Any(x=>x.Protocol==256),"restore after stalled worker");
        original.Published=now-FeedRules.Lifetime;
        File.WriteAllText(Path.Combine(data,"feed6.cache"),ThreatFeed.Encode(original));
        ThreatFeed.Sweep();
        Check(rules.Count==2 && rules.Values.All(x=>x.RemoteAddresses=="1.2.3.4"),"only external feed expires");
        Check(Apply(p,off)==0 && rules.Count==0,"remove batch");
        active=PolicyState.Decode(File.ReadAllText(file));
        Check(ThreatFeed.Configure(new[]{"--feed-undo",off.Id(),active.Deadline.ToString()})==0 && rules.Count==2,"undo");
        var conflict=rules.Values.First();conflict.Grouping="External";
        bool refused=false;try{ThreatFeed.Sweep();}catch(InvalidOperationException){refused=true;}
        Check(refused && rules.Count==2 && conflict.Grouping=="External","foreign rule untouched");
        Console.WriteLine("PASS: in-memory firewall, UAC data exchange, keep, timeout, expiry, undo, ownership.");
#endif
    }

    static void Check(bool good,string name) {if(!good)throw new Exception(name);}
    static void Reject(string s){
        try{ThreatFeed.Parse(s);}catch(InvalidDataException){return;}
        throw new Exception("Unsafe feed accepted");
    }
    static string List(int count){
        // Synthetic numeric fixtures only, never contacted or written to the firewall.
        return String.Join("\n",Enumerable.Range(1,count).Select(i=>"1.2."+(i/256)+"."+(i%256)))+"\n";
    }
    static int Main(string[] args){
        try{
            if(args.Length==1 && args[0]=="--online"){
                foreach(int level in new[]{5,6,7}){
                var download=ThreatFeed.Fetch(level);
                Console.WriteLine("PASS: verified GitHub source, {0} global IPv4 addresses, issued {1:u}",
                    download.IPs.Length,new DateTime(download.Published,DateTimeKind.Utc));}
                return 0;
            }
            Optimizations();
            Integration();
            long now=DateTime.UtcNow.Ticks;
            string sample=List(513);
            var data=new ThreatFeed.ListData{Published=now,IPs=ThreatFeed.Parse(sample)};
            var old=ThreatFeed.Decode(ThreatFeed.Encode(data));
            Check(data.IPs.SequenceEqual(old.IPs),"roundtrip");
            var windows=ThreatFeed.Decode(ThreatFeed.Encode(data).Replace("\n","\r\n"));
            Check(windows.IPs.SequenceEqual(data.IPs) && windows.Published==now,"Windows CRLF cache");
            Check(FeedRules.Chunk(data.IPs,0).Length==256 && FeedRules.Chunk(data.IPs,2).Length==1 &&
                FeedRules.Chunk(data.IPs,3).Length==0,"chunk layout");
            foreach(string invalid in new[]{"<html>503</html>","*","::1","::ffff:1.2.3.4","1.2.3.4/16","0.0.0.0",
                "10.0.0.1","172.16.1.9","192.168.0.1","127.0.0.1","1.2.3.4,5.6.7.8","1.2.03.4",
                "192.0.2.90","1.2.0.1","1.2.3.900","2001:db8::1","255.255.255.255"}){
                Reject(sample+invalid+"\n");
            }
            Reject("");Reject(List(31));Reject(List(FeedRules.Limit+1));Reject(sample.TrimEnd());
            Check(ThreatFeed.Parse(List(FeedRules.Limit)).Length==FeedRules.Limit,"capacity");
            Check(!ThreatFeed.ValidRevision("../../etc") && !ThreatFeed.ValidRevision(new string('x',40)) &&
                ThreatFeed.ValidRevision(new string('f',40)),"commit id");
            var safe=new HashSet<string>{data.IPs[3],data.IPs[5]};
            var except=new HashSet<string>{data.IPs[8]};
            var selected=ThreatFeed.Select(old,now+FeedRules.Lifetime-1,except,safe);
            Check(selected.Length==510 && !selected.Any(x=>safe.Contains(x)||except.Contains(x)),"host / RDP peer / exemption");
            Check(!ThreatFeed.Select(old,now+FeedRules.Lifetime,except,safe).Any() &&
                  !ThreatFeed.Select(old,now-1,except,safe).Any(),"expiry and clock rollback");
            Check(!ThreatFeed.CanReplace(old,null,now),"download failure");
            Check(!ThreatFeed.CanReplace(old,new ThreatFeed.ListData{Published=now-1,IPs=old.IPs},now),"older revision");
            Check(!ThreatFeed.CanReplace(old,new ThreatFeed.ListData{Published=now,IPs=ThreatFeed.Parse(List(32))},now),"truncated");
            Check(!ThreatFeed.CanReplace(old,new ThreatFeed.ListData{Published=now,IPs=ThreatFeed.Parse(List(3000))},now),"oversized jump");
            Check(ThreatFeed.CanReplace(old,data,now),"fresh update");
            Console.WriteLine("PASS: feed format, scope, bounds, stale cache, exemptions, failure and rollback.");
            return 0;
        }catch(Exception e){Console.Error.WriteLine(e);return 1;}
    }
}
