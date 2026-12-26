using System;
using System.Globalization;
using System.Collections.Generic;
using System.Linq;

// The feed has its own namespace and capacity. Never merge it into bans.tsv.
internal static class FeedRules {
    internal const int Size=256, Slots=64, Limit=4096;
    internal const string Prefix="RdpLoginGuard - Lists - ";
    internal const string Owner="RdpLoginGuard.Lists";
    internal const string Marker="RdpLoginGuard lists. Managed IPv4 block for inbound traffic.";
    internal const long Lifetime=72*TimeSpan.TicksPerHour;
    internal const string Flag="policy.dat";
    internal const string ViewFile="feed.tsv";
    internal static readonly string[] DataFiles={Flag,"feed.lock","feed5.cache","feed6.cache","feed7.cache","feed.last","feed.request"};
    internal const int Any=256;
    internal static readonly int[] Protocols={6,17,Any};
    internal static string Name(int protocol,int index) {
        return Prefix+(protocol==Any?"All":protocol==6?"TCP":"UDP")+" "+
            (index+1).ToString("00",CultureInfo.InvariantCulture);
    }
    internal static bool Owned(IGuardRule rule,int protocol,int index) {
        return (string)rule.Name==Name(protocol,index) && (string)rule.Grouping==Owner &&
               (string)rule.Description==Marker && (int)rule.Protocol==protocol &&
               (int)rule.Direction==1 && (int)rule.Action==0 &&
               (int)rule.Profiles==Int32.MaxValue;
    }
    internal static string[] Chunk(string[] sorted,int index) {
        return sorted.Skip(index*Size).Take(Size).ToArray();
    }
    internal static bool Matches(string spec,string[] addresses){
        if(String.IsNullOrEmpty(spec))return false;
        var ips=new HashSet<string>(StringComparer.Ordinal);
        foreach(string piece in spec.Split(',')){
            string ip=piece.Trim();
            int separator=ip.IndexOf('/');
            if(separator>=0 && (ip.EndsWith("/255.255.255.255",StringComparison.Ordinal) ||
                  ip.EndsWith("/32",StringComparison.Ordinal)) && separator==ip.LastIndexOf('/'))
                ip=ip.Substring(0,separator);
            int dash=ip.IndexOf('-');
            if(dash>=0 && ip.Length==dash*2+1 && string.CompareOrdinal(ip,0,ip,dash+1,dash)==0)
                ip=ip.Substring(0,dash);
            ips.Add(ip);
        }
        return ips.SetEquals(addresses);
    }
    // Strict dotted-decimal IPv4. No shorthand, masks, octal or Unicode digits.
    // Avoid constructing IPAddress and byte arrays per address in each validation pass.
    internal static bool PublicIP(string s) {
        if(s==null || s.Length<7 || s.Length>15)return false;
        int first=0,second=0,third=0,pos=0;
        for(int part=0;part<4;part++){
            int start=pos,value=0;
            while(pos<s.Length && s[pos]>='0' && s[pos]<='9'){
                if(pos-start==3)return false;
                value=value*10+s[pos++]-'0';
            }
            if(pos==start || value>255 || (s[start]=='0' && pos-start>1))return false;
            if(part<3 && (pos>=s.Length || s[pos++]!='.'))return false;
            if(part==0)first=value;
            else if(part==1)second=value;
            else if(part==2)third=value;
        }
        if(pos!=s.Length || !TrustedLan.PublicPrefix(first,second))return false;
        return !((first==192 && ((second==0 && (third==0 || third==2)) || (second==88 && third==99))) ||
                 (first==198 && (second==18 || second==19 || (second==51 && third==100))) ||
                 (first==203 && second==0 && third==113));
    }
    internal sealed class Plan {
        internal int Proto,Slot;
        internal string Ports;
        internal string[] IPs;
        internal bool Correct(IGuardRule r){
            return FeedRules.Owned(r,Proto,Slot) && (bool)r.Enabled && (Proto==Any || (string)r.LocalPorts==Ports) &&
                Matches((string)r.RemoteAddresses,IPs);
        }
    }
    internal static Dictionary<string,Plan> Plans(Profile p,string[] feed,int port,long now,HashSet<string> safe){
        var rules=new Dictionary<string,Plan>();
        var groups=new Dictionary<string,SortedSet<string>>();
        Action<string,IEnumerable<string>> collect=(scope,addresses)=>{
            var setting=new PortScope(scope,port);
            foreach(int proto in setting.Protocols){
                string key=proto+":"+setting.Ports;
                if(!groups.ContainsKey(key))groups.Add(key,new SortedSet<string>(StringComparer.Ordinal));
                foreach(string ip in addresses)if(!safe.Contains(ip) && !p.Trust.Contains(ip)){
                    if(!PublicIP(ip))throw new InvalidOperationException();
                    groups[key].Add(ip);
                }
            }
        };
        if(p.Source!="off")collect(p.Source,feed);
        foreach(var b in p.Batches)collect(b.Scope,b.Rows.Where(x=>x.Value>now).Select(x=>x.Key));
        foreach(int proto in Protocols){
            int i=0;
            foreach(var g in groups.OrderBy(x=>x.Key,StringComparer.Ordinal)){
                var key=g.Key.Split(':');
                if(int.Parse(key[0])!=proto)continue;
                string[] ips=g.Value.ToArray();
                for(int j=0;j<ips.Length;j+=Size){
                    if(i>=Slots)throw new InvalidOperationException("방화벽 규칙 한도를 초과했습니다.");
                    string[] part=ips;
                    if(ips.Length>Size){
                        part=new string[Math.Min(Size,ips.Length-j)];
                        Array.Copy(ips,j,part,0,part.Length);
                    }
                    var plan=new Plan{Proto=proto,Slot=i,Ports=key[1],IPs=part};
                    rules.Add(Name(proto,i++),plan);
                }
            }
        }
        return rules;
    }
}
