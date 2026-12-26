using System;
using System.Globalization;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;

// The feed has its own namespace and capacity. Never merge it into bans.tsv.
internal static class FeedRules {
    internal const int Size=256, Slots=64, Limit=4096;
    internal const string Owner="RdpLoginGuard.Lists";
    internal const string Marker="RdpLoginGuard lists. Managed IPv4 block for inbound traffic.";
    internal const long Lifetime=72*TimeSpan.TicksPerHour;
    internal const string Flag="policy.dat";
    internal const string ViewFile="feed.tsv";
    internal static readonly string[] DataFiles={Flag,"feed.lock","feed5.cache","feed6.cache","feed7.cache","feed.last","feed.request"};
    internal const int Any=256;
    internal static readonly int[] Protocols={6,17,Any};
    internal static string Name(int protocol,int index) {
        return "RdpLoginGuard - Lists - "+(protocol==Any?"All":protocol==6?"TCP":"UDP")+" "+
            (index+1).ToString("00",CultureInfo.InvariantCulture);
    }
    internal static bool Owned(dynamic rule,int protocol,int index) {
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
            if(ip.EndsWith("/255.255.255.255") || ip.EndsWith("/32")) ip=ip.Split('/')[0];
            string[] parts=ip.Split('-');
            if(parts.Length==2 && parts[0]==parts[1])ip=parts[0];
            ips.Add(ip);
        }
        return ips.SetEquals(addresses);
    }
    internal static bool PublicIP(string s) {
        IPAddress ip;
        if(String.IsNullOrEmpty(s) || s.Length>15 || !IPAddress.TryParse(s,out ip) ||
           ip.AddressFamily!=AddressFamily.InterNetwork || ip.ToString()!=s ||
           !TrustedLan.PermanentCandidate(s)) return false;
        var b=ip.GetAddressBytes();
        // Special-use, test and benchmark networks are never actionable.
        return !((b[0]==192 && ((b[1]==0 && (b[2]==0 || b[2]==2)) || (b[1]==88 && b[2]==99))) ||
                 (b[0]==198 && (b[1]==18 || b[1]==19 || (b[1]==51 && b[2]==100))) ||
                 (b[0]==203 && b[1]==0 && b[2]==113));
    }
    internal sealed class Plan {
        internal int Proto,Slot;
        internal string Ports;
        internal string[] IPs;
        internal bool Correct(dynamic r){
            return FeedRules.Owned((object)r,Proto,Slot) && (bool)r.Enabled && (Proto==Any || (string)r.LocalPorts==Ports) &&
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
                    var plan=new Plan{Proto=proto,Slot=i,Ports=key[1],IPs=ips.Skip(j).Take(Size).ToArray()};
                    rules.Add(Name(proto,i++),plan);
                }
            }
        }
        return rules;
    }
}
