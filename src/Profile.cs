using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

internal static class RdpPort {
    internal const string Tag="RdpLoginGuard - inbound RDP - ";
    internal static int Configured(){
        object value=Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp","PortNumber",null);
        int port=value is int?(int)value:0;
        if(port<1 || port>65535)throw new InvalidDataException("Windows RDP 포트 설정을 읽을 수 없습니다.");
        return port;
    }
    internal static bool Listening(int port){
        return IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(x=>x.Port==port);
    }
    internal static string Value(int port){return port.ToString(CultureInfo.InvariantCulture);}
    internal static bool Number(string raw){
        int n;return Int32.TryParse(raw,out n) && n>=1 && n<=65535 && raw==Value(n);
    }
    // A registry change can precede the service restart. Keep the last active port until then.
    internal static int Choose(int configured,int previous,bool listening){
        return previous>0 && previous!=configured && !listening?previous:configured;
    }
    internal static int Resolve(string root,bool persist){
        var path=Path.Combine(root,"View","rdp.port");
        int port=Configured(),previous=0;
        if(File.Exists(path)){
            string old=File.ReadAllText(path).Trim();
            if(Number(old))previous=int.Parse(old);
        }
        int current=Choose(port,previous,port==previous || Listening(port));
        if(persist && previous!=current){
            string tmp=path+".new";
            File.WriteAllText(tmp,Value(current));
            if(File.Exists(path))File.Replace(tmp,path,null);else File.Move(tmp,path);
        }
        return current;
    }
    internal static HashSet<string> Protected(int port){
        var safe=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(var adapter in NetworkInterface.GetAllNetworkInterfaces())
            foreach(var local in adapter.GetIPProperties().UnicastAddresses)safe.Add(local.Address.ToString());
        foreach(var conn in IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections()){
            if(conn.LocalEndPoint.Port!=port || conn.State!=TcpState.Established)continue;
            IPAddress ip=conn.RemoteEndPoint.Address;
            safe.Add((ip.IsIPv4MappedToIPv6?ip.MapToIPv4():ip).ToString());
        }
        return safe;
    }
}
internal sealed class PortScope {
    internal readonly string Text,Ports;
    internal readonly int[] Protocols;
    internal PortScope(string scope,int rdp){
        if(scope=="all"){Text="전체 인바운드";Protocols=new[]{256};Ports="";return;}
        if(scope=="rdp"){Text="RDP "+rdp;Protocols=new[]{6,17};Ports=RdpPort.Value(rdp);return;}
        var pair=scope.Split(':');
        if(pair.Length!=2 || !new[]{"tcp","udp","both"}.Contains(pair[0]) || scope.Length>120)throw new InvalidDataException("포트 형식을 확인하세요.");
        var ranges=pair[1].Split(',');
        if(ranges.Length>12)throw new InvalidDataException("포트 항목은 최대 12개입니다.");
        int previous=0;
        foreach(string r in ranges){
            string[] ends=r.Split('-');
            if(ends.Length>2 || !ends.All(RdpPort.Number) || int.Parse(ends[0])<=previous ||
               (ends.Length==2 && int.Parse(ends[1])<=int.Parse(ends[0])))
                throw new InvalidDataException("1~65535 사이 포트를 겹치지 않게 오름차순으로 입력하세요. 예) 22,80,443,8000-8010");
            previous=int.Parse(ends.Last());
        }
        Ports=pair[1];Protocols=pair[0]=="both"?new[]{6,17}:new[]{pair[0]=="tcp"?6:17};
        Text=(pair[0]=="both"?"TCP·UDP":pair[0].ToUpperInvariant())+" "+Ports;
    }
}
internal sealed class Batch {
    internal string Name,Scope;
    internal long Added;
    internal readonly Dictionary<string,long> Rows=new Dictionary<string,long>();
}
internal sealed class Profile {
    internal const int MaxRows=8192,MaxBytes=512*1024;
    internal string Source="off";
    internal int Level=6;
    internal HashSet<string> Trust=new HashSet<string>();
    internal List<Batch> Batches=new List<Batch>();
    internal static bool ValidName(string s){
        return s.Length>0 && s.Length<=32 && s.Trim()==s && s.All(c=>Char.IsLetterOrDigit(c)||" _-.".Contains(c));
    }
    internal static long Ticks(string s){
        long t;if(!Int64.TryParse(s,out t) || t<1 || t>DateTime.MaxValue.Ticks)throw new InvalidDataException();return t;
    }
    internal static Profile Parse(string value){
        if(value.Length>MaxBytes)throw new InvalidDataException();
        var lines=value.Split(new[]{'\n'},StringSplitOptions.RemoveEmptyEntries);
        var p=new Profile();Batch b=null;
        if(lines.Length==0)throw new InvalidDataException();
        var header=lines.First().Split('\t');
        if(header.Length!=3 || header[0]!="1" || !new[]{"5","6","7"}.Contains(header[2]))throw new InvalidDataException();
        p.Source=header[1];p.Level=int.Parse(header[2]);
        if(p.Source!="off")new PortScope(p.Source,1);
        int count=0;
        foreach(string line in lines.Skip(1)){
            var a=line.Split('\t');
            if(a.Length==2 && a[0]=="T" && FeedRules.PublicIP(a[1]) && p.Trust.Add(a[1]) && p.Trust.Count<=256)continue;
            if(a.Length==4 && a[0]=="B" && ValidName(a[1]) && p.Batches.Count<16 && !p.Batches.Any(x=>x.Name==a[1])){
                new PortScope(a[2],1);
                b=new Batch{Name=a[1],Scope=a[2],Added=Ticks(a[3])};
                p.Batches.Add(b);continue;
            }
            if(a.Length==3 && a[0]=="I" && b!=null && FeedRules.PublicIP(a[1]) && ++count<=MaxRows){
                b.Rows.Add(a[1],Ticks(a[2]));continue;
            }
            throw new InvalidDataException("목록 또는 예외 한도와 주소를 확인하세요.");
        }
        if(p.Batches.Any(x=>x.Rows.Count==0))throw new InvalidDataException();
        return p;
    }
    internal string Store(){
        var s=new StringBuilder("1\t"+Source+"\t"+Level+"\n");
        foreach(string ip in Trust.OrderBy(x=>x,StringComparer.Ordinal))s.Append("T\t"+ip+"\n");
        foreach(var b in Batches){
            s.Append("B\t"+b.Name+"\t"+b.Scope+"\t"+b.Added+"\n");
            foreach(var row in b.Rows.OrderBy(x=>x.Key,StringComparer.Ordinal))s.Append("I\t"+row.Key+"\t"+row.Value+"\n");
        }
        return s.ToString();
    }
    internal Profile Copy(){return Parse(Store());}
    internal static string Hash(byte[] bytes){
        using(var h=SHA256.Create())return BitConverter.ToString(h.ComputeHash(bytes)).Replace("-","");
    }
    internal string Id(){return Hash(Encoding.UTF8.GetBytes(Store()));}
    // Only normalized records cross UAC. The elevated worker never opens a user-selected file.
    internal static MemoryMappedFile Share(byte[] bytes,out string args){
        if(bytes.Length>MaxBytes)throw new InvalidDataException();
        var nonce=Guid.NewGuid().ToString("N");
        var mm=MemoryMappedFile.CreateNew("Local\\RLG-"+nonce,bytes.Length);
        using(var stream=mm.CreateViewStream())stream.Write(bytes,0,bytes.Length);
        args=nonce+" "+bytes.Length+" "+Hash(bytes);
        return mm;
    }
    internal static string Receive(string[] args){
        Guid id;int len;
        if(args.Length!=5 || !Guid.TryParseExact(args[2],"N",out id) || !Int32.TryParse(args[3],out len) ||
           len<1 || len>MaxBytes)throw new InvalidDataException();
        byte[] bytes=new byte[len];
        using(var mm=MemoryMappedFile.OpenExisting("Local\\RLG-"+id.ToString("N"),MemoryMappedFileRights.Read))
        using(var s=mm.CreateViewAccessor(0,len,MemoryMappedFileAccess.Read)){
            if(s.ReadArray<byte>(0,bytes,0,len)!=len || Hash(bytes)!=args[4])throw new InvalidDataException();
        }
        return new UTF8Encoding(false,true).GetString(bytes);
    }
}
internal sealed class PolicyState {
    internal Profile Current=new Profile(),Previous;
    internal long Deadline;
    internal bool Pending {get{return Previous!=null;}}
    internal void Revert(){if(Pending)Current=Previous;Confirm();}
    internal void Confirm(){Previous=null;Deadline=0;}
    internal bool Expire(long now){
        if(!Pending || (now<Deadline && Deadline-now<=TimeSpan.FromMinutes(5).Ticks))return false;
        Revert();return true;
    }
    internal void Change(Profile next,long now){
        if(Pending)throw new InvalidOperationException();
        Previous=Current;Current=next;Deadline=now+TimeSpan.FromMinutes(5).Ticks;
    }
    internal string Encode(){return Deadline+"\n"+Current.Store()+"==\n"+(Pending?Previous.Store():"");}
    internal static PolicyState Decode(string raw){
        var parts=raw.Split(new[]{"==\n"},StringSplitOptions.None);
        int i=raw.IndexOf('\n');
        if(i<1 || parts.Length!=2)throw new InvalidDataException();
        var state=new PolicyState{Deadline=long.Parse(raw.Substring(0,i)),Current=Profile.Parse(parts[0].Substring(i+1))};
        if(parts[1]!="")state.Previous=Profile.Parse(parts[1]);
        if((state.Deadline>0)!=state.Pending)throw new InvalidDataException();
        return state;
    }
}

// Files are committed by atomic replace. Compare bytes through the same open
// handle, so even replacements with the same size and timestamp invalidate.
internal sealed class SnapshotFile {
    byte[] previous;
    readonly byte[] buffer=new byte[8192];

    internal byte[] Read(string path,int limit){
        if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException();
        using(var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read|FileShare.Delete)){
            long size=file.Length;
            if(size<=0 || size>limit)throw new InvalidDataException();
            if(previous!=null && previous.Length==size && Equal(file,previous))return previous;
            file.Position=0;
            byte[] data=new byte[(int)size];
            int offset=0;
            while(offset<data.Length){
                int read=file.Read(data,offset,data.Length-offset);
                if(read==0)throw new EndOfStreamException();
                offset+=read;
            }
            previous=data;
            return data;
        }
    }
    bool Equal(Stream file,byte[] data){
        int pos=0;
        while(pos<data.Length){
            int n=file.Read(buffer,0,Math.Min(data.Length-pos,buffer.Length));
            if(n==0)return false;
            for(int j=0;j<n;j++)if(buffer[j]!=data[pos+j])return false;
            pos+=n;
        }
        return true;
    }
    internal static string Text(byte[] raw){
        int offset=raw.Length>=3 && raw[0]==0xef && raw[1]==0xbb && raw[2]==0xbf?3:0;
        return new UTF8Encoding(false,true).GetString(raw,offset,raw.Length-offset);
    }
}
