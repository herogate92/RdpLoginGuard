using System;
using System.Linq;
using System.Collections.Generic;
using System.IO;
using System.Globalization;
using System.Net;
using System.Text;

internal sealed class ImportReport {
    internal const int Bytes=1024*1024;
    internal int Total,Protected,Duplicate,Errors,Expired;
    internal Dictionary<string,long> Valid=new Dictionary<string,long>();
    internal List<string> Preview=new List<string>();
    internal string Summary{
        get{return String.Format("전체 {0:N0}    신규 {1:N0}    중복 {2:N0}    보호 {3:N0}    만료 {4:N0}    오류 {5:N0}",
            Total,Valid.Count,Duplicate,Protected,Expired,Errors);}
    }
    static string[] Fields(string line){
        var list=new List<string>();
        int pos=0;
        for(;;){
            var field=new StringBuilder();
            if(pos<line.Length && line[pos]=='"'){
                pos++;bool closed=false;
                while(pos<line.Length){
                    char c=line[pos++];
                    if(c!='"'){field.Append(c);continue;}
                    if(pos<line.Length && line[pos]=='"'){pos++;field.Append('"');continue;}
                    closed=true;break;
                }
                if(!closed || (pos<line.Length && line[pos]!=','))throw new InvalidDataException();
            }else{
                while(pos<line.Length && line[pos]!=','){
                    if(line[pos]=='"')throw new InvalidDataException();
                    field.Append(line[pos++]);
                }
            }
            list.Add(field.ToString().Trim());
            if(list.Count>3)throw new InvalidDataException();
            if(pos>=line.Length)return list.ToArray();
            pos++;
        }
    }
    void Detail(int line,string reason){
        if(Preview.Count<120)Preview.Add(line.ToString()+"행   "+reason);
    }
    internal static ImportReport Read(string input,HashSet<string> safe,HashSet<string> existing,long now,long until){
        if(Encoding.UTF8.GetByteCount(input)>Bytes)throw new InvalidDataException("최대 1 MiB까지 읽을 수 있습니다.");
        var report=new ImportReport();
        int lineNo=0,ip=0,end=-1,cols=1;
        bool first=true;
        foreach(string raw in input.TrimStart('\uFEFF').Replace("\r\n","\n").Split('\n')){
            lineNo++;
            string line=raw.Trim();
            if(line=="" || line.StartsWith("#"))continue;
            if(report.Total>=20000)throw new InvalidDataException("한 번에 최대 20,000행까지 가능합니다.");
            string[] f;
            try{f=Fields(line);}catch(InvalidDataException){
                report.Total++;report.Errors++;report.Detail(lineNo,"CSV 형식 오류");continue;
            }
            if(first){
                first=false;
                string[] names=f.Select(x=>x.ToLowerInvariant()).ToArray();
                if(names.Contains("ip")){
                    if(names.Distinct().Count()!=f.Length || names.Any(x=>!new[]{"ip","memo","expires_at"}.Contains(x)))
                        throw new InvalidDataException("CSV 열은 ip, memo, expires_at만 지원합니다.");
                    cols=f.Length;ip=Array.IndexOf(names,"ip");end=Array.IndexOf(names,"expires_at");continue;
                }
                if(f.Length!=1)throw new InvalidDataException("CSV 첫 줄에 ip 열 이름이 필요합니다.");
            }
            report.Total++;
            if(f.Length!=cols){report.Errors++;report.Detail(lineNo,"열 개수 불일치");continue;}
            string addr=f[ip];IPAddress parsed;
            if(!IPAddress.TryParse(addr,out parsed) || parsed.ToString()!=addr ||
               parsed.AddressFamily!=System.Net.Sockets.AddressFamily.InterNetwork){
                report.Errors++;report.Detail(lineNo,"개별 IPv4 형식이 아닙니다.");continue;
            }
            if(!FeedRules.PublicIP(addr) || safe.Contains(addr)){
                report.Protected++;report.Detail(lineNo,"보호 또는 예약 주소  "+addr);continue;
            }
            long expiry=until;
            if(end>=0 && f[end]!=""){
                DateTime at;
                if(!DateTime.TryParseExact(f[end],"yyyy-MM-dd'T'HH:mm:ss'Z'",CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal|DateTimeStyles.AdjustToUniversal,out at)){
                    report.Errors++;report.Detail(lineNo,"만료 시각 오류  "+addr);continue;
                }
                expiry=Math.Min(until,at.Ticks);
            }
            if(expiry<=now){report.Expired++;report.Detail(lineNo,"기한 경과  "+addr);continue;}
            if(existing.Contains(addr) || report.Valid.ContainsKey(addr)){
                report.Duplicate++;report.Detail(lineNo,"중복  "+addr);continue;
            }
            report.Valid.Add(addr,expiry);
        }
        return report;
    }
    internal static string FromFile(string path){
        using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)){
            if(f.Length>Bytes)throw new InvalidDataException("최대 1 MiB까지 읽을 수 있습니다.");
            using(var reader=new StreamReader(f,new UTF8Encoding(false,true),false))return reader.ReadToEnd();
        }
    }
}
internal static class LookupLink {
    internal static bool Allowed(string ip){
        if(FeedRules.PublicIP(ip))return true;
        IPAddress v;
        if(!IPAddress.TryParse(ip,out v) || v.AddressFamily!=System.Net.Sockets.AddressFamily.InterNetworkV6 ||
           !TrustedLan.PermanentCandidate(ip))return false;
        var b=v.GetAddressBytes();
        return !(b[0]==32 && b[1]==1 && ((b[2]==13 && b[3]==184) || b[2]<2)) &&
               !(b[0]==63 && (b[1]&240)==240) && !(b[0]==32 && b[1]==2);
    }
    internal static string Url(int provider,string ip){
        if(!Allowed(ip))throw new InvalidDataException();
        string[] bases={"https://rdap.org/ip/","https://www.abuseipdb.com/check/","https://www.virustotal.com/gui/ip-address/","https://www.whois.com/whois/"};
        return bases[provider]+ip;
    }
}
