using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Globalization;

// Shared by the installer, the two background tasks and the dashboard.
internal sealed class TrustedLan {
    internal const string FileName = "trusted-lan.txt";
    internal readonly string Prefix;
    private readonly byte[] network;
    internal TrustedLan(string cidr) {
        IPAddress ip;
        if (cidr == null || cidr.Length > 18 || !cidr.EndsWith(".0/24", StringComparison.Ordinal)
            || !IPAddress.TryParse(cidr.Substring(0, cidr.Length-3), out ip)
            || ip.AddressFamily != AddressFamily.InterNetwork || ip.ToString()+"/24" != cidr)
            throw new FormatException("사설 IPv4 주소를 10.77.42.0/24 형식으로 입력하세요.");
        network = ip.GetAddressBytes();
        if (!(network[0] == 10 || (network[0] == 172 && network[1] >= 16 && network[1] <= 31)
              || (network[0] == 192 && network[1] == 168)))
            throw new FormatException("사설 IPv4 /24 대역 하나만 지정할 수 있습니다.");
        Prefix = cidr.Substring(0, cidr.Length-4);
    }
    internal string Cidr { get { return Prefix+"0/24"; } }
    internal bool Contains(byte[] b) {
        return b.Length == 4 && b[0] == network[0] && b[1] == network[1] && b[2] == network[2];
    }
    internal static bool PermanentCandidate(string text) {
        IPAddress ip;
        if (String.IsNullOrEmpty(text) || text.Length>45 || text.Contains("%") ||
            !IPAddress.TryParse(text,out ip) || !String.Equals(ip.ToString(),text,StringComparison.OrdinalIgnoreCase)
            || IPAddress.IsLoopback(ip) || ip.IsIPv4MappedToIPv6) return false;
        byte[] b = ip.GetAddressBytes();
        if (b.Length == 16) return (b[0]&224)==32; // global unicast only
        return PublicPrefix(b[0],b[1]);
    }
    internal static bool PublicPrefix(int first,int second) {
        return !(first==0 || first==10 || first==127 || first>=224 ||
            (first==100 && second>=64 && second<=127) || (first==169 && second==254) ||
            (first==172 && second>=16 && second<=31) || (first==192 && second==168));
    }
    internal string Adjacent(int offset) {
        return String.Format(CultureInfo.InvariantCulture, "{0}.{1}.{2}.", network[0], network[1],
                             (network[2]+256+offset)%256);
    }
    internal static TrustedLan Load(string fixedNetwork) {
        if (fixedNetwork.Length != 0) return new TrustedLan(fixedNetwork);
        string path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, FileName);
        if (new FileInfo(path).Length > 64 || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("내부망 설정 파일을 확인하세요.");
        return new TrustedLan(File.ReadAllText(path).TrimEnd('\r','\n'));
    }
}
