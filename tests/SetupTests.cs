using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Windows.Forms;

internal static class SetupTests {
    static void Assert(bool ok) { if (!ok) throw new InvalidOperationException("Installer test failed"); }
    [STAThread] static void Main(string[] args) {
        foreach (string cidr in new[]{"10.0.0.0/24","172.16.1.0/24","172.31.255.0/24","192.168.255.0/24"}) {
            var lan = new TrustedLan(cidr);
            Assert(lan.Cidr == cidr);
            Assert(lan.Contains(System.Net.IPAddress.Parse(lan.Prefix+"254").GetAddressBytes()));
            Assert(!lan.Contains(System.Net.IPAddress.Parse(lan.Adjacent(1)+"1").GetAddressBytes()));
        }
        foreach (string bad in new[]{null,"","192.0.2.0/24","172.32.0.0/24","10.0.01.0/24",
                 "10.0.256.0/24","10.0.0.1/24","::1","10.0.0.0/0","10.0.0.0/24\n10.1.0.0/24"}) {
            try { new TrustedLan(bad); throw new Exception("Invalid LAN accepted"); }
            catch (FormatException) { }
        }
        var assembly = Assembly.ReflectionOnlyLoadFrom(args[0]);
        var resources = assembly.GetManifestResourceNames();
        Assert(resources.Length == 2);
        foreach (string name in new[]{"RdpLoginGuard.exe","RdpGuardPanel.exe"}) {
            using (Stream stream = assembly.GetManifestResourceStream(name))
            using (var buffer = new MemoryStream()) {
                stream.CopyTo(buffer);
                Assert(buffer.ToArray().SequenceEqual(File.ReadAllBytes(name)));
            }
        }
        Console.WriteLine("PASS: private network validation and embedded payloads.");
        Application.EnableVisualStyles();
        foreach (bool uninstall in new[]{false,true}) {
            using (var form = new Setup(uninstall,new[]{"10.77.42.0/24"}))
            using (var image = new Bitmap(form.ClientSize.Width,form.ClientSize.Height)) {
                var button = form.Controls.OfType<Button>().First(b=>b.Text != "취소");
                var check = form.Controls.OfType<CheckBox>().Single(x=>x.Name=="Confirm");
                if(!uninstall)Assert(!form.Controls.OfType<CheckBox>().Single(x=>x.Name=="UseFeed").Checked);
                Assert(!button.Enabled);
                check.Checked = true;
                Assert(button.Enabled);
                if (!uninstall) {
                    var field = form.Controls.OfType<ComboBox>().Single();
                    Assert(field.Text == "10.77.42.0/24");
                    field.Text = "10.77.43.0/24";
                    Assert(!button.Enabled && !check.Checked);
                }
                using (var g = Graphics.FromImage(image)) g.Clear(form.BackColor);
                foreach (Control child in form.Controls) child.DrawToBitmap(image,child.Bounds);
                image.Save(uninstall ? "remove.png" : "install.png");
            }
        }
        Console.WriteLine("PASS: both windows require confirmation. Changing the network clears consent.");
    }
}
