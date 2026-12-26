using System;
using System.Collections.Generic;
using System.Linq;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;

sealed partial class AppView {
    void Modal(Action task){
        if(modal || working || last==null)return;
        modal=true;
        try{task();}catch(Exception e){MessageBox.Show(w,e.Message,"RdpLoginGuard",MessageBoxButton.OK,MessageBoxImage.Warning);}
        finally{modal=false;}
    }
    bool Ask(string text){
        return MessageBox.Show(w,text,"RdpLoginGuard",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)==MessageBoxResult.Yes;
    }
    class Dialog {
        internal Window Box;
        internal StackPanel Body=new StackPanel{Margin=new Thickness(23)};
        internal Dialog(Window owner,string title,int width){
            Box=new Window{Title=title,Owner=owner.IsLoaded?owner:null,Width=width,SizeToContent=SizeToContent.Height,FontFamily=owner.FontFamily,FontSize=14,
                Background=Brushes.White,Foreground=owner.Foreground,WindowStartupLocation=WindowStartupLocation.CenterOwner,
                MaxHeight=SystemParameters.WorkArea.Height-16,ResizeMode=ResizeMode.NoResize};
            Box.Resources["Btn"]=owner.FindResource("Btn");
            Box.Content=new ScrollViewer{Content=Body,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};
            var heading=Label(title);heading.FontSize=20;heading.FontWeight=FontWeights.SemiBold;
        }
        internal TextBlock Label(string message){
            var el=new TextBlock{Text=message,TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,5,0,7)};
            Body.Children.Add(el);return el;
        }
        internal StackPanel Row(){
            var row=new StackPanel{Orientation=Orientation.Horizontal,Margin=new Thickness(0,4,0,5)};
            Body.Children.Add(row);return row;
        }
        internal Button Button(Panel row,string text,Action callback,bool primary=false){
            var button=new Button{Content=text,Style=(Style)Box.FindResource("Btn"),Margin=new Thickness(0,0,8,0)};
            if(primary){button.Background=new SolidColorBrush(Color.FromRgb(32,91,198));button.Foreground=Brushes.White;}
            button.Click+=(a,b)=>{try{callback();}catch(Exception e){MessageBox.Show(Box,e.Message,Box.Title);}};
            row.Children.Add(button);return button;
        }
        internal TextBox Input(Panel row,string value,int width,int limit){
            var field=new TextBox{Text=value,Width=width,MaxLength=limit,Padding=new Thickness(7),Margin=new Thickness(0,0,9,0),
                VerticalContentAlignment=VerticalAlignment.Center,HorizontalAlignment=HorizontalAlignment.Left};
            row.Children.Add(field);return field;
        }
        internal ComboBox Select(Panel row,string[] values,int index,int width){
            var list=new ComboBox{ItemsSource=values,SelectedIndex=index,Width=width,Padding=new Thickness(7),
                Margin=new Thickness(0,0,9,0),VerticalContentAlignment=VerticalAlignment.Center};
            row.Children.Add(list);return list;
        }
        internal Func<string> Scope(string original,int port){
            Label("차단 범위    ·    포트는 오름차순으로 입력하세요.  예) 22,80,443,8000-8010");
            var row=Row();
            string[] keys={"rdp","tcp","udp","both","all"};
            var parts=original.Split(':');
            var kind=Select(row,new[]{"RDP 자동  ("+port+")","TCP 지정","UDP 지정","TCP·UDP 지정","전체 인바운드"},Math.Max(0,Array.IndexOf(keys,parts[0])),174);
            var ports=Input(row,parts.Length>1?parts[1]:"",285,115);
            Action toggle=()=>ports.IsEnabled=kind.SelectedIndex>0 && kind.SelectedIndex<4;
            kind.SelectionChanged+=(a,b)=>toggle();toggle();
            return ()=>{
                string key=keys[kind.SelectedIndex]+(ports.IsEnabled?":"+ports.Text.Trim().Replace(" ",""):"");
                new PortScope(key,port);
                return key;
            };
        }
    }
    void Details(){
        var d=new Dialog(w,"IP 상세 정보 및 평판 조회",580);
        d.Label("목록에서 선택한 주소 또는 조회할 공인 IP를 입력하세요.");
        var box=d.Input(d.Body,Selected(),470,45);
        var local=d.Label("");
        var row=d.Row();
        var buttons=new List<Button>();
        string[] sites={"RDAP","AbuseIPDB","VirusTotal","WHOIS"};
        for(int k=0;k<sites.Length;k++){
            int i=k;
            buttons.Add(d.Button(row,sites[k],()=>{
                string ip=box.Text.Trim();
                string url=LookupLink.Url(i,ip);
                if(MessageBox.Show(d.Box,ip+" 주소를 "+sites[i]+"에 전송하고 기본 브라우저에서 결과를 열까요?",
                    "외부 조회",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)==MessageBoxResult.Yes)
                    Process.Start(new ProcessStartInfo(url){UseShellExecute=true});
            }));
        }
        d.Label("WHOIS와 RDAP은 네트워크 등록 정보를, 평판 사이트는 신고와 분석 기록을 제공합니다. 외부 조회는 공인 IP만 가능합니다. 요청자의 공인 IP도 해당 사이트에 보일 수 있습니다.");
        d.Button(d.Row(),"닫기",()=>d.Box.Close());
        Action read=()=>{
            string ip=box.Text.Trim();
            foreach(var button in buttons)button.IsEnabled=LookupLink.Allowed(ip);
            var matches=new List<string>();
            var recent=last.Recent.Find(x=>x.A==ip);
            if(recent!=null)matches.Add("실패 "+recent.B+"    첫 기록 "+recent.D+"    최근 "+recent.C);
            if(last.Config.Trust.Contains(ip))matches.Add("전체 관리 규칙에서 신뢰 IP로 제외됨");
            matches.AddRange(last.Blocks.Where(x=>x.A==ip).Select(x=>x.B+"    "+x.E+"    "+x.C));
            matches.AddRange(last.Feed.Where(x=>x.A==ip).Select(x=>x.C+"    "+x.D));
            matches.AddRange(last.Imports.Where(x=>x.A==ip).Select(x=>x.B+"    "+x.C+"    "+x.E+"    "+x.D));
            matches.AddRange(last.History.Where(x=>x.B==ip).Take(4).Select(x=>x.A+"    "+x.C+"    "+x.D));
            local.Text=matches.Count==0?"표시할 로컬 기록이 없습니다.":String.Join("\n",matches);
        };
        box.TextChanged+=(a,b)=>read();read();d.Box.ShowDialog();
    }
    void Configure(Profile next){
        var d=new Dialog(w,"IPsum 수집 및 차단 설정",570);
        d.Label("GitHub에서 6시간마다 확인합니다. 출처 수가 많을수록 목록이 짧아집니다. 원본이 72시간 이상 지나면 이 출처의 차단만 해제합니다.");
        var level=d.Select(d.Body,new[]{"5개 이상 목록에 등재","6개 이상 목록에 등재 · 권장","7개 이상 목록에 등재"},next.Level-5,280);
        var scope=d.Scope(next.Source,last.Port);
        d.Label("전체 인바운드는 웹·DB 등 이 PC의 모든 서비스에 영향을 줍니다. 원격 관리 주소는 신뢰 IP에 먼저 등록하세요.");
        var row=d.Row();
        d.Button(row,"수집 설정 적용",()=>{next.Level=5+level.SelectedIndex;next.Source=scope();d.Box.DialogResult=true;},true);
        d.Button(row,"취소",()=>d.Box.Close());
        if(d.Box.ShowDialog()==true)ApplyPolicy(next,"IPsum "+next.Level+"+ 자동 수집  ·  "+new PortScope(next.Source,last.Port).Text);
    }
    void Import(Profile next){
        var d=new Dialog(w,"직접 등록  ·  TXT / CSV / 붙여넣기",630);
        d.Label("한 줄에 IPv4 한 개 또는 ip 열이 있는 UTF-8 CSV를 사용하세요. memo는 저장하지 않으며 expires_at은 UTC 형식으로 받습니다.");
        var row=d.Row();
        var text=d.Input(d.Body,"",550,ImportReport.Bytes);
        text.Height=108;text.AcceptsReturn=true;text.VerticalContentAlignment=VerticalAlignment.Top;
        text.VerticalScrollBarVisibility=ScrollBarVisibility.Auto;text.HorizontalScrollBarVisibility=ScrollBarVisibility.Auto;
        d.Button(row,"파일 열기",()=>{
            var open=new OpenFileDialog{Filter="IP 목록 (*.txt, *.csv)|*.txt;*.csv",CheckFileExists=true};
            if(open.ShowDialog(d.Box)==true)text.Text=ImportReport.FromFile(open.FileName);
        });
        d.Button(row,"붙여넣기",()=>{if(Clipboard.ContainsText()){
            string clip=Clipboard.GetText();if(clip.Length>ImportReport.Bytes)throw new InvalidDataException("입력 용량 한도 초과");
            text.Text=clip;
        }});
        d.Label("목록 이름                               적용 방식                   최대 차단 기간");
        row=d.Row();
        var name=d.Input(row,"목록 "+DateTime.Now.ToString("MMdd HHmmss"),193,32);
        var operation=d.Select(row,new[]{"추가","같은 이름 교체"},0,145);
        var ttl=d.Select(row,new[]{"1일","7일","30일","기한 없음"},1,147);
        var scope=d.Scope("rdp",last.Port);
        string reason="";
        d.Button(d.Row(),"미리보기",()=>{
            long now=DateTime.UtcNow.Ticks;
            int days=new[]{1,7,30,0}[ttl.SelectedIndex];
            string title=name.Text.Trim(),area=scope();
            if(!Profile.ValidName(title))throw new InvalidDataException("목록 이름은 문자, 숫자, 공백, 점, 밑줄, 하이픈만 가능합니다.");
            Batch old=next.Batches.Find(x=>x.Name==title);
            if((operation.SelectedIndex==1)!=(old!=null))throw new InvalidDataException("같은 이름의 목록이 이미 있거나 교체할 목록이 없습니다.");
            var safe=RdpPort.Protected(last.Port);safe.UnionWith(next.Trust);
            var existing=new HashSet<string>(next.Batches.Where(x=>x!=old && x.Scope==area).SelectMany(x=>x.Rows).Where(x=>x.Value>now).Select(x=>x.Key));
            var report=ImportReport.Read(text.Text,safe,existing,now,days==0?DateTime.MaxValue.Ticks:now+days*TimeSpan.TicksPerDay);
            int removed=old==null?0:old.Rows.Keys.Except(report.Valid.Keys).Count();
            reason=title+"    ·    "+new PortScope(area,last.Port).Text+"    ·    "+ttl.SelectedItem+"\n"+report.Summary+"\n기존 묶음에서 제외 "+removed+"개";
            var preview=new Dialog(d.Box,"적용 전 확인",640);
            preview.Label(reason);
            var details=preview.Input(preview.Body,String.Join("\r\n",report.Preview.Concat(report.Valid.Take(100).Select(x=>"등록   "+x.Key+"   "+Local(x.Value)))),558,0);
            details.Height=210;details.IsReadOnly=true;details.VerticalScrollBarVisibility=ScrollBarVisibility.Auto;
            details.VerticalContentAlignment=VerticalAlignment.Top;
            preview.Label("제외 사유는 첫 120개, 등록 대상은 첫 100개까지 표시합니다. 적용하면 전체 유효 주소에 반영됩니다.");
            bool ok=report.Valid.Count>0 && next.Batches.Count-(old==null?0:1)<16 &&
                next.Batches.Where(x=>x!=old).Sum(x=>x.Rows.Count)+report.Valid.Count<=Profile.MaxRows;
            if(!ok)preview.Label("신규 주소가 없거나 최대 16묶음, 8,192개 한도를 초과했습니다.");
            var actions=preview.Row();
            preview.Button(actions,report.Errors>0?"오류 제외 후 계속":"등록 계속",()=>preview.Box.DialogResult=true,true).IsEnabled=ok;
            preview.Button(actions,"다시 편집",()=>preview.Box.Close());
            if(preview.Box.ShowDialog()!=true)return;
            if(old!=null)next.Batches.Remove(old);
            var batch=new Batch{Name=title,Scope=area,Added=now};
            foreach(var pair in report.Valid)batch.Rows.Add(pair.Key,pair.Value);
            next.Batches.Add(batch);
            d.Box.DialogResult=true;
        },true);
        if(d.Box.ShowDialog()==true)ApplyPolicy(next,reason);
    }
    void Command(string name){
        string ip=Selected();
        var cfg=last.Config;
        var next=cfg.Copy();
        string id=cfg.Id();
        switch(name){
            case "Keep":
                if(Ask("현재 연결과 차단 범위를 확인했나요? 변경한 정책을 유지합니다."))Submit("--feed-confirm "+id+" "+last.Deadline,null);break;
            case "Undo":
                Submit("--feed-undo "+id+" "+last.Deadline,null);break;
            case "FeedOff":
                if(Ask("외부 수집을 끄고 IPsum 차단을 해제합니다. 아직 확정하지 않은 목록 변경도 되돌립니다."))Submit("--feed-off",null);break;
            case "FeedUpdate":Submit("--feed-refresh",null);break;
            case "Configure":Configure(next);break;
            case "Import":Import(next);break;
            case "AddTrust":
                var d=new Dialog(w,"신뢰 IP 등록",485);
                d.Label("고정된 관리용 공인 IPv4를 입력하세요. 이 프로그램의 자동·영구·목록 차단에서 모두 제외됩니다. Windows 계정 잠금은 유지됩니다.");
                var field=d.Input(d.Body,ip,380,15);
                d.Button(d.Row(),"신뢰 IP로 등록",()=>{
                    ip=field.Text.Trim();
                    if(!FeedRules.PublicIP(ip) || !next.Trust.Add(ip))throw new InvalidDataException("이미 등록했거나 공인 IPv4가 아닙니다.");
                    d.Box.DialogResult=true;
                },true);
                if(d.Box.ShowDialog()==true)ApplyPolicy(next,ip+" 주소를 모든 관리 규칙에서 제외합니다.");
                break;
            case "RemoveTrust":
                if(RdpPort.Protected(last.Port).Contains(ip))throw new InvalidOperationException("현재 RDP 접속 중인 주소는 신뢰를 해제할 수 없습니다.");
                if(next.Trust.Remove(ip))ApplyPolicy(next,ip+" 주소의 신뢰를 해제합니다. 이전 차단이 다시 적용될 수 있습니다.");break;
            case "DeleteBatch":
                var selected=table.SelectedItem as Item;
                if(selected==null)return;
                var batch=next.Batches.Single(b=>b.Name==selected.B);
                next.Batches.Remove(batch);
                ApplyPolicy(next,"목록 전체 삭제    "+batch.Name+"   ·   "+batch.Rows.Count+"개\n다른 출처의 차단은 유지합니다.");break;
            case "Export":
                var save=new SaveFileDialog{Filter="IPv4 목록 (*.txt)|*.txt",FileName="IPv4-list.txt",OverwritePrompt=true};
                if(save.ShowDialog(w)==true){
                    var entries=table.ItemsSource.Cast<Item>().Select(x=>x.A).Where(FeedRules.PublicIP).Distinct();
                    File.WriteAllLines(save.FileName,entries,new UTF8Encoding(false));
                }
                break;
        }
    }
    void ApplyPolicy(Profile next,string summary){
        string text=next.Store();
        if(Profile.Parse(text).Id()==last.Config.Id()){MessageBox.Show(w,"변경할 내용이 없습니다.");return;}
        if(!last.Recovery || !last.Healthy)throw new InvalidOperationException("감시·만료 정리 작업을 먼저 확인하세요. 변경 후 자동 복구를 위해 두 작업이 필요합니다.");
        if(Ask(summary+"\n\n전체 인바운드 범위는 웹 등 다른 서비스의 접속도 끊을 수 있습니다. 적용 후 5분 안에 ‘변경 유지’를 누르지 않으면 이전 정책으로 돌아갑니다. 적용할까요?"))
            Submit("--feed-apply "+last.Config.Id(),Encoding.UTF8.GetBytes(text));
    }
    async void Submit(string command,byte[] data){
        working=true;ButtonState();
        try{
            int result;
            if(data==null)result=await InvokeGuard(command);
            else {
                string args;
                using(var map=Profile.Share(data,out args))
                    result=await InvokeGuard(command+" "+args);
            }
            if(result!=0)MessageBox.Show(w,result==6?"다른 곳에서 설정을 변경했거나 복구 시각이 지났습니다. 다시 확인하세요.":
                "적용 여부를 확인하지 못했습니다. 동작 점검과 방화벽 상태를 확인하세요.","정책 변경");
        }catch{MessageBox.Show(w,"관리자 권한 실행이 취소되었거나 설정을 저장하지 못했습니다.","정책 변경");}
        finally{working=false;ButtonState();Refresh();}
    }
}
