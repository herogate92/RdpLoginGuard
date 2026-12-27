using System;
using System.Linq;
using System.IO;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Media;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;

sealed partial class Sample {
    internal int Port;
    internal int TargetCount;
    internal Dictionary<string,FeedRules.Plan> Expected;
    internal void UseFeed(Sample other){
        AsOf=other.AsOf;Deadline=other.Deadline;
        Config=other.Config;Feed=other.Feed;Imports=other.Imports;Trusted=other.Trusted;
        Expected=other.Expected;TargetCount=other.TargetCount;
        FeedState=other.FeedState;FeedInfo=other.FeedInfo;FeedKnown=true;
        Alerts.AddRange(other.Alerts);
    }
    internal bool FeedKnown,HoursRead;
    internal long Deadline,AsOf;
    internal int[] Hours=new int[24];
    internal Profile Config=new Profile();
    internal List<Item> Feed=new List<Item>(),Imports=new List<Item>(),Trusted=new List<Item>();
    internal string FeedState="확인 중",FeedInfo="";
    internal HashSet<string> Safe=new HashSet<string>();
}
sealed partial class AppView {
    bool modal;
    static string Local(long ticks){
        return ticks==0?"—":ticks==DateTime.MaxValue.Ticks?"기한 없음":new DateTime(ticks,DateTimeKind.Utc).ToLocalTime().ToString("MM/dd HH:mm");
    }
    static readonly SnapshotFile FeedFile=new SnapshotFile();
    static Sample feedSnapshot;
    static byte[] feedBytes;

    static void ReadFeed(Sample s){
        // A single background reader refreshes the view. Only immutable list
        // results are shared. Check age and live firewall state on every pass.
        var bytes=FeedFile.Read(View+FeedRules.ViewFile,2*Profile.MaxBytes);
        if(!Object.ReferenceEquals(bytes,feedBytes) || feedSnapshot.Port!=s.Port){
            var next=new Sample{Port=s.Port};
            ParseFeed(next,SnapshotFile.Text(bytes).Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries));
            feedSnapshot=next;feedBytes=bytes;
        }
        s.UseFeed(feedSnapshot);
        if(Math.Abs(DateTime.UtcNow.Ticks-s.AsOf)>TimeSpan.FromMinutes(3).Ticks)s.Alerts.Add("목록 갱신 시각을 확인하세요.");
    }
    static void ParseFeed(Sample s,string[] lines){
        var h=lines.First().Split('\t');
        if(h.Length!=7 || h[0]!="2")throw new InvalidDataException();
        s.AsOf=long.Parse(h[2]);s.Deadline=long.Parse(h[5]);
        if(int.Parse(h[6])!=s.Port)s.Alerts.Add("목록 규칙의 포트를 갱신하는 중입니다.");
        int n=1;
        while(n<lines.Length && !lines[n].StartsWith("1\t"))n++;
        var p=s.Config=Profile.Parse(String.Join("\n",lines.Skip(n)));
        var states=new Dictionary<string,string>{{"ok","사용 중"},{"off","꺼짐"},{"waiting","갱신 대기"},{"error","갱신 실패"},{"invalid","자료 오류"},{"stale","목록 만료"},{"firewall","규칙 오류"}};
        s.FeedState=states[h[1]];
        string scope=p.Source=="off"?"수집 중지":new PortScope(p.Source,s.Port).Text;
        s.FeedInfo="IPsum "+p.Level+"+   ·   "+s.FeedState+"   ·   "+scope+"   ·   게시 "+Local(long.Parse(h[3]))+"   ·   갱신 시도 "+Local(long.Parse(h[4]));
        if(!new[]{"ok","off","waiting"}.Contains(h[1]))s.Alerts.Add("외부 목록 "+s.FeedState+".");
        for(int j=1;j<n;j++){
            var a=lines[j].Split('\t');
            if(a.Length!=2 || !FeedRules.PublicIP(a[1]))throw new InvalidDataException();
            if(a[0]=="F")s.Feed.Add(new Item(a[1],"차단 대상","IPsum "+p.Level+"+",scope));
            else if(a[0]=="S")s.Safe.Add(a[1]);else throw new InvalidDataException();
        }
        foreach(var ip in p.Trust)s.Trusted.Add(new Item(ip,"전체 관리 규칙","신뢰 해제 시 재평가"));
        foreach(var b in p.Batches){
            string area=new PortScope(b.Scope,s.Port).Text;
            foreach(var r in b.Rows)s.Imports.Add(new Item(r.Key,b.Name,area,Local(r.Value),
                r.Value<=s.AsOf?"만료":p.Trust.Contains(r.Key)?"신뢰":s.Safe.Contains(r.Key)?"보호":"차단 대상"));
        }
        s.Expected=FeedRules.Plans(p,s.Feed.Select(x=>x.A).ToArray(),s.Port,s.AsOf,s.Safe);
        s.TargetCount=s.Imports.Where(x=>x.E=="차단 대상").Concat(s.Feed).Select(x=>x.A).Distinct().Count();
        s.FeedKnown=true;
    }
    static void CheckFeedRules(Sample s,IGuardRules rules){
        bool good=s.FeedKnown;
        var expected=s.Expected??new Dictionary<string,FeedRules.Plan>();
        var present=Firewall.ListNames(rules);
        foreach(int proto in FeedRules.Protocols)for(int i=0;i<FeedRules.Slots;i++){
            var name=FeedRules.Name(proto,i);
            FeedRules.Plan plan;bool want=expected.TryGetValue(name,out plan);
            if(!want && present!=null && !present.Contains(name))continue;
            IGuardRule r=Firewall.Find(rules,name);
            try{
                if(r==null?want:!want || !plan.Correct(r))good=false;
            }finally{Firewall.Free(r);}
        }
        s.ListMatch=good;
        if(!good)s.Alerts.Add("직접 등록·외부 목록과 방화벽을 확인하세요.");
        s.Check("목록 차단 규칙",good?"일치":"확인 필요","예상 규칙 "+expected.Count+"개   ·   IPsum "+s.FeedState);
    }
    int[] chartData;
    long chartHour;
    void DrawDashboard(Sample s){
        var targets=s.TargetCount;
        Text("ListCount",s.FeedKnown?targets.ToString("N0")+"개":"—");
        Text("FeedSummary","IPsum "+s.FeedState+"   ·   신뢰 "+s.Config.Trust.Count+"개");
        Text("PortLabel","이 PC    /    RDP   TCP · UDP "+(s.Port>0?s.Port.ToString():"확인 필요"));
        Find<Border>("Pending").Visibility=s.Deadline>0?Visibility.Visible:Visibility.Collapsed;
        Text("Rollback",s.Deadline==0?"":new DateTime(s.Deadline,DateTimeKind.Utc).ToLocalTime().ToString("HH:mm:ss")+"까지 변경 유지 확인이 없으면 이전 정책으로 복구합니다.");
        Text("ChartTotal",s.HoursRead?"최근 24개 시간대   ·   "+s.Hours.Sum().ToString("N0")+"건":"로그 확인 필요");
        long hour=DateTime.UtcNow.Ticks/TimeSpan.TicksPerHour;
        if(chartHour==hour && chartData!=null && chartData.SequenceEqual(s.Hours))return;
        chartData=s.Hours;chartHour=hour;
        var graph=Find<UniformGrid>("Bars");
        graph.Children.Clear();
        int max=Math.Max(1,s.Hours.Max());
        for(int j=0;j<24;j++){
            int value=s.Hours[j];
            var slot=new Grid{Height=53,Margin=new Thickness(3,0,3,0),Background=Brushes.Transparent,
                ToolTip=DateTime.UtcNow.AddHours(j-23).ToLocalTime().ToString("MM/dd HH시")+"   "+value+"건"};
            slot.Children.Add(new Border{CornerRadius=new CornerRadius(3,3,0,0),VerticalAlignment=VerticalAlignment.Bottom,
                Height=Math.Max(2,53.0*value/max),Background=new SolidColorBrush(value==0?Color.FromRgb(222,231,242):
                j==23?Color.FromRgb(14,147,132):Color.FromRgb(74,125,223))});
            graph.Children.Add(slot);
        }
    }
    static readonly string[] Titles={"RDP 차단","로그인 실패","차단 이력","동작 점검","외부 목록","직접 등록","신뢰 IP","대시보드","부하 감시"};
    void FormatPage(Sample s,int n,ref List<Item> rows,string help,string note,string empty){
        string q=Find<TextBox>("Search").Text.Trim();
        if(q!="")rows=rows.Where(x=>new[]{x.A,x.B,x.C,x.D,x.E}.Any(y=>y!=null && y.IndexOf(q,StringComparison.OrdinalIgnoreCase)>=0)).ToList();
        Text("PageTitle",Titles[n]);
        RenderTraffic(s,n);
        Text("Heading",(n==7?"최근 로그인 실패":Titles[n])+"    "+rows.Count.ToString("N0"));
        Text("Help",n==7?"최근 24시간의 RDP 인증 실패를 IP별로 표시합니다. 행을 더블클릭하면 상세 정보를 볼 수 있습니다.":help);
        Text("Note",note);
        Text("Empty",last==null?"불러오는 중…":q!=""?"검색 결과가 없습니다.":empty);
        Find<TextBlock>("Empty").Visibility=rows.Count==0?Visibility.Visible:Visibility.Collapsed;
        Find<Grid>("Cards").Visibility=n==7?Visibility.Visible:Visibility.Collapsed;
        Find<Border>("Chart").Visibility=n==7?Visibility.Visible:Visibility.Collapsed;
        string actions=new[]{"Permanent Release AddTrust","Permanent AddTrust","","","Configure FeedUpdate FeedOff AddTrust Export",
            "Import DeleteBatch AddTrust Export","AddTrust RemoveTrust Export","",""}[n];
        var bar=Find<WrapPanel>("ActionBar");
        bar.Visibility=actions==""?Visibility.Collapsed:Visibility.Visible;
        foreach(Button b in bar.Children)b.Visibility=actions.Split(' ').Contains(b.Name)?Visibility.Visible:Visibility.Collapsed;
    }
    string Selected(){
        var row=table.SelectedItem as Item;
        return row==null || current==3 || current==8?"":current==2?row.B:row.A;
    }
    void StateButtons(Item entry){
        bool known=!working && last!=null && last.FeedKnown;
        bool idle=known && last.Deadline==0 && last.Port>0;
        foreach(Button b in Find<WrapPanel>("ActionBar").Children)b.IsEnabled=idle;
        Find<Button>("FeedUpdate").IsEnabled=known && last.Config.Source!="off";
        Find<Button>("FeedOff").IsEnabled=known && last.Config.Source!="off";
        Find<Button>("DeleteBatch").IsEnabled=idle && entry!=null;
        Find<Button>("RemoveTrust").IsEnabled=idle && entry!=null;
        Find<Button>("Keep").IsEnabled=known && last.Deadline>DateTime.UtcNow.Ticks;
        Find<Button>("Undo").IsEnabled=known;
        Find<Button>("Lookup").IsEnabled=!working && last!=null;
    }
    void SetupFeedBar(){
        Find<TextBox>("Search").TextChanged+=(a,b)=>{if(current>=0)SelectTab(current);};
        Find<Button>("Lookup").Click+=(a,b)=>Modal(Details);
        table.MouseDoubleClick+=(a,b)=>{if(Selected()!="")Modal(Details);};
        var menu=new ContextMenu();
        var lookup=new MenuItem{Header="IP 상세 정보 및 평판 조회"};
        lookup.Click+=(a,b)=>Modal(Details);menu.Items.Add(lookup);
        table.PreviewMouseRightButtonDown+=(a,b)=>{
            var row=ItemsControl.ContainerFromElement(table,b.OriginalSource as DependencyObject) as DataGridRow;
            if(row!=null)row.IsSelected=true;
        };
        table.ContextMenu=menu;
        foreach(string name in new[]{"Import","DeleteBatch","Configure","FeedOff","FeedUpdate","AddTrust","RemoveTrust","Keep","Undo","Export"}){
            var btn=Find<Button>(name);
            btn.Click+=(a,b)=>Modal(()=>Command(btn.Name));
        }
    }
}
