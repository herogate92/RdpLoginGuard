using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;

sealed partial class Sample {
    internal readonly List<Item> LoadRows=new List<Item>();
    internal string LoadMode="확인 중",Rx="—",Tx="—",Tcp="—",Udp="—",Interval="표본 대기";
    internal bool ListMatch;
}
sealed partial class AppView {
    static void LoadData(Sample s,Dictionary<string,string> h){
        Func<string,string> v=k=>h.ContainsKey(k)?h[k]:"—";
        bool hot=v("Pressure")=="on";
        int percent;
        bool known=Int32.TryParse(v("SystemCpu"),out percent) && percent>=0 && percent<=100;
        bool slow=known && v("CpuPacing")=="slow";
        s.LoadRows.Add(new Item("시스템 CPU",known?percent+"%":"측정 대기",
            !known?"기본 간격 유지":slow?"자동 조절 중  ·  알림을 최대 1초간 묶어 처리":"기본 간격  ·  80% 이상 두 번이면 자동 조절"));
        if(v("Network")=="ok"){
            s.Rx=v("RxMbps")+" Mbps";s.Tx=v("TxMbps")+" Mbps";
            s.Tcp=v("TcpRate")+" /초";s.Udp=v("UdpRate")+" /초";
            s.Interval="최근 "+v("SampleSec")+"초 평균";
        }else if(v("Network")=="unavailable")s.Interval="카운터 사용 불가";
        string traffic=v("Traffic")=="high"?"급증 지속":v("Traffic")=="rising"?"증가 관찰":v("Traffic")=="ok"?"기준 범위":"기준 수집 중";
        if(v("Traffic")=="high")s.Alerts.Add("수신 트래픽이 연속으로 급증했습니다. 정상 다운로드 등 원인을 확인하세요.");
        s.LoadRows.Add(new Item("수신 추세",traffic,"TCP 연결 · UDP 수신량 · 수신 대역폭"));
        s.LoadMode=hot?"보호 모드":slow?"CPU 자동 조절":"일반 모드";
        if(hot && s.Healthy)s.Alerts.Add("부하 보호 모드가 작동 중입니다. 부하 감시에서 처리 한도를 확인하세요.");
        s.LoadRows.Add(new Item("이벤트 처리",s.LoadMode,"최근 "+v("Batch")+"건  ·  최대 "+v("LargestBatch")+"건 / 회"));
        s.LoadRows.Add(new Item("활성 차단",v("ActiveBans")+" / 512","자동 및 영구 차단 합계"));
        s.LoadRows.Add(new Item("판정 대기",v("Pending")+" / 8192","최근 60초 동안 누적된 IP"));
        s.LoadRows.Add(new Item("수집 한도 초과",v("Truncated")+"회","최근 2,048건만 처리한 구간"));
        s.LoadRows.Add(new Item("판정 한도 초과",v("Rejected")+"건","대기 또는 차단 공간 부족"));
        s.LoadRows.Add(new Item("이전 기록 정리",v("Pruned")+"건","보관 한도로 삭제된 비활성 기록"));
        s.LoadRows.Add(new Item("처리 시간","밀리초","조회 "+v("ReadMs")+"  ·  잠금 대기 "+v("LockMs")+"  ·  대조 "+v("ApplyMs")));
        s.LoadRows.Add(new Item("최근 이벤트 지연",v("LagMs")+" ms","최근 묶음의 마지막 이벤트 기준"));
        s.Check("부하 보호",s.LoadMode,"수집 한도 초과 "+v("Truncated")+"회  ·  판정 제한 "+v("Rejected")+"건");
    }
    static void ReadWatchdog(Sample s,DateTime now){
        string text="기록 없음",restarts="—";
        bool alarm=true;
        try{
            var w=Lines("watchdog.txt").Select(x=>x.Split('=')).ToDictionary(x=>x[0],x=>x[1]);
            restarts=w["Restarts"];
            double age=(now-Parse(w["Utc"])).TotalSeconds;
            if(age>150 || age< -2)text="시각 확인";
            else switch(w["State"]){
                case "ok":text="정상";alarm=false;break;
                case "waiting":text="재확인 대기";alarm=!s.Healthy;break;
                case "restart":text="재시작 요청";alarm=!s.Healthy;break;
                case "changed":text="상태 변경";alarm=!s.Healthy;break;
                case "cooldown":text="재시작 제한";break;
                case "busy":text="기록 작업 중";break;
                case "disabled":text="작업 설정 확인";break;
                default:text="점검 필요";break;
            }
        }catch{}
        s.Check("독립 감시",text,"복구 요청 "+restarts+"회");
        s.LoadRows.Insert(0,new Item("독립 감시",text,"예약 작업을 1분마다 확인  ·  복구 요청 "+restarts+"회"));
        if(alarm)s.Alerts.Add("독립 감시 작업의 상태를 확인하세요.");
    }
    void RenderTraffic(Sample s,int n){
        Find<Grid>("LoadCards").Visibility=n==8?Visibility.Visible:Visibility.Collapsed;
        if(n!=8)return;
        Text("TcpRate",s.Tcp);Text("UdpRate",s.Udp);Text("RxRate",s.Rx);Text("TxRate",s.Tx);
        Text("TcpSample",s.Interval);Text("UdpSample",s.Interval);
    }
}
