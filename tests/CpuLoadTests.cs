using System;
using System.Diagnostics;
using System.Linq;
using System.Threading;

sealed partial class Guard {
    static void CpuTests(){
        long f=Stopwatch.Frequency;
        var p=new CpuPacer();
        p.Observe(0,true,200,300,100);
        Require(!p.Available && !p.Due(5*f-1) && p.Due(5*f),"CPU cold start and sample budget");
        p.Observe(5*f,true,220,360,140);
        Require(p.Percent==80 && !p.Slow,"idle included in kernel time");
        p.Observe(6*f,true,220,400,150);
        Require(!p.Slow && p.Percent==80,"ignore early samples");
        p.Observe(10*f,true,250,420,180);
        p.Observe(15*f,true,269,480,220);
        Require(!p.Slow,"isolated spikes");
        p.Observe(20*f,true,289,540,260);
        Require(p.Slow && p.DelayMs(false,0)==1000 && p.DelayMs(false,900)==200 &&
            p.DelayMs(true,0)==1000 && p.PollMs(false)==1200 && p.PollMs(true)==7500 &&
            p.PollMs(true,70*TimeSpan.TicksPerMillisecond)==70 && p.PollMs(true,-1)==1 &&
            p.Metrics().Contains("CpuPacing=slow"),"bounded wait, idle wake and fallback");
        p.Observe(25*f,true,329,600,300);
        p.Observe(30*f,true,368,660,340);
        p.Observe(35*f,true,408,720,380);
        Require(p.Slow,"recovery hysteresis");
        p.Observe(40*f,true,448,780,420);
        Require(!p.Slow && p.DelayMs(false,0)==200 && p.DelayMs(true,0)==1000 &&
            p.PollMs(true)==4200 && p.Percent==60,"normal cadence restored");
        p.Observe(45*f,true,448,880,420);
        p.Observe(50*f,true,448,980,420);
        Require(p.Slow && p.Percent==100,"full CPU");
        p.Observe(55*f,false,0,0,0);
        Require(!p.Slow && !p.Available && p.Metrics().Contains("SystemCpu=unknown"),"failed read");
        p.Observe(60*f,true,20,60,40);
        p.Observe(65*f,true,20,60,40);
        Require(!p.Available,"no elapsed CPU ticks");
        p.Observe(70*f,true,80,100,40);
        Require(!p.Available,"invalid idle delta");
        p.Observe(75*f,true,10,20,10);
        Require(!p.Available,"counter reset");
        p.Observe(110*f,true,20,120,10);
        Require(!p.Available,"stale sample");
        p.Observe(90*f,true,25,220,10);
        Require(!p.Available,"clock reset");
        var windows=new CpuPacer();
        windows.Sample();Thread.Sleep(5100);windows.Sample();
        Require(windows.Available && windows.Percent>=0 && windows.Percent<=100,"Windows CPU counters");
        Console.WriteLine("PASS CPU: Windows GetSystemTimes, thresholds, hysteresis, stale/reset/error, wake and fallback.");
    }

    // The same source and event timestamp at each 10 ms virtual instant in both
    // trials. Only the delay after continuous notifications can change. CPU time
    // is measured on the host; the CPU input and policy delays are simulated.
    static void ComparePacing(Guard g,long start,bool adaptive){
        Local.Add(Addr(1));trusted.Add(Addr(2));
        const string pin="192.0.2.55";
        Require(g.Pin(pin,start,new string[0])==0,"pacing permanent");
        g.Reconcile(start,true);
        const int seconds=300;
        int passes=0,ms=0,slowAt=0,normalAt=0,worst=0,decisions=0;
        long idle=0,kernel=0,user=0;
        if(adaptive)g.cpu.Observe(0,true,0,0,0);
        using(var proc=Process.GetCurrentProcess()){
            var initialCpu=proc.TotalProcessorTime;
            int handles=proc.HandleCount;
            var timer=Stopwatch.StartNew();
            while(ms<seconds*1000){
                int delay=g.cpu.DelayMs(g.underPressure,0);
                int end=ms+delay;
                long now=start+end*TimeSpan.TicksPerMillisecond;
                var batch=new Slice();
                for(int n=end/10-1;n>=ms/10;n--){
                    long when=start+(n+1)*10L*TimeSpan.TicksPerMillisecond;
                    Require(batch.Advance(g,n+1,when),"pacing input");
                    int r=n%10;
                    string ip=r==3?Lan.Prefix+"44":r==4?Addr(1):r==5?Addr(2):Addr(1000+n/100);
                    batch.Add(g,when,ip,now);
                }
                Step(g,batch,now,false);passes++;
                if(ms%1000==0){
                    string target=Addr(1000+ms/1000);
                    long third=start+(ms+30L)*TimeSpan.TicksPerMillisecond;
                    Require(g.ips[target].Last==third && g.ips[target].Until==third+TimeSpan.TicksPerHour &&
                        MockRules.Instance.Rules.Count==2 && MockRules.Instance.Rules.Values.All(
                            rule=>rule.RemoteAddresses.Split(',').Contains(target)),"same decision and expiry on both protocols");
                    worst=Math.Max(worst,end-ms-30);decisions++;
                }
                if(adaptive){
                    // 30 s normal, 240 s high, 30 s recovery.
                    int pct=ms<30000 || ms>=270000?35:90;
                    kernel+=delay*70;user+=delay*30;idle+=delay*(100-pct);
                    bool slow=g.cpu.Slow;
                    g.cpu.Observe(end*Stopwatch.Frequency/1000,true,idle,kernel,user);
                    if(!slow && g.cpu.Slow)slowAt=end;
                    if(slow && !g.cpu.Slow)normalAt=end;
                }
                ms=end;
            }
            timer.Stop();proc.Refresh();
            double cpuMs=(proc.TotalProcessorTime-initialCpu).TotalMilliseconds;
            Require(g.scanned==seconds*100 && decisions==seconds && g.rejected==0 && g.missedWindows==0 &&
                g.Active(start+seconds*Sec).Length==seconds+1 && g.ips[pin].Level==4 &&
                !g.cpu.Slow && !g.underPressure && worst<=1000,"complete coverage, bounded delay and recovery");
            Require(adaptive ? (slowAt==40000 && normalAt==280000 && passes==540) : passes==1500,"cadence");
            Require(proc.HandleCount-handles<=32 && proc.PeakWorkingSet64<192L*1024*1024,"pacing memory and handles");
            Console.WriteLine("PASS pacing={0} events={1} decisions={2} scans={3} slowAtMs={4} normalAtMs={5} maxVirtualDelayMs={6} cpuMs={7:F2} elapsedMs={8} peakKiB={9} handles={10}/{11} missing=0 rejected=0",
                adaptive?"auto":"fixed",g.scanned,decisions,passes,slowAt,normalAt,worst,cpuMs,timer.ElapsedMilliseconds,proc.PeakWorkingSet64/1024,handles,proc.HandleCount);
        }
    }
}
