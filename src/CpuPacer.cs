using System;
using System.Diagnostics;
using System.Runtime.InteropServices;

// Owned by the monitor loop. No timer, worker, WMI query or per-sample object.
internal struct CpuPacer {
    [DllImport("kernel32.dll", ExactSpelling=true)]
    static extern bool GetSystemTimes(out long idle,out long kernel,out long user);

    long stamp,idle,kernel,user;
    bool sampled,baseline;
    int streak;
    internal int Percent {get;private set;}
    internal bool Available {get;private set;}
    internal bool Slow {get;private set;}

    internal bool Due(long tick){
        return !sampled || tick<stamp || tick-stamp>=5L*Stopwatch.Frequency;
    }
    internal void Sample(){
        long tick=Stopwatch.GetTimestamp();
        if(!Due(tick))return;
        long i,k,u;
        bool ok=GetSystemTimes(out i,out k,out u);
        Observe(tick,ok,i,k,u);
    }
    internal void Observe(long tick,bool ok,long i,long k,long u){
        if(!Due(tick))return;
        bool valid=ok && i>=0 && k>=i && u>=0;
        // Kernel time includes idle time. Discard discontinuities and stale
        // baselines (resume, reset, unsuccessful read) without slowing protection.
        bool pair=baseline && valid && tick>stamp && tick-stamp<=30L*Stopwatch.Frequency
            && i>=idle && k>=kernel && u>=user;
        double total=pair ? (double)(k-kernel)+(u-user) : 0;
        long free=pair ? i-idle : 0;
        sampled=true;stamp=tick;baseline=valid;idle=i;kernel=k;user=u;
        Available=total>0 && free<=total;
        if(!Available){streak=0;Slow=false;Percent=0;return;}
        double usage=(total-free)*100.0/total;
        Percent=(int)Math.Round(usage);
        if(Slow ? usage<=60 : usage>=80){
            if(++streak==2){Slow=!Slow;streak=0;}
        }else streak=0;
    }
    // Only combine notifications. Never add two independent backoffs together.
    // After a quiet period the first notification retains the usual 200 ms.
    internal int DelayMs(bool pressure,int waitedMs){
        if(pressure)return 1000;
        return Slow ? Math.Max(200,1000-Math.Max(0,waitedMs)) : 200;
    }
    internal int PollMs(bool subscribed,long untilExpiry=long.MaxValue){
        // In poll-only mode this is the primary detector. Preserve its cadence.
        int interval=!subscribed ? 1200 : Slow ? 7500 : 4200;
        return (int)Math.Min(interval,Math.Max(1,untilExpiry/TimeSpan.TicksPerMillisecond));
    }
    internal string Metrics(){
        return "SystemCpu="+(Available?Percent.ToString(System.Globalization.CultureInfo.InvariantCulture):"unknown")+
            "\r\nCpuPacing="+(Slow?"slow":"normal")+"\r\n";
    }
}
