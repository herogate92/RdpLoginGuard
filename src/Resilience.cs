using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Collections.Generic;
using System.Globalization;
using System.Net.NetworkInformation;

sealed partial class Guard {
    // Separate budgets for the event stream, incomplete decisions and retained state.
    // A burst never evicts an existing automatic or permanent rule.
    const int BatchLimit=2048, PendingLimit=8192, HistoryLimit=4096;
    const int MaxRows=HistoryLimit+MaxActive;
    const long MaxStateBytes=32L*1024*1024;
    readonly Dictionary<string,long[]> pending=new Dictionary<string,long[]>(StringComparer.Ordinal);
    long cursorTime, missedWindows, rejected, pruned, pressureUntil, lastMetric;
    int batchActive=-1, pendingSlots, lastBatch, biggestBatch;
    long readMs, gateMs, applyMs, latestLag;
    bool underPressure;
    CpuPacer cpu;

    // A new cursor is only committed after a successful transaction. A failed write
    // can then be replayed. The persisted decision timestamp handles actual bans.
    sealed class Slice {
        internal readonly List<KeyValuePair<long,string>> Items=new List<KeyValuePair<long,string>>();
        internal long Head,HeadTime,Oldest=long.MaxValue;
        internal int Count;
        internal bool Clipped,Reset;
        internal bool Advance(Guard g,long id,long stamp){
            if(id<=0)throw new InvalidDataException("Missing event record number");
            if(Count==0){
                // On a log reset the newest record number may have gone backwards.
                if(id<=g.lastSeen && stamp<=g.cursorTime)return false;
                Reset=id<=g.lastSeen;
                Head=id;HeadTime=stamp;
            }
            if(!Reset && id<=g.lastSeen)return false;
            if(Count==BatchLimit){Clipped=true;return false;}
            Count++;return true;
        }
        internal void Add(Guard g,long when,string source,long now){
            if(when<g.started || when<now-Window || when>now+Sec || String.IsNullOrEmpty(source) || source.Length>64)return;
            Oldest=Math.Min(Oldest,when);
            Items.Add(new KeyValuePair<long,string>(when,source));
        }
    }

    Slice ReadRecent(long now) {
        var query=new EventLogQuery(Channel,PathType.LogName,"*["+Condition+" and System[TimeCreated[timediff(@SystemTime) <= 70000]]]");
        query.ReverseDirection=true;
        var slice=new Slice();
        using(var reader=new EventLogReader(query)){
            reader.BatchSize=64;
            while(true)using(EventRecord e=reader.ReadEvent()){
                if(e==null)break;
                long when=e.TimeCreated.GetValueOrDefault().ToUniversalTime().Ticks;
                if(!slice.Advance(this,e.RecordId.GetValueOrDefault(),when))break;
                if(when<started || when<now-Window)continue;
                string addr=Address(e);
                if(addr==null)throw new InvalidDataException("Unrecognized RDP 140 schema");
                slice.Add(this,when,addr,now);
            }
        }
        return slice;
    }

    // Restore only uncommitted failures after loading the authoritative state
    // (other processes can release a ban or edit a policy between two batches).
    void Consume(Slice batch,long now,bool force){
        batchActive=ips.Values.Count(h=>h.Last>0 && h.Until>now);
        pendingSlots=0;
        try{
            // A delayed read must not discard the first strike when the third
            // was logged inside the window. Failure checks each event's own time.
            long from=Math.Max(now-Window,Math.Min(now,batch.Oldest))-Window;
            if(!batch.Reset)foreach(var pair in pending){
                foreach(long t in pair.Value)if(t>=from && t<=now)Failure(pair.Key,t);
            }
            // The reader walks backwards, while policy is evaluated in log order.
            for(int i=batch.Items.Count-1;i>=0;i--){
                var item=batch.Items[i];
                if(item.Key>=now-Window && item.Key<=now)Failure(item.Value,item.Key);
            }
            Reconcile(now,force);
            pending.Clear();
            foreach(var pair in ips)
                if(pair.Value.Times.Count!=0)pending.Add(pair.Key,pair.Value.Times.ToArray());
        }finally{batchActive=-1;}
    }
    void CommitSlice(Slice batch,long now){
        if(batch.Count>0){
            lastSeen=batch.Head;cursorTime=batch.HeadTime;
            latestLag=Math.Max(0,(now-batch.HeadTime)/TimeSpan.TicksPerMillisecond);
        }
        scanned+=batch.Count;lastBatch=batch.Count;biggestBatch=Math.Max(lastBatch,biggestBatch);
        if(batch.Clipped){missedWindows++;full=true;}
        if(full || batch.Count>=256 || readMs+gateMs+applyMs>=3000)pressureUntil=now+30*Sec;
        if(pressureUntil>now+30*Sec)pressureUntil=0;
        underPressure=now<pressureUntil;
    }
    // Keep the most recent inactive escalation records. Never trim an active
    // decision or an in-progress three-strike window.
    void CompactState(long now){
        if(ips.Count<=HistoryLimit)return;
        var old=ips.Where(p=>p.Value.Last==0 && p.Value.Until>0 && p.Value.Times.Count==0 && p.Value.Until<=now).ToList();
        if(old.Count<=HistoryLimit)return;
        foreach(var pair in old.OrderBy(p=>p.Value.Until).ThenBy(p=>p.Key,StringComparer.Ordinal).Take(old.Count-HistoryLimit)){
            ips.Remove(pair.Key);pruned++;changed=true;
        }
    }

    // Collect diagnostic records while holding the existing transaction. One
    // publication per batch avoids rewriting the whole history for every IP.
    readonly List<string> journal=new List<string>();
    readonly Queue<string> recent=new Queue<string>();
    void QueueEntry(string s){
        if(testing)return;
        string stamp=Stamp(Now());
        if(journal.Count<2048)journal.Add(stamp+"\t"+s.Replace('\n',' ').Replace('\r',' '));
        var fields=s.Split('\t');
        if(fields.Length<2 || !new[]{"PERMANENT","UNPIN","BAN","EXPIRE","RELEASE"}.Contains(fields[0]) || Source(fields[1])!=fields[1])return;
        if(recent.Count>=200)recent.Dequeue();
        recent.Enqueue(stamp+"\t"+s);
    }
    void FlushLog(){
        if(testing || journal.Count==0)return;
        try{
            if(File.Exists(LogFile) && new FileInfo(LogFile).Length>4194304){
                string old=LogFile+".1";
                if(File.Exists(old))File.Delete(old);
                File.Move(LogFile,old);
            }
            File.AppendAllText(LogFile,String.Join(Environment.NewLine,journal)+Environment.NewLine);
            if(recent.Count>0){
                string file=Path.Combine(View,"history.tsv");
                var visible=new Queue<string>();
                if(File.Exists(file))foreach(string line in File.ReadLines(file)){
                    if(visible.Count==200)visible.Dequeue();
                    visible.Enqueue(line);
                }
                WriteFile(file,String.Join("\n",visible.Skip(Math.Max(0,visible.Count+recent.Count-200)).Concat(recent)));
            }
        }catch(IOException){}catch(UnauthorizedAccessException){}
        finally{journal.Clear();recent.Clear();}
    }
    void Log(string s){QueueEntry(s);FlushLog();}

    // No packet capture or remote endpoint logging. These are machine-wide
    // cumulative counters, sampled as deltas. A counter reset starts a new baseline.
    sealed class Counters {
        internal long Tick,Accepted,Datagrams,Rx,Tx;
        internal static Counters Snapshot(){
            var ip=IPGlobalProperties.GetIPGlobalProperties();
            var c=new Counters{Tick=Stopwatch.GetTimestamp()};
            if(System.Net.Sockets.Socket.OSSupportsIPv4){
                c.Accepted=ip.GetTcpIPv4Statistics().ConnectionsAccepted;
                c.Datagrams=ip.GetUdpIPv4Statistics().DatagramsReceived;
            }
            if(System.Net.Sockets.Socket.OSSupportsIPv6){
                c.Accepted+=ip.GetTcpIPv6Statistics().ConnectionsAccepted;
                c.Datagrams+=ip.GetUdpIPv6Statistics().DatagramsReceived;
            }
            foreach(var adapter in NetworkInterface.GetAllNetworkInterfaces()){
                if(adapter.OperationalStatus!=OperationalStatus.Up || adapter.NetworkInterfaceType==NetworkInterfaceType.Loopback)continue;
                var s=adapter.GetIPStatistics();
                c.Rx+=s.BytesReceived;c.Tx+=s.BytesSent;
            }
            return c;
        }
        internal string Rates(Counters old){
            if(old==null || Tick<=old.Tick || Accepted<old.Accepted || Datagrams<old.Datagrams || Rx<old.Rx || Tx<old.Tx)return "Network=baseline\r\n";
            double seconds=(Tick-old.Tick)/(double)Stopwatch.Frequency;
            return String.Format(CultureInfo.InvariantCulture,
                "Network=ok\r\nTcpRate={0:F1}\r\nUdpRate={1:F1}\r\nRxMbps={2:F2}\r\nTxMbps={3:F2}\r\nSampleSec={4:F1}\r\n",
                (Accepted-old.Accepted)/seconds,(Datagrams-old.Datagrams)/seconds,
                (Rx-old.Rx)*8e-6/seconds,(Tx-old.Tx)*8e-6/seconds,seconds);
        }
    }
    // Advisory only. Two consecutive large deviations after warm-up.
    // Do not learn a spike into the baseline or ban addresses from global counters.
    sealed class NetworkTrend {
        int samples,high;
        double tcp,udp,rx;
        internal string Observe(Counters prev,Counters current){
            double elapsed=prev==null?0:(current.Tick-prev.Tick)/(double)Stopwatch.Frequency;
            if(elapsed<=0 || elapsed>90 || current.Accepted<prev.Accepted || current.Datagrams<prev.Datagrams ||
                current.Rx<prev.Rx || current.Tx<prev.Tx){
                samples=high=0;return "warmup";
            }
            double a=(current.Accepted-prev.Accepted)/elapsed;
            double d=(current.Datagrams-prev.Datagrams)/elapsed;
            double mbps=(current.Rx-prev.Rx)*8e-6/elapsed;
            bool spike=samples>=4 && (a>=Math.Max(100,4*tcp) || d>=Math.Max(2000,4*udp) || mbps>=Math.Max(50,4*rx));
            if(spike){high=Math.Min(high+1,2);return high==2?"high":"rising";}
            double alpha=samples==0?1:0.2;
            tcp+=alpha*(a-tcp);udp+=alpha*(d-udp);rx+=alpha*(mbps-rx);
            high=0;samples=Math.Min(4,samples+1);
            return samples<4?"warmup":"ok";
        }
    }
    readonly NetworkTrend trend=new NetworkTrend();
    Counters previous;
    string rates="Network=baseline\r\n";
    string Metrics(long now){
        if(lastMetric==0 || now-lastMetric>=10*Sec || now<lastMetric){
            lastMetric=now;
            try{var c=Counters.Snapshot();rates=c.Rates(previous)+"Traffic="+trend.Observe(previous,c)+"\r\n";previous=c;}
            catch{previous=null;rates="Network=unavailable\r\n";}
        }
        return "Pressure="+(underPressure?"on":"off")+"\r\nPending="+pending.Count+
            "\r\nBatch="+lastBatch+"\r\nLargestBatch="+biggestBatch+"\r\nTruncated="+missedWindows+
            "\r\nRejected="+rejected+"\r\nPruned="+pruned+"\r\nReadMs="+readMs+"\r\nLockMs="+gateMs+
            "\r\nApplyMs="+applyMs+"\r\nLagMs="+latestLag+"\r\n"+cpu.Metrics()+rates;
    }
}
