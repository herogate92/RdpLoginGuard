using System;
using System.Collections.Generic;
using System.Runtime.InteropServices.ComTypes;
using System.Runtime.InteropServices;

// Windows Firewall API, NetFw.h. Only INetFwRules uses vtable binding;
// keep its first five entries in native order. PreserveSig avoids throwing
// for every empty slot in the bounded rule namespace.
[ComImport, Guid("9C4C6277-5027-441E-AFAE-CA1F542DA009"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
internal interface IGuardRules {
    int Count { get; }
    void Add([MarshalAs(UnmanagedType.Interface)] IGuardRule rule);
    void Remove([MarshalAs(UnmanagedType.BStr)] string name);
    [PreserveSig] int Item([MarshalAs(UnmanagedType.BStr)] string name,
                           [MarshalAs(UnmanagedType.Interface)] out IGuardRule rule);
    [return:MarshalAs(UnmanagedType.IUnknown)] object NewEnum();
}

[ComImport, Guid("AF230D27-BABA-4E42-ACED-F524F22CFCE2"), InterfaceType(ComInterfaceType.InterfaceIsIDispatch)]
internal interface IGuardRule {
    [DispId(1)] string Name { get; set; }
    [DispId(2)] string Description { get; set; }
    [DispId(5)] int Protocol { get; set; }
    [DispId(6)] string LocalPorts { get; set; }
    [DispId(9)] string RemoteAddresses { get; set; }
    [DispId(11)] int Direction { get; set; }
    [DispId(14)] bool Enabled { get; set; }
    [DispId(15)] string Grouping { get; set; }
    [DispId(16)] int Profiles { get; set; }
    [DispId(18)] int Action { get; set; }
}

[ComImport, Guid("98325047-C671-4174-8D81-DEFCD3F03186"), InterfaceType(ComInterfaceType.InterfaceIsIDispatch)]
internal interface IGuardPolicy {
    [DispId(1)] int CurrentProfileTypes { get; }
    [DispId(2)] bool this[int profile] { get; }
    [DispId(7)] IGuardRules Rules { get; }
}

internal static class Firewall {
    internal const int Missing=unchecked((int)0x80070002);
    internal static IGuardPolicy Open(){
        return (IGuardPolicy)Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2",true));
    }
    internal static IGuardRule NewRule(){
        return (IGuardRule)Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule",true));
    }
    internal static IGuardRule Find(IGuardRules rules,string name){
        IGuardRule rule;
        int hr=rules.Item(name,out rule);
        if(hr==Missing)return null;
        if(hr<0)Marshal.ThrowExceptionForHR(hr,new IntPtr(-1));
        if(rule==null)throw new InvalidOperationException("Windows returned an empty rule");
        return rule;
    }
    // Enumerate once. On a populated host hundreds of unsuccessful
    // INetFwRules.Item calls are much slower than one batched enumeration.
    // Look up live rules again before applying any change.
    internal static HashSet<string> ListNames(IGuardRules rules){
        var names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        object cursor=null;
        var batch=new object[64];
        var fetched=Marshal.AllocCoTaskMem(sizeof(int));
        try{
            cursor=rules.NewEnum();
            var enumerator=(IEnumVARIANT)cursor;
            int total=0;
            for(;;){
                int hr=enumerator.Next(batch.Length,batch,fetched);
                if(hr<0)Marshal.ThrowExceptionForHR(hr,new IntPtr(-1));
                int count=Marshal.ReadInt32(fetched);
                if(count<0 || count>batch.Length || (count==0 && hr==0))return null;
                total+=count;
                for(int j=0;j<count;j++){
                    var name=((IGuardRule)batch[j]).Name;
                    if(name!=null && name.StartsWith(FeedRules.Prefix,StringComparison.OrdinalIgnoreCase)
                       && !names.Add(name))throw new InvalidOperationException("Duplicate list rule name");
                    Free(batch[j]);batch[j]=null;
                }
                if(hr!=0)break;
            }
            // On a changing collection use a complete slot audit instead.
            return total==rules.Count?names:null;
        }catch(COMException){return null;}
         catch(InvalidCastException){return null;}
        finally{
            Marshal.FreeCoTaskMem(fetched);
            foreach(var item in batch)Free(item);
            Free(cursor);
        }
    }
    internal static void Free(object value){
        if(value!=null && Marshal.IsComObject(value))Marshal.ReleaseComObject(value);
    }
}
