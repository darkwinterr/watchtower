// rsrc.exe <exe> <icon.ico> <manifest.xml | --admin>   (--admin keeps the exe's own manifest and only sets requireAdministrator)
// Replaces the icon and the application manifest of an .exe (what rcedit does), using the Win32 resource API.
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;

static class Rsrc {
    [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr BeginUpdateResource(string file, bool deleteExisting);
    [DllImport("kernel32", SetLastError = true)] static extern bool UpdateResource(IntPtr h, IntPtr type, IntPtr name, ushort lang, byte[] data, uint size);
    [DllImport("kernel32", SetLastError = true)] static extern bool EndUpdateResource(IntPtr h, bool discard);
    [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr LoadLibraryEx(string file, IntPtr f, uint flags);
    [DllImport("kernel32")] static extern bool FreeLibrary(IntPtr h);
    [DllImport("kernel32")] static extern IntPtr FindResource(IntPtr h, IntPtr name, IntPtr type);
    [DllImport("kernel32")] static extern IntPtr LoadResource(IntPtr h, IntPtr r);
    [DllImport("kernel32")] static extern IntPtr LockResource(IntPtr r);
    [DllImport("kernel32")] static extern uint SizeofResource(IntPtr h, IntPtr r);
    static byte[] ReadManifest(string exe) {
        IntPtr h = LoadLibraryEx(exe, IntPtr.Zero, 0x2 | 0x20);
        try {
            IntPtr r = FindResource(h, Id(1), Id(RT_MANIFEST)); if (r == IntPtr.Zero) return null;
            uint n = SizeofResource(h, r); byte[] b = new byte[n]; Marshal.Copy(LockResource(LoadResource(h, r)), b, 0, (int)n); return b;
        } finally { FreeLibrary(h); }
    }
    delegate bool EnumNameProc(IntPtr h, IntPtr type, IntPtr name, IntPtr param);
    delegate bool EnumLangProc(IntPtr h, IntPtr type, IntPtr name, ushort lang, IntPtr param);
    [DllImport("kernel32")] static extern bool EnumResourceNames(IntPtr h, IntPtr type, EnumNameProc cb, IntPtr p);
    [DllImport("kernel32")] static extern bool EnumResourceLanguages(IntPtr h, IntPtr type, IntPtr name, EnumLangProc cb, IntPtr p);

    const int RT_ICON = 3, RT_GROUP_ICON = 14, RT_MANIFEST = 24;
    static IntPtr Id(int i) { return (IntPtr)i; }
    static bool IsInt(IntPtr p) { return ((ulong)p.ToInt64() >> 16) == 0; }

    // (name, lang) of every resource of a type. Only integer names are kept (Electron uses integer ids).
    static List<KeyValuePair<object, ushort>> List(string exe, int type) {
        var res = new List<KeyValuePair<object, ushort>>();
        IntPtr h = LoadLibraryEx(exe, IntPtr.Zero, 0x2 | 0x20); // LOAD_LIBRARY_AS_DATAFILE | AS_IMAGE_RESOURCE
        if (h == IntPtr.Zero) throw new Exception("Cannot open " + exe);
        try {
            EnumResourceNames(h, Id(type), (m, t, n, p) => {
                object name = IsInt(n) ? (object)(int)n.ToInt64() : Marshal.PtrToStringUni(n);
                EnumResourceLanguages(m, t, n, (m2, t2, n2, lang, p2) => { res.Add(new KeyValuePair<object, ushort>(name, lang)); return true; }, IntPtr.Zero);
                return true;
            }, IntPtr.Zero);
        } finally { FreeLibrary(h); }
        return res;
    }

    static void Upd(IntPtr h, int type, object name, ushort lang, byte[] data) {
        bool ok;
        if (name is int) ok = UpdateResource(h, Id(type), Id((int)name), lang, data, data == null ? 0u : (uint)data.Length);
        else { IntPtr s = Marshal.StringToHGlobalUni((string)name); ok = UpdateResource(h, Id(type), s, lang, data, data == null ? 0u : (uint)data.Length); Marshal.FreeHGlobal(s); }
        if (!ok) throw new Exception("UpdateResource failed: " + Marshal.GetLastWin32Error());
    }

    static int Main(string[] a) {
        if (a.Length < 3) { Console.Error.WriteLine("usage: rsrc <exe> <icon.ico> <manifest.xml>"); return 1; }
        string exe = Path.GetFullPath(a[0]);
        byte[] ico = File.ReadAllBytes(a[1]);
        byte[] man;
        if (a[2] == "--admin") {
            byte[] cur = ReadManifest(exe);
            if (cur == null) { Console.Error.WriteLine("The exe has no manifest to edit."); return 1; }
            string x = System.Text.Encoding.UTF8.GetString(cur);
            if (!x.Contains("asInvoker") && !x.Contains("requireAdministrator")) { Console.Error.WriteLine("No requestedExecutionLevel in the manifest."); return 1; }
            man = System.Text.Encoding.UTF8.GetBytes(x.Replace("\"asInvoker\"", "\"requireAdministrator\"").Replace("'asInvoker'", "'requireAdministrator'"));
        } else man = File.ReadAllBytes(a[2]);
        var icons = List(exe, RT_ICON); var groups = List(exe, RT_GROUP_ICON); var mans = List(exe, RT_MANIFEST);
        object groupName = groups.Count > 0 ? groups[0].Key : (object)1;
        ushort groupLang = groups.Count > 0 ? groups[0].Value : (ushort)1033;

        IntPtr h = BeginUpdateResource(exe, false);
        if (h == IntPtr.Zero) { Console.Error.WriteLine("BeginUpdateResource failed: " + Marshal.GetLastWin32Error()); return 2; }
        try {
            foreach (var r in icons) Upd(h, RT_ICON, r.Key, r.Value, null);
            foreach (var r in groups) Upd(h, RT_GROUP_ICON, r.Key, r.Value, null);
            foreach (var r in mans) Upd(h, RT_MANIFEST, r.Key, r.Value, null);

            // .ico: ICONDIR(6) + n*ICONDIRENTRY(16). Group: GRPICONDIR(6) + n*GRPICONDIRENTRY(14).
            int n = BitConverter.ToUInt16(ico, 4);
            var grp = new MemoryStream(); var w = new BinaryWriter(grp);
            w.Write((ushort)0); w.Write((ushort)1); w.Write((ushort)n);
            for (int i = 0; i < n; i++) {
                int e = 6 + 16 * i;
                int size = BitConverter.ToInt32(ico, e + 8), off = BitConverter.ToInt32(ico, e + 12);
                byte[] img = new byte[size]; Buffer.BlockCopy(ico, off, img, 0, size);
                Upd(h, RT_ICON, 1 + i, groupLang, img);
                w.Write(ico, e, 12); w.Write((ushort)(1 + i));
            }
            Upd(h, RT_GROUP_ICON, groupName, groupLang, grp.ToArray());
            Upd(h, RT_MANIFEST, 1, mans.Count > 0 ? mans[0].Value : (ushort)1033, man);
        } catch (Exception ex) { EndUpdateResource(h, true); Console.Error.WriteLine(ex.Message); return 3; }
        if (!EndUpdateResource(h, false)) { Console.Error.WriteLine("EndUpdateResource failed: " + Marshal.GetLastWin32Error()); return 4; }
        Console.WriteLine("Updated icon (" + BitConverter.ToUInt16(ico, 4) + " images) and manifest of " + exe);
        return 0;
    }
}
