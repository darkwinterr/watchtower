# Watchtower: what's using space in a folder (the user's home). Read-only.
# Prints one line starting with "##S " holding JSON: folder sizes two levels deep, the biggest files, and the Recycle Bin size.
# Online-only OneDrive files (and other cloud placeholders) take no disk space, so they are not counted.
param([string]$Root = $env:USERPROFILE, [int]$Seconds = 60)
$ErrorActionPreference = 'SilentlyContinue'
Add-Type -TypeDefinition @'
using System; using System.IO; using System.Collections.Generic; using System.Diagnostics;
public class WTSpace {
  public class Node { public string name; public string path; public long bytes; public long cloud; public List<Node> kids; }
  const FileAttributes CLOUD = (FileAttributes)0x1000 | (FileAttributes)0x40000 | (FileAttributes)0x400000; // Offline, RecallOnOpen, RecallOnDataAccess
  public static List<KeyValuePair<string, long>> Big = new List<KeyValuePair<string, long>>();
  public static bool Partial = false;
  static Stopwatch sw; static long limitMs;
  static void AddBig(string p, long b) {
    if (b < 200L * 1024 * 1024) return;
    Big.Add(new KeyValuePair<string, long>(p, b));
    if (Big.Count > 40) { Big.Sort((a, c) => c.Value.CompareTo(a.Value)); Big.RemoveRange(25, Big.Count - 25); }
  }
  // Size of a folder; records child folders while depth < keepDepth.
  static long Walk(DirectoryInfo d, int depth, int keepDepth, Node into, ref long cloud) {
    long total = 0;
    IEnumerable<FileSystemInfo> items;
    try { items = d.EnumerateFileSystemInfos(); } catch { return 0; }
    try {
      foreach (var it in items) {
        if (sw.ElapsedMilliseconds > limitMs) { Partial = true; break; }
        var a = it.Attributes;
        if ((a & FileAttributes.ReparsePoint) != 0 && (a & FileAttributes.Directory) != 0) continue;   // junctions and links
        if ((a & FileAttributes.Directory) != 0) {
          long c = 0;
          if (depth < keepDepth) {
            var n = new Node { name = it.Name, path = it.FullName, kids = depth + 1 < keepDepth ? new List<Node>() : null };
            n.bytes = Walk((DirectoryInfo)it, depth + 1, keepDepth, n, ref c); n.cloud = c;
            into.kids.Add(n); total += n.bytes;
          } else total += Walk((DirectoryInfo)it, depth + 1, keepDepth, null, ref c);
          cloud += c;
        } else {
          long len = 0; try { len = ((FileInfo)it).Length; } catch {}
          if ((a & CLOUD) != 0) { cloud += len; continue; }
          total += len; AddBig(it.FullName, len);
        }
      }
    } catch { }
    return total;
  }
  public static Node Run(string root, int seconds) {
    sw = Stopwatch.StartNew(); limitMs = seconds * 1000L;
    var top = new Node { name = Path.GetFileName(root), path = root, kids = new List<Node>() };
    long c = 0; top.bytes = Walk(new DirectoryInfo(root), 0, 3, top, ref c); top.cloud = c;
    Big.Sort((a, b) => b.Value.CompareTo(a.Value)); if (Big.Count > 25) Big.RemoveRange(25, Big.Count - 25);
    return top;
  }
}
'@
$top = [WTSpace]::Run($Root, $Seconds)
function Conv($n) {
    $o = [ordered]@{ name = $n.name; path = $n.path; bytes = $n.bytes; cloud = $n.cloud }
    if ($n.kids) { $o.kids = @($n.kids | Sort-Object bytes -Descending | Select-Object -First 12 | ForEach-Object { Conv $_ }) }
    $o
}
$recycle = 0
try { foreach ($i in (New-Object -ComObject Shell.Application).NameSpace(10).Items()) { $recycle += [long]$i.ExtendedProperty('Size') } } catch {}
$sys = $env:SystemDrive; $ld = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$sys'"
$res = [ordered]@{
    root = Conv $top
    files = @([WTSpace]::Big | ForEach-Object { [ordered]@{ path = $_.Key; bytes = $_.Value } })
    recycle = $recycle; partial = [WTSpace]::Partial
    drive = [ordered]@{ name = $sys; size = [long]$ld.Size; free = [long]$ld.FreeSpace }
}
'##S ' + ($res | ConvertTo-Json -Depth 8 -Compress)
