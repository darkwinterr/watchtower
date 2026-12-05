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
  // Total size of one folder, with its own time limit. Hard links (WinSxS) count each time, as in File Explorer.
  public static long[] Size(string path, int seconds) {
    sw = Stopwatch.StartNew(); limitMs = seconds * 1000L; bool was = Partial; Partial = false; long c = 0;
    long b = Directory.Exists(path) ? Walk(new DirectoryInfo(path), 1, 0, null, ref c) : 0;
    long cut = Partial ? 1 : 0; Partial = was; return new long[] { b, cut };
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
# What makes up "Windows, programs and system files": everything on the drive outside this user's folder.
$system = @()
function Add-Part($id, $bytes, $partial, $path) {
    if ($bytes -le 0) { return }
    $x = $script:system | Where-Object { $_.id -eq $id }
    if ($x) { $x.bytes += $bytes; $x.partial = $x.partial -or $partial } else { $script:system += [ordered]@{ id = $id; path = $path; bytes = [long]$bytes; partial = [bool]$partial } }
}
$parts = @(@('windows', $env:windir, 30), @('programs', $env:ProgramFiles, 20), @('programs', ${env:ProgramFiles(x86)}, 15), @('programdata', $env:ProgramData, 10), @('winold', "$sys\Windows.old", 10))
foreach ($p in $parts) { if ($p[1] -and (Test-Path -LiteralPath $p[1])) { $r = [WTSpace]::Size($p[1], $p[2]); Add-Part $p[0] $r[0] ($r[1] -eq 1) $p[1] } }
# Get-Item can't open these while Windows uses them, but listing the drive's root shows their size.
foreach ($f in (Get-ChildItem -LiteralPath "$sys\" -Force -File -ErrorAction SilentlyContinue)) {
    switch ($f.Name) { 'pagefile.sys' { Add-Part 'pagefile' $f.Length $false $null } 'swapfile.sys' { Add-Part 'pagefile' $f.Length $false $null } 'hiberfil.sys' { Add-Part 'hiberfil' $f.Length $false $null } }
}
$res = [ordered]@{
    root = Conv $top
    files = @([WTSpace]::Big | ForEach-Object { [ordered]@{ path = $_.Key; bytes = $_.Value } })
    recycle = $recycle; partial = [WTSpace]::Partial
    system = @($system)
    drive = [ordered]@{ name = $sys; size = [long]$ld.Size; free = [long]$ld.FreeSpace }
}
'##S ' + ($res | ConvertTo-Json -Depth 8 -Compress)
