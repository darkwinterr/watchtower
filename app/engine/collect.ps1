# Watchtower collector. Read-only: it gathers facts about this PC and prints them as JSON.
# Lines starting with "##P " are progress messages; the final line starting with "##J " is the result.
param([switch]$Deep, [switch]$NoFiles)
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

function P($m) { [Console]::Out.WriteLine("##P $m"); [Console]::Out.Flush() }
function T($d) { if ($d) { try { ([datetime]$d).ToString('s') } catch { "$d" } } else { $null } }
function Exp($s) { if ($s) { [Environment]::ExpandEnvironmentVariables("$s".Trim()) } else { $null } }

Add-Type -TypeDefinition @'
using System; using System.IO; using System.Collections.Generic;
public static class WTFs {
  static bool IsLink(string d) { try { return (File.GetAttributes(d) & FileAttributes.ReparsePoint) != 0; } catch { return true; } }
  public static long DirSize(string p) {
    long t = 0; if (!Directory.Exists(p)) return 0;
    var st = new Stack<string>(); st.Push(p);
    while (st.Count > 0) {
      var d = st.Pop();
      try { foreach (var f in Directory.EnumerateFiles(d)) { try { t += new FileInfo(f).Length; } catch {} } } catch {}
      try { foreach (var s in Directory.EnumerateDirectories(d)) { if (!IsLink(s)) st.Push(s); } } catch {}
    }
    return t;
  }
  public static List<string> Hunt(string root, int maxDepth, string extCsv, DateTime since, int max) {
    var res = new List<string>();
    var exts = new HashSet<string>(extCsv.Split(','), StringComparer.OrdinalIgnoreCase);
    if (!Directory.Exists(root)) return res;
    var st = new Stack<KeyValuePair<string,int>>(); st.Push(new KeyValuePair<string,int>(root, 0));
    while (st.Count > 0 && res.Count < max) {
      var cur = st.Pop();
      try {
        foreach (var f in Directory.EnumerateFiles(cur.Key)) {
          var e = Path.GetExtension(f);
          if (e.Length > 1 && exts.Contains(e.Substring(1))) {
            try { var fi = new FileInfo(f); if (fi.CreationTime >= since || fi.LastWriteTime >= since) res.Add(f); } catch {}
          }
          if (res.Count >= max) break;
        }
      } catch {}
      if (cur.Value < maxDepth) {
        try { foreach (var s in Directory.EnumerateDirectories(cur.Key)) { if (!IsLink(s)) st.Push(new KeyValuePair<string,int>(s, cur.Value + 1)); } } catch {}
      }
    }
    return res;
  }
}
'@

# ---------------------------------------------------------------- file facts (cached)
$fi = @{}
function Info($path) {
    if (-not $path) { return }
    $path = "$path"
    $k = $path.ToLower()
    if ($fi.ContainsKey($k)) { return }
    if (-not [IO.File]::Exists($path)) { $fi[$k] = [ordered]@{ exists = $false }; return }
    $isPe = $path -match '\.(exe|dll|sys|scr|com|pif|cpl|ocx|drv|efi|msi|node|pyd)$'
    if ($isPe) { $s = Get-AuthenticodeSignature -LiteralPath $path } else { $s = [pscustomobject]@{ Status = 'Script'; SignerCertificate = $null; IsOSBinary = $false } }
    $signer = ''
    if ($s.SignerCertificate) { $signer = ($s.SignerCertificate.Subject -replace '^CN="?([^",]+)"?.*$', '$1') }
    $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)
    $f = New-Object IO.FileInfo $path
    $fi[$k] = [ordered]@{
        exists = $true; status = "$($s.Status)"; signer = $signer; os = [bool]$s.IsOSBinary
        company = $v.CompanyName; desc = $v.FileDescription; orig = $v.OriginalFilename; product = $v.ProductName; version = $v.FileVersion
        size = $f.Length; created = (T $f.CreationTime); modified = (T $f.LastWriteTime)
        hidden = (($f.Attributes -band [IO.FileAttributes]::Hidden) -ne 0)
    }
}

function ExeOf($cmd) {
    if (-not $cmd) { return $null }
    $c = Exp $cmd
    $e = $null
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -gt 1) { $e = $c.Substring(1, $end - 1) }
    } else {
        $m = [regex]::Match($c, '^(.+?\.(exe|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|scr|dll|lnk|pif|cpl))(\s|,|$)', 'IgnoreCase')
        if ($m.Success) { $e = $m.Groups[1].Value } else { $e = ($c -split '\s+')[0] }
    }
    if ($e -match '^\\\?\?\\') { $e = $e.Substring(4) }
    if ($e -match '^\\SystemRoot\\') { $e = $e -replace '^\\SystemRoot', $env:windir }
    if ($e -match '^(?i)system32\\') { $e = Join-Path $env:windir $e }
    if ($e -and -not [IO.Path]::IsPathRooted($e)) {
        $w = (Get-Command $e -CommandType Application | Select-Object -First 1).Source
        if ($w) { $e = $w }
    }
    return $e
}
function TargetOf($cmd, $exe) {
    if (-not $cmd -or -not $exe) { return $null }
    $b = [IO.Path]::GetFileName($exe).ToLower()
    $c = Exp $cmd
    if ($b -in 'rundll32.exe', 'regsvr32.exe') {
        $m = [regex]::Match($c, '([a-zA-Z]:\\[^",]+?\.(dll|ocx|cpl|tmp|dat|bin))', 'IgnoreCase'); if ($m.Success) { return $m.Groups[1].Value }
    }
    if ($b -in 'wscript.exe', 'cscript.exe', 'powershell.exe', 'pwsh.exe', 'mshta.exe', 'cmd.exe', 'conhost.exe', 'python.exe', 'pythonw.exe', 'node.exe', 'java.exe', 'javaw.exe') {
        $m = [regex]::Match($c, '([a-zA-Z]:\\[^"]+?\.(vbs|vbe|js|jse|wsf|ps1|bat|cmd|hta|py|pyw|jar))', 'IgnoreCase'); if ($m.Success) { return $m.Groups[1].Value }
    }
    return $null
}
function DllPath($name) {
    if (-not $name) { return $null }
    $n = Exp $name
    if ([IO.Path]::IsPathRooted($n)) { return $n }
    if ($n -notmatch '\.') { $n = "$n.dll" }
    return (Join-Path "$env:windir\System32" $n)
}

$out = [ordered]@{}
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$out.isAdmin = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$out.user = $id.Name
$out.computer = $env:COMPUTERNAME
$out.windir = $env:windir
$out.deep = [bool]$Deep
$started = Get-Date

# ================================================================ processes
P 'Sampling CPU usage'
$cores = [Environment]::ProcessorCount
$cpu0 = @{}
foreach ($p in Get-Process) { try { $cpu0[[int]$p.Id] = $p.TotalProcessorTime.TotalMilliseconds } catch {} }
$sw = [Diagnostics.Stopwatch]::StartNew()
Start-Sleep -Milliseconds 2000
$gp = @{}; $cpuPct = @{}
$elapsed = $sw.Elapsed.TotalMilliseconds
foreach ($p in Get-Process) {
    $gp[[int]$p.Id] = $p
    if ($cpu0.ContainsKey([int]$p.Id)) { try { $cpuPct[[int]$p.Id] = [math]::Round(100 * ($p.TotalProcessorTime.TotalMilliseconds - $cpu0[[int]$p.Id]) / ($elapsed * $cores), 1) } catch {} }
}

P 'Inspecting running processes'
$owners = @{}
try { foreach ($q in Get-Process -IncludeUserName -ErrorAction Stop) { $owners[[int]$q.Id] = "$($q.UserName)" } } catch {}
$procs = New-Object System.Collections.ArrayList
foreach ($p in Get-CimInstance Win32_Process) {
    $g = $gp[[int]$p.ProcessId]
    $hasWin = $false; $title = ''; $prio = ''
    if ($g) { $hasWin = ($g.MainWindowHandle -ne [IntPtr]::Zero); $title = $g.MainWindowTitle; try { $prio = "$($g.PriorityClass)" } catch {} }
    $owner = "$($owners[[int]$p.ProcessId])"
    [void]$procs.Add([ordered]@{
        pid = [int]$p.ProcessId; ppid = [int]$p.ParentProcessId; name = $p.Name
        path = ($p.ExecutablePath -replace '^\\\\\?\\(?!UNC\\)|^\\\?\?\\', ''); cmd = $p.CommandLine; started = (T $p.CreationDate)
        window = $hasWin; title = $title; session = [int]$p.SessionId; owner = $owner
        memMB = [math]::Round($p.WorkingSetSize / 1MB, 1); privMB = [math]::Round($p.PrivatePageCount / 1MB, 1)
        cpu = $cpuPct[[int]$p.ProcessId]; threads = [int]$p.ThreadCount; handles = [int]$p.HandleCount
        ioMB = [math]::Round(($p.ReadTransferCount + $p.WriteTransferCount) / 1MB); priority = $prio
    })
    Info ($p.ExecutablePath -replace '^\\\\\?\\(?!UNC\\)|^\\\?\?\\', '')
}
$out.processes = $procs

P 'Mapping network connections'
$out.connections = @(Get-NetTCPConnection | Where-Object { "$($_.State)" -in 'Established', 'Listen' } | ForEach-Object {
    [ordered]@{ local = "$($_.LocalAddress)"; lport = [int]$_.LocalPort; remote = "$($_.RemoteAddress)"; rport = [int]$_.RemotePort; state = "$($_.State)"; pid = [int]$_.OwningProcess }
})
$out.udp = @(Get-NetUDPEndpoint | Where-Object { $_.LocalAddress -in '0.0.0.0', '::' } | ForEach-Object { [ordered]@{ lport = [int]$_.LocalPort; pid = [int]$_.OwningProcess } })
$out.dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | ForEach-Object { [ordered]@{ iface = $_.InterfaceAlias; servers = @($_.ServerAddresses) } })

# ================================================================ autoruns
P 'Checking startup entries and Run keys'
$auto = New-Object System.Collections.ArrayList
function AddAuto($kind, $location, $name, $cmd, $enabled, $extra) {
    $exe = ExeOf $cmd
    $target = TargetOf $cmd $exe
    Info $exe; Info $target
    $o = [ordered]@{ kind = $kind; location = $location; name = $name; command = "$cmd"; exe = $exe; target = $target; enabled = $enabled }
    if ($extra) { foreach ($k in $extra.Keys) { $o[$k] = $extra[$k] } }
    [void]$auto.Add($o)
}
$approved = @{}
foreach ($ak in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run',
                'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run',
                'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32',
                'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder',
                'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder') {
    $a = Get-ItemProperty -LiteralPath $ak
    if ($a) { foreach ($pr in $a.PSObject.Properties) { if ($pr.Name -notlike 'PS*' -and $pr.Value -is [byte[]]) { $approved[$pr.Name] = (($pr.Value[0] -band 1) -eq 0) } } }
}
$runKeys = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
           'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
           'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
           'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
           'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunServices', 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows'
foreach ($k in $runKeys) {
    $item = Get-ItemProperty -LiteralPath $k
    if (-not $item) { continue }
    foreach ($pr in $item.PSObject.Properties) {
        if ($pr.Name -like 'PS*') { continue }
        if ($k -like '*Windows NT\CurrentVersion\Windows') { if ($pr.Name -notin 'Load', 'Run') { continue }; if (-not "$($pr.Value)".Trim()) { continue } }
        $en = $true; if ($approved.ContainsKey($pr.Name)) { $en = $approved[$pr.Name] }
        AddAuto 'Run key' ($k -replace '^HKCU:', 'HKEY_CURRENT_USER' -replace '^HKLM:', 'HKEY_LOCAL_MACHINE') $pr.Name "$($pr.Value)" $en @{ regValue = $pr.Name }
    }
}
$shell = New-Object -ComObject WScript.Shell
foreach ($f in @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))) {
    foreach ($file in @(Get-ChildItem -LiteralPath $f -File -Force)) {
        if ($file.Name -eq 'desktop.ini') { continue }
        $cmd = "`"$($file.FullName)`""
        if ($file.Extension -eq '.lnk') { $l = $shell.CreateShortcut($file.FullName); $cmd = ("`"$($l.TargetPath)`" $($l.Arguments)").Trim() }
        $en = $true; if ($approved.ContainsKey($file.Name)) { $en = $approved[$file.Name] }
        AddAuto 'Startup folder' $f $file.Name $cmd $en @{ file = $file.FullName }
    }
}

P 'Checking scheduled tasks'
foreach ($t in @(Get-ScheduledTask)) {
    $trig = @($t.Triggers | ForEach-Object { ($_.CimClass.CimClassName -replace '^MSFT_Task', '' -replace 'Trigger$', '') }) -join ', '
    foreach ($a in @($t.Actions)) {
        if ($a.Execute) {
            # Some tasks (Google's updater, for one) already store the program path in quotes: don't quote it twice.
            AddAuto 'Scheduled task' $t.TaskPath $t.TaskName ("`"$("$($a.Execute)".Trim().Trim('"'))`" $($a.Arguments)").Trim() ("$($t.State)" -ne 'Disabled') @{
                taskPath = $t.TaskPath; author = "$($t.Author)"; hiddenTask = [bool]$t.Settings.Hidden; runAs = "$($t.Principal.UserId)"
                runLevel = "$($t.Principal.RunLevel)"; triggers = $trig; registered = "$($t.Date)" }
        }
    }
}

P 'Checking services and their DLLs'
foreach ($s in @(Get-CimInstance Win32_Service)) {
    if ($s.StartMode -eq 'Disabled') { continue }
    if ($s.StartMode -eq 'Manual' -and $s.State -ne 'Running') { continue }
    $dll = $null
    if ($s.PathName -match 'svchost') {
        $dll = Exp ((Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)\Parameters").ServiceDll)
        if (-not $dll) { $dll = Exp ((Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)").ServiceDll) }
        Info $dll
    }
    AddAuto 'Service' "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\$($s.Name)" $s.Name "$($s.PathName)" $true @{
        display = $s.DisplayName; startMode = "$($s.StartMode)"; state = "$($s.State)"; account = "$($s.StartName)"; svcPid = [int]$s.ProcessId; serviceDll = $dll; description = "$($s.Description)" }
}

P 'Checking kernel drivers'
foreach ($d in @(Get-CimInstance Win32_SystemDriver | Where-Object State -eq 'Running')) {
    AddAuto 'Driver' "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\$($d.Name)" $d.Name "$($d.PathName)" $true @{ display = $d.DisplayName; startMode = "$($d.StartMode)" }
}

# ================================================================ hijack points (where RATs hide)
P 'Checking hijack points (Winlogon, IFEO, LSA, AppInit)'
$hj = New-Object System.Collections.ArrayList
function AddHj($kind, $location, $name, $value, $file, $extra) {
    Info $file
    $o = [ordered]@{ kind = $kind; location = $location; name = $name; value = "$value"; file = $file }
    if ($extra) { foreach ($k in $extra.Keys) { $o[$k] = $extra[$k] } }
    [void]$hj.Add($o)
}
foreach ($hive in 'HKLM:', 'HKCU:') {
    $wl = Get-ItemProperty -LiteralPath "$hive\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    foreach ($n in 'Shell', 'Userinit', 'Taskman', 'AppSetup', 'GinaDLL') {
        $v = $wl.$n
        if ($null -ne $v -and "$v".Trim()) { AddHj 'Winlogon' ("$hive\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -replace '^HKLM:', 'HKEY_LOCAL_MACHINE' -replace '^HKCU:', 'HKEY_CURRENT_USER') $n $v (ExeOf ($v -split ',')[0]) @{ hive = $hive } }
    }
}
foreach ($base in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
    foreach ($k in @(Get-ChildItem -LiteralPath $base)) {
        $v = Get-ItemProperty -LiteralPath $k.PSPath
        if ($v.Debugger) { AddHj 'IFEO debugger' ($k.Name) $k.PSChildName $v.Debugger (ExeOf $v.Debugger) $null }
        if ($v.VerifierDlls) { AddHj 'IFEO verifier DLL' ($k.Name) $k.PSChildName $v.VerifierDlls (DllPath $v.VerifierDlls) $null }
    }
}
foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit')) {
    $v = Get-ItemProperty -LiteralPath $k.PSPath
    if ($v.MonitorProcess) { AddHj 'Silent process exit' ($k.Name) $k.PSChildName $v.MonitorProcess (ExeOf $v.MonitorProcess) $null }
}
foreach ($base in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
    $v = Get-ItemProperty -LiteralPath $base
    if ("$($v.AppInit_DLLs)".Trim()) {
        foreach ($d in ("$($v.AppInit_DLLs)" -split '[,\s]+' | Where-Object { $_ })) { AddHj 'AppInit DLL' ($base -replace '^HKLM:', 'HKEY_LOCAL_MACHINE') 'AppInit_DLLs' $v.AppInit_DLLs (DllPath $d) @{ loadEnabled = [int]$v.LoadAppInit_DLLs } }
    }
}
$ac = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'
if ($ac) { foreach ($pr in $ac.PSObject.Properties) { if ($pr.Name -notlike 'PS*') { AddHj 'AppCert DLL' 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' $pr.Name $pr.Value (DllPath $pr.Value) $null } } }
$lsa = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
foreach ($n in 'Authentication Packages', 'Security Packages', 'Notification Packages') {
    foreach ($pkg in @($lsa.$n)) { if ("$pkg".Trim() -and $pkg -ne '""') { AddHj 'LSA package' 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa' $n $pkg (DllPath $pkg) $null } }
}
$lsaOs = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig'
foreach ($pkg in @($lsaOs.'Security Packages')) { if ("$pkg".Trim() -and $pkg -ne '""') { AddHj 'LSA package' 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig' 'Security Packages' $pkg (DllPath $pkg) $null } }
$out.lsaProtection = [int]$lsa.RunAsPPL
foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors')) {
    $v = Get-ItemProperty -LiteralPath $k.PSPath
    if ($v.Driver) { AddHj 'Print monitor' ($k.Name) $k.PSChildName $v.Driver (DllPath $v.Driver) $null }
}
$ns = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NetSh'
if ($ns) { foreach ($pr in $ns.PSObject.Properties) { if ($pr.Name -notlike 'PS*') { AddHj 'Netsh helper' 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\NetSh' $pr.Name $pr.Value (DllPath $pr.Value) $null } } }

P 'Checking accessibility-tool backdoors'
foreach ($n in 'sethc.exe', 'utilman.exe', 'osk.exe', 'Magnify.exe', 'Narrator.exe', 'DisplaySwitch.exe', 'AtBroker.exe') {
    AddHj 'Accessibility binary' "$env:windir\System32" $n "$env:windir\System32\$n" "$env:windir\System32\$n" $null
}

P 'Checking WMI event subscriptions (fileless persistence)'
$wmi = [ordered]@{ filters = @(); consumers = @(); bindings = @() }
$wmi.filters = @(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter | ForEach-Object { [ordered]@{ name = $_.Name; query = $_.Query; ns = $_.EventNamespace } })
$wmi.consumers = @(Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer | ForEach-Object {
    [ordered]@{ cls = $_.CimClass.CimClassName; name = $_.Name; command = "$($_.CommandLineTemplate)"; exe = "$($_.ExecutablePath)"; script = ("$($_.ScriptText)" + '').Substring(0, [math]::Min(1500, ("$($_.ScriptText)").Length)); scriptFile = "$($_.ScriptFileName)" }
})
$wmi.bindings = @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding | ForEach-Object { [ordered]@{ filter = "$($_.Filter.Name)"; consumer = "$($_.Consumer.Name)" } })
$out.wmi = $wmi

P 'Checking COM object hijacks'
$hkcuClsid = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Classes\CLSID')
$hklmClsid = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Classes\CLSID')
if ($hkcuClsid) {
    foreach ($guid in $hkcuClsid.GetSubKeyNames()) {
        foreach ($srv in 'InprocServer32', 'LocalServer32') {
            $sk = $hkcuClsid.OpenSubKey("$guid\$srv")
            if (-not $sk) { continue }
            $v = "$($sk.GetValue(''))"; $sk.Close()
            if (-not $v.Trim()) { continue }
            $file = ExeOf $v
            $overrides = $false; if ($hklmClsid) { $o = $hklmClsid.OpenSubKey($guid); if ($o) { $overrides = $true; $o.Close() } }
            AddHj 'COM object (per-user)' "HKEY_CURRENT_USER\Software\Classes\CLSID\$guid\$srv" $guid $v $file @{ overridesSystem = $overrides }
        }
    }
}

P 'Checking PowerShell profiles and BITS jobs'
$profiles = @("$env:windir\System32\WindowsPowerShell\v1.0\profile.ps1", "$env:windir\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1",
    "$([Environment]::GetFolderPath('MyDocuments'))\WindowsPowerShell\profile.ps1", "$([Environment]::GetFolderPath('MyDocuments'))\WindowsPowerShell\Microsoft.PowerShell_profile.ps1",
    "$([Environment]::GetFolderPath('MyDocuments'))\PowerShell\profile.ps1", "$([Environment]::GetFolderPath('MyDocuments'))\PowerShell\Microsoft.PowerShell_profile.ps1")
$out.psProfiles = @(foreach ($pp in $profiles) { if (Test-Path -LiteralPath $pp) { $c = Get-Content -LiteralPath $pp -Raw; [ordered]@{ path = $pp; content = ("$c").Substring(0, [math]::Min(3000, ("$c").Length)) } } })
$out.bits = @(Get-BitsTransfer -AllUsers | ForEach-Object { [ordered]@{ name = $_.DisplayName; state = "$($_.JobState)"; owner = "$($_.OwnerAccount)"; files = @($_.FileList | Select-Object -First 5 | ForEach-Object { [ordered]@{ remote = $_.RemoteName; local = $_.LocalName } }) } })

P 'Checking Microsoft Defender settings and exclusions'
$mp = Get-MpComputerStatus
if ($mp) {
    $out.defender = [ordered]@{
        av = [bool]$mp.AntivirusEnabled; realtime = [bool]$mp.RealTimeProtectionEnabled; tamper = [bool]$mp.IsTamperProtected
        behavior = [bool]$mp.BehaviorMonitorEnabled; ioav = [bool]$mp.IOAVProtectionEnabled; nis = [bool]$mp.NISEnabled; onAccess = [bool]$mp.OnAccessProtectionEnabled
        sigUpdated = (T $mp.AntivirusSignatureLastUpdated); sigAgeDays = $mp.AntivirusSignatureAge; sigVersion = "$($mp.AntivirusSignatureVersion)"
        engine = "$($mp.AMEngineVersion)"; product = "$($mp.AMProductVersion)"; mode = "$($mp.AMRunningMode)"
        quickScan = (T $mp.QuickScanEndTime); fullScan = (T $mp.FullScanEndTime)
    }
}
$pref = Get-MpPreference
if ($pref) {
    $out.defenderPrefs = [ordered]@{
        exclPath = @($pref.ExclusionPath | Where-Object { $_ }); exclProcess = @($pref.ExclusionProcess | Where-Object { $_ })
        exclExt = @($pref.ExclusionExtension | Where-Object { $_ }); exclIp = @($pref.ExclusionIpAddress | Where-Object { $_ })
        cloud = [int]$pref.MAPSReporting; sampleSubmit = [int]$pref.SubmitSamplesConsent; pua = [int]$pref.PUAProtection
        controlledFolders = [int]$pref.EnableControlledFolderAccess; netProtection = [int]$pref.EnableNetworkProtection
    }
}
$pol = @()
foreach ($pk in 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet') {
    $v = Get-ItemProperty -LiteralPath $pk
    if ($v) { foreach ($pr in $v.PSObject.Properties) { if ($pr.Name -notlike 'PS*') { $pol += [ordered]@{ key = ($pk -replace '^HKLM:', 'HKEY_LOCAL_MACHINE'); name = $pr.Name; value = "$($pr.Value)" } } } }
}
$out.defenderPolicies = $pol
$tn = @{}
foreach ($th in @(Get-MpThreat)) {
    $tn["$($th.ThreatID)"] = [ordered]@{ name = $th.ThreatName; severity = [int]$th.SeverityID; category = [int]$th.CategoryID; active = [bool]$th.IsActive; executed = [bool]$th.DidThreatExecute }
}
$out.threats = @(Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 100 | ForEach-Object {
    $t = $tn["$($_.ThreatID)"]
    [ordered]@{
        id = "$($_.ThreatID)"; name = $t.name; severity = $t.severity; category = $t.category; active = $t.active; executed = $t.executed
        time = (T $_.InitialDetectionTime); changed = (T $_.LastThreatStatusChangeTime); status = [int]$_.ThreatStatusID
        process = "$($_.ProcessName)"; user = "$($_.DomainUser)"; resources = @($_.Resources); success = [bool]$_.ActionSuccess
    }
})
$out.avProducts = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | ForEach-Object {
    [ordered]@{ name = $_.displayName; enabled = ((($_.productState -shr 12) -band 0xF) -eq 1); upToDate = ((($_.productState -shr 4) -band 0xF) -eq 0); exe = Exp $_.pathToSignedReportingExe }
})
$out.firewall = @(Get-NetFirewallProfile | ForEach-Object { [ordered]@{ name = "$($_.Name)"; enabled = [bool]$_.Enabled; inbound = "$($_.DefaultInboundAction)" } })
$uacKey = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$out.uac = [ordered]@{ enabled = ($uacKey.EnableLUA -ne 0); consent = $(if ($null -ne $uacKey.ConsentPromptBehaviorAdmin) { [int]$uacKey.ConsentPromptBehaviorAdmin } else { 5 }); secureDesktop = ($uacKey.PromptOnSecureDesktop -ne 0) }
# Windows Update: newest Windows update installed (KB updates only: not Defender definitions, drivers or Store apps), pause and policy.
$wuLast = $null
try {
    $wuS = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $wuN = $wuS.GetTotalHistoryCount()
    if ($wuN -gt 0) { $wuOk = @($wuS.QueryHistory(0, [math]::Min($wuN, 200)) | Where-Object { $_.Operation -eq 1 -and $_.ResultCode -in 2, 3 -and $_.Title -match 'KB\d' -and $_.Title -notmatch 'Defender|Security Intelligence|Malicious Software' } | Sort-Object Date -Descending)
        if ($wuOk) { $wuLast = $wuOk[0].Date } }
} catch {}
$hf = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($hf -and (-not $wuLast -or $hf.InstalledOn -gt $wuLast)) { $wuLast = $hf.InstalledOn }
$wuUx = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
$wuAu = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
$out.winUpdate = [ordered]@{ last = (T $wuLast); pausedUntil = "$($wuUx.PauseUpdatesExpiryTime)"; service = "$((Get-Service wuauserv).StartType)"; noAuto = ($wuAu.NoAutoUpdate -eq 1) }
# Backups: File History (it rewrites its catalog after every backup, so that file's date is the last backup)
# and OneDrive folder backup (Desktop, Documents or Pictures moved into OneDrive, which keeps a copy in the cloud).
$fhDir = Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\FileHistory\Configuration'
$fhCfg = Get-ChildItem -LiteralPath $fhDir -Filter 'Config*.xml' -ErrorAction SilentlyContinue | Select-Object -First 1
$fhCat = Get-ChildItem -LiteralPath $fhDir -Filter 'Catalog*.edb' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$fhTarget = ''
if ($fhCfg) { $fx = Get-Content -LiteralPath $fhCfg.FullName -Raw -ErrorAction SilentlyContinue; if ($fx -match '<TargetName>([^<]+)</TargetName>') { $fhTarget = $matches[1] } elseif ($fx -match '<TargetUrl>([^<]+)</TargetUrl>') { $fhTarget = $matches[1] } }
$usf = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -ErrorAction SilentlyContinue
$odFolders = @(foreach ($k in @(@('Desktop', 'Desktop'), @('Personal', 'Documents'), @('My Pictures', 'Pictures'))) { if ("$($usf.($k[0]))" -match 'OneDrive') { $k[1] } })
$out.backup = [ordered]@{ fileHistory = [bool]$fhCfg; fhLast = $(if ($fhCat) { T $fhCat.LastWriteTime } else { '' }); fhTarget = $fhTarget; oneDrive = @($odFolders) }

# Wi-Fi: which security the network you're on uses, and how strong the signal is. The akm/cipher codes are the same in every
# language; the English labels are only a fallback for older Windows builds that don't print them.
$wl = @(netsh wlan show interfaces 2>$null)
$wv = @{}; foreach ($l in $wl) { if ($l -match '^\s{4}([^:]+?)\s*:\s(.*)$') { $k = $matches[1].Trim(); if (-not $wv.ContainsKey($k)) { $wv[$k] = $matches[2].Trim() } } }
$akmLine = ($wl | Where-Object { $_ -match 'akm\s*=' } | Select-Object -First 1)
$ssidLine = ($wl | Where-Object { $_ -match '^\s{4}SSID\s' } | Select-Object -First 1)
$sigLine = ($wl | Where-Object { $_ -match ':\s*\d{1,3}%\s*$' } | Select-Object -First 1)
$out.wifi = [ordered]@{
    connected = [bool]($akmLine -or $ssidLine) -and ("$($wv['State'])" -notmatch 'disconnected')
    ssid = $(if ($ssidLine -match ':\s(.*)$') { $matches[1].Trim() } else { '' })
    akm = $(if ($akmLine -match 'akm\s*=\s*([0-9a-f:-]+)') { $matches[1] } else { '' })
    cipherCode = $(if ($akmLine -match 'cipher\s*=\s*([0-9a-f:-]+)') { $matches[1] } else { '' })
    auth = "$($wv['Authentication'])"; cipher = "$($wv['Cipher'])"
    signal = $(if ($sigLine -match '(\d{1,3})%') { [int]$matches[1] } else { $null })
}

# Startup speed: Windows times every full start itself (Diagnostics-Performance log, needs admin). Event 100 is the start
# time; 101-110 name the apps, services, drivers and devices that made a start slower than usual.
$bootEv = @(try { Get-WinEvent -LogName 'Microsoft-Windows-Diagnostics-Performance/Operational' -MaxEvents 600 -ErrorAction SilentlyContinue } catch { })
$boots = @(); $slow = @{}
foreach ($e in $bootEv) {
    if ($e.Id -lt 100 -or $e.Id -gt 110) { continue }
    $d = @{}; try { foreach ($x in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$x.Name] = "$($x.'#text')" } } catch { continue }
    if ($e.Id -eq 100) {
        if ($boots.Count -lt 10) { $boots += [ordered]@{ at = (T $e.TimeCreated); ms = [int]$d['BootTime']; mainMs = [int]$d['MainPathBootTime']; postMs = [int]$d['BootPostBootTime'] } }
    } elseif ($e.TimeCreated -gt (Get-Date).AddDays(-60)) {
        $name = $(if ($d['FriendlyName']) { $d['FriendlyName'] } else { $d['Name'] }); if (-not $name) { continue }
        $kind = switch ($e.Id) { 101 { 'app' } 102 { 'driver' } 103 { 'service' } 109 { 'device' } default { 'other' } }
        $deg = [int]$d['DegradationTime']; $key = "$kind|$name"
        if (-not $slow.ContainsKey($key)) { $slow[$key] = [ordered]@{ kind = $kind; name = $name; file = "$($d['Name'])"; ms = 0; times = 0 } }
        $slow[$key].times++; if ($deg -gt $slow[$key].ms) { $slow[$key].ms = $deg }
    }
}
$out.bootPerf = [ordered]@{ readable = ($bootEv.Count -gt 0); boots = @($boots); slow = @($slow.Values | Sort-Object { -$_.ms } | Select-Object -First 15)
    fastStartup = ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -ErrorAction SilentlyContinue).HiberbootEnabled -eq 1) }

P 'Checking firewall holes and remote access'
$apps = @{}
foreach ($af in @(Get-NetFirewallApplicationFilter)) { if ($af.Program -and $af.Program -notin 'Any', 'System') { $apps[$af.InstanceID] = $af.Program } }
$out.fwRules = @(Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow | Where-Object { $apps.ContainsKey($_.Name) } | ForEach-Object {
    $prog = Exp $apps[$_.Name]; Info $prog
    [ordered]@{ name = $_.DisplayName; id = $_.Name; program = $prog; profile = "$($_.Profile)"; group = "$($_.Group)" }
})
$ts = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$ra = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance'
$svc = @{}; foreach ($n in 'TermService', 'RemoteRegistry', 'WinRM', 'sshd', 'TlntSvr') { $s = Get-Service -Name $n; if ($s) { $svc[$n] = "$($s.Status)" } }
$out.remote = [ordered]@{ rdp = ($ts.fDenyTSConnections -eq 0); assistance = ($ra.fAllowToGetHelp -eq 1); services = $svc }
$out.users = @(Get-LocalUser | ForEach-Object { [ordered]@{ name = $_.Name; enabled = [bool]$_.Enabled; lastLogon = (T $_.LastLogon); pwdSet = (T $_.PasswordLastSet); desc = $_.Description; sid = "$($_.SID)" } })
$admins = @()
try { $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { "$($_.Name)" }) } catch {
    $admins = @((net localgroup Administrators) | Select-Object -Skip 6 | Where-Object { $_ -and $_ -notmatch 'command completed' })
}
$out.admins = $admins

P 'Checking trusted root certificates'
$out.certs = @()
foreach ($store in @(@{ loc = 'CurrentUser'; reg = 'HKCU:\Software\Microsoft\SystemCertificates\Root\Certificates' }, @{ loc = 'LocalMachine'; reg = 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates' })) {
    foreach ($k in @(Get-ChildItem -LiteralPath $store.reg)) {
        $c = Get-Item -LiteralPath "Cert:\$($store.loc)\Root\$($k.PSChildName)"
        if ($c) { $out.certs += [ordered]@{ store = $store.loc; thumb = $c.Thumbprint; subject = $c.Subject; issuer = $c.Issuer; from = (T $c.NotBefore); to = (T $c.NotAfter) } }
    }
}

P 'Checking browser policies and network settings'
$out.browserPolicies = @()
foreach ($bp in @(@{ b = 'Chrome'; k = 'HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist' }, @{ b = 'Chrome'; k = 'HKCU:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist' },
                  @{ b = 'Edge'; k = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist' }, @{ b = 'Edge'; k = 'HKCU:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist' },
                  @{ b = 'Brave'; k = 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist' })) {
    $v = Get-ItemProperty -LiteralPath $bp.k
    if ($v) { foreach ($pr in $v.PSObject.Properties) { if ($pr.Name -notlike 'PS*') { $out.browserPolicies += [ordered]@{ browser = $bp.b; key = ($bp.k -replace '^HKLM:', 'HKEY_LOCAL_MACHINE' -replace '^HKCU:', 'HKEY_CURRENT_USER'); value = "$($pr.Value)" } } } }
}
$out.hosts = @(Get-Content "$env:windir\System32\drivers\etc\hosts" | Where-Object { $_ -match '^\s*[^#\s]' } | ForEach-Object { [string]$_ })
$is = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$out.proxy = [ordered]@{ enabled = [bool]$is.ProxyEnable; server = "$($is.ProxyServer)"; autoconfig = "$($is.AutoConfigURL)" }

# ================================================================ deep: DLLs + dropped files
$out.modules = @()
$out.files = @()
if ($Deep) {
    P 'Scanning DLLs loaded into every process'
    $wd = $env:windir.ToLower()
    $pf = @("$env:ProgramFiles".ToLower(), "${env:ProgramFiles(x86)}".ToLower(), "$env:ProgramW6432".ToLower()) | Where-Object { $_ }
    $mods = @{}
    foreach ($p in $gp.Values) {
        $mlist = $null
        try { $mlist = $p.Modules } catch { continue }
        foreach ($m in @($mlist)) {
            $fn = "$($m.FileName)"; if (-not $fn) { continue }
            $l = $fn.ToLower()
            if ($l.StartsWith($wd + '\') -and -not $l.StartsWith($wd + '\temp\')) { continue }
            $inPf = $false; foreach ($x in $pf) { if ($l.StartsWith($x + '\')) { $inPf = $true; break } }
            if ($inPf) { continue }
            if ($l.EndsWith('.exe')) { continue }
            if (-not $mods.ContainsKey($l)) { $mods[$l] = [ordered]@{ path = $fn; procs = New-Object System.Collections.ArrayList } }
            if ($mods[$l].procs.Count -lt 12) { [void]$mods[$l].procs.Add([ordered]@{ pid = $p.Id; name = "$($p.ProcessName).exe" }) }
        }
    }
    $out.moduleCount = $mods.Count
    $out.modules = @($mods.Values)
    foreach ($m in $out.modules) { Info $m.path }

    if (-not $NoFiles) {
        P 'Hunting for recently dropped programs and scripts'
        $risky = 'exe,dll,scr,com,pif,cpl,bat,cmd,vbs,vbe,js,jse,wsf,hta,ps1,jar,msi,lnk'
        $since30 = (Get-Date).AddDays(-30); $since90 = (Get-Date).AddDays(-90)
        $dl = (New-Object -ComObject Shell.Application).NameSpace('shell:Downloads').Self.Path
        $hunts = @(
            @{ root = $env:TEMP; depth = 2; since = $since30; tag = 'Temp folder'; max = 150 }
            @{ root = "$env:windir\Temp"; depth = 1; since = $since30; tag = 'Windows Temp'; max = 80 }
            @{ root = $env:APPDATA; depth = 0; since = $since90; tag = 'AppData\Roaming (top level)'; max = 50 }
            @{ root = $env:LOCALAPPDATA; depth = 0; since = $since90; tag = 'AppData\Local (top level)'; max = 50 }
            @{ root = $env:PUBLIC; depth = 3; since = $since90; tag = 'Public folder'; max = 50 }
            @{ root = $env:ProgramData; depth = 0; since = $since90; tag = 'ProgramData (top level)'; max = 50 }
            @{ root = $env:USERPROFILE; depth = 0; since = $since90; tag = 'User folder (top level)'; max = 30 }
            @{ root = $dl; depth = 1; since = $since30; tag = 'Downloads'; max = 120 }
            @{ root = [Environment]::GetFolderPath('Desktop'); depth = 1; since = $since90; tag = 'Desktop'; max = 60 }
            @{ root = "$env:SystemDrive\`$Recycle.Bin"; depth = 2; since = $since90; tag = 'Recycle Bin'; max = 40 }
        )
        $seen = @{}
        $files = New-Object System.Collections.ArrayList
        foreach ($h in $hunts) {
            if (-not $h.root) { continue }
            foreach ($f in [WTFs]::Hunt($h.root, $h.depth, $risky, $h.since, $h.max)) {
                $k = $f.ToLower(); if ($seen.ContainsKey($k)) { continue }; $seen[$k] = 1
                Info $f
                $zone = $null
                $z = Get-Content -LiteralPath $f -Stream Zone.Identifier -ErrorAction SilentlyContinue
                if ($z) { $zone = [ordered]@{ zone = (($z | Where-Object { $_ -like 'ZoneId=*' }) -replace 'ZoneId=', ''); host = (($z | Where-Object { $_ -like 'HostUrl=*' }) -replace 'HostUrl=', ''); referrer = (($z | Where-Object { $_ -like 'ReferrerUrl=*' }) -replace 'ReferrerUrl=', '') } }
                [void]$files.Add([ordered]@{ path = $f; where = $h.tag; zone = $zone })
            }
        }
        foreach ($root in @($dl, [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('MyDocuments'))) {
            foreach ($f in [WTFs]::Hunt($root, 2, 'exe,scr,com,pif,bat,cmd,vbs,js,hta,lnk', (Get-Date).AddYears(-5), 400)) {
                if ([IO.Path]::GetFileName($f) -match '\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34]|mov|zip|rar|7z)\.(exe|scr|com|pif|bat|cmd|vbs|js|hta|lnk)$') {
                    $k = $f.ToLower(); if ($seen.ContainsKey($k)) { continue }; $seen[$k] = 1
                    Info $f; [void]$files.Add([ordered]@{ path = $f; where = 'Double extension'; zone = $null })
                }
            }
        }
        $out.files = $files
    }
}

# ================================================================ privacy
P 'Reading camera, microphone and location history'
$priv = New-Object System.Collections.ArrayList
foreach ($hive in 'HKCU:', 'HKLM:') {
    foreach ($cap in 'webcam', 'microphone', 'location') {
        $base = "$hive\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$cap"
        foreach ($sub in @(Get-ChildItem -LiteralPath $base)) {
            $items = @($sub)
            if ($sub.PSChildName -eq 'NonPackaged') { $items = @(Get-ChildItem -LiteralPath $sub.PSPath) }
            foreach ($i in $items) {
                $v = Get-ItemProperty -LiteralPath $i.PSPath
                if ($null -eq $v.LastUsedTimeStart) { continue }
                $start = $null; $stop = $null
                if ($v.LastUsedTimeStart -gt 0) { $start = [DateTime]::FromFileTime($v.LastUsedTimeStart).ToString('s') }
                if ($v.LastUsedTimeStop -gt 0) { $stop = [DateTime]::FromFileTime($v.LastUsedTimeStop).ToString('s') }
                [void]$priv.Add([ordered]@{ cap = $cap; app = ($i.PSChildName -replace '#', '\'); start = $start; stop = $stop; active = ($v.LastUsedTimeStart -gt 0 -and $v.LastUsedTimeStop -eq 0); allowed = "$($v.Value)" })
            }
        }
    }
}
$out.privacy = $priv

# ================================================================ performance / system
P 'Measuring system performance'
$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$perfPct = (Get-Counter '\Processor Information(_Total)\% Processor Performance' -MaxSamples 1).CounterSamples[0].CookedValue
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$out.system = [ordered]@{
    manufacturer = $cs.Manufacturer; model = $cs.Model; osName = $os.Caption; displayVersion = $cv.DisplayVersion; build = "$($os.Version).$($cv.UBR)"
    installDate = (T $os.InstallDate); boot = (T $os.LastBootUpTime)
    cpu = "$($cpu.Name)".Trim(); cores = [int]$cpu.NumberOfCores; threads = [int]$cpu.NumberOfLogicalProcessors
    clock = [int]$cpu.CurrentClockSpeed; maxClock = [int]$cpu.MaxClockSpeed; perfPct = [math]::Round($perfPct)
    ramTotalMB = [math]::Round($cs.TotalPhysicalMemory / 1MB); ramFreeMB = [math]::Round($os.FreePhysicalMemory / 1KB)
    commitTotalMB = [math]::Round($os.TotalVirtualMemorySize / 1KB); commitFreeMB = [math]::Round($os.FreeVirtualMemory / 1KB)
    services = @(Get-Service | Where-Object Status -eq 'Running').Count
    secureBoot = $(try { [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $null })
    gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object { [ordered]@{ name = $_.Name; driver = $_.DriverVersion; driverDate = (T $_.DriverDate); res = "$($_.CurrentHorizontalResolution)x$($_.CurrentVerticalResolution)"; hz = [int]$_.CurrentRefreshRate } })
}
$mods2 = @(Get-CimInstance Win32_PhysicalMemory)
$out.system.ramSticks = $mods2.Count
$out.system.ramSpeed = ($mods2 | Measure-Object ConfiguredClockSpeed -Maximum).Maximum
$bl = Get-BitLockerVolume -MountPoint $env:SystemDrive
$out.system.bitlocker = if ($bl) { "$($bl.ProtectionStatus)" } else { $null }

$sysDisk = (Get-Partition -DriveLetter $env:SystemDrive[0]).DiskNumber
$out.disks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { [ordered]@{ drive = $_.DeviceID; label = $_.VolumeName; sizeGB = [math]::Round($_.Size / 1GB, 1); freeGB = [math]::Round($_.FreeSpace / 1GB, 1); fs = $_.FileSystem } })
$out.physical = @(Get-PhysicalDisk | ForEach-Object {
    $rel = $null; $r = $_ | Get-StorageReliabilityCounter
    if ($r) { $rel = [ordered]@{ temp = $r.Temperature; tempMax = $r.TemperatureMax; wear = $r.Wear; powerOnHours = $r.PowerOnHours; readErrors = $r.ReadErrorsUncorrected } }
    [ordered]@{ name = $_.FriendlyName; media = "$($_.MediaType)"; bus = "$($_.BusType)"; health = "$($_.HealthStatus)"; sizeGB = [math]::Round($_.Size / 1GB); system = ("$($_.DeviceId)" -eq "$sysDisk"); rel = $rel }
})
$scheme = (powercfg /getactivescheme) -join ' '
$overlay = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes').ActiveOverlayAcPowerScheme
$bat = Get-CimInstance Win32_Battery | Select-Object -First 1
$out.power = [ordered]@{ plan = $(if ($scheme -match '\(([^)]+)\)') { $matches[1] } else { $scheme }); overlay = "$overlay"; battery = [bool]$bat; onAC = (-not $bat) -or ($bat.BatteryStatus -ne 1); charge = $bat.EstimatedChargeRemaining }
# Battery health: how much charge it holds now compared with new. WMI first; Windows' own battery report if WMI doesn't say.
if ($bat) {
    $design = 0; $full = 0; $cycles = 0
    try { $design = [long](Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData -ErrorAction Stop | Select-Object -First 1).DesignedCapacity } catch {}
    try { $full = [long](Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity -ErrorAction Stop | Select-Object -First 1).FullChargedCapacity } catch {}
    try { $cycles = [int](Get-CimInstance -Namespace root\wmi -ClassName BatteryCycleCount -ErrorAction Stop | Select-Object -First 1).CycleCount } catch {}
    if (-not ($design -gt 0 -and $full -gt 0)) {
        $x = Join-Path $env:TEMP ('wt-battery-' + $PID + '.xml')
        powercfg /batteryreport /xml /output $x 2>$null | Out-Null
        if (Test-Path -LiteralPath $x) {
            try { [xml]$r = Get-Content -LiteralPath $x -Raw; $b = @($r.BatteryReport.Batteries.Battery)[0]; $design = [long]$b.DesignCapacity; $full = [long]$b.FullChargeCapacity; if ([int]$b.CycleCount -gt 0) { $cycles = [int]$b.CycleCount } } catch {}
            Remove-Item -LiteralPath $x -Force -ErrorAction SilentlyContinue
        }
    }
    if ($design -gt 0 -and $full -gt 0) { $out.power.health = [math]::Min(100, [math]::Round($full * 100 / $design)) }
    if ($cycles -gt 0) { $out.power.cycles = $cycles }
}
$la = $env:LOCALAPPDATA
$junkDefs = @(
    @{ name = 'Your temp files'; path = $env:TEMP; cleanable = $true }
    @{ name = 'Windows temp files'; path = "$env:windir\Temp"; cleanable = $true }
    @{ name = 'Windows Update downloads'; path = "$env:windir\SoftwareDistribution\Download" }
    @{ name = 'Recycle Bin'; path = "$env:SystemDrive\`$Recycle.Bin" }
    @{ name = 'Crash dumps'; path = "$la\CrashDumps"; cleanable = $true }
    @{ name = 'Windows error reports'; path = "$env:ProgramData\Microsoft\Windows\WER"; cleanable = $true }
    @{ name = 'Chrome cache'; path = "$la\Google\Chrome\User Data\Default\Cache" }
    @{ name = 'Edge cache'; path = "$la\Microsoft\Edge\User Data\Default\Cache" }
    @{ name = 'Discord cache'; path = "$env:APPDATA\discord\Cache" }
    @{ name = 'DirectX shader cache'; path = "$la\D3DSCache" }
    @{ name = 'NVIDIA shader cache'; path = "$la\NVIDIA\DXCache" }
)
$out.junk = @(foreach ($j in $junkDefs) { $mb = [math]::Round([WTFs]::DirSize($j.path) / 1MB); if ($mb -gt 0) { [ordered]@{ name = $j.name; path = $j.path; mb = $mb; cleanable = [bool]$j.cleanable } } })
$out.pendingReboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
$gm = Get-ItemProperty 'HKCU:\Software\Microsoft\GameBar'
$out.tweaks = [ordered]@{ gameMode = ($gm.AutoGameModeEnabled -ne 0); hags = ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers').HwSchMode -eq 2) }

P 'Listing installed programs'
$installed = New-Object System.Collections.ArrayList
foreach ($k in 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*') {
    foreach ($a in @(Get-ItemProperty $k)) {
        if (-not $a.DisplayName -or $a.SystemComponent -eq 1 -or $a.ParentKeyName) { continue }
        $sz = $null; if ($a.EstimatedSize) { $sz = [math]::Round($a.EstimatedSize / 1024) }
        [void]$installed.Add([ordered]@{ name = $a.DisplayName; publisher = $a.Publisher; version = "$($a.DisplayVersion)"; installed = "$($a.InstallDate)"; sizeMB = $sz; location = $a.InstallLocation; uninstall = "$($a.UninstallString)"; scope = $(if ($k -like 'HKCU*') { 'Just you' } else { 'All users' }) })
    }
}
$out.installed = $installed

P 'Finishing up'
$out.autoruns = $auto
$out.hijacks = $hj
$out.files_info = $fi
$out.collectSeconds = [math]::Round(((Get-Date) - $started).TotalSeconds, 1)
[Console]::Out.WriteLine('##J ' + ($out | ConvertTo-Json -Depth 6 -Compress))
