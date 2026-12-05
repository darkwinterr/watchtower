# Watchtower - live performance sampler. Prints one JSON line per sample until killed.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$cores = [Environment]::ProcessorCount
$totalMB = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1MB)
$counters = @(
    '\Processor(_Total)\% Processor Time'
    '\Memory\Available MBytes'
    '\PhysicalDisk(_Total)\% Disk Time'
    '\PhysicalDisk(_Total)\Disk Bytes/sec'
    '\Network Interface(*)\Bytes Total/sec'
    '\GPU Engine(*engtype_3D)\Utilization Percentage'
)
while ($true) {
    $s = (Get-Counter -Counter $counters -SampleInterval 1 -MaxSamples 1).CounterSamples
    $cpu = 0; $avail = 0; $disk = 0; $diskBps = 0; $net = 0; $gpu = 0; $gpuPid = @{}
    foreach ($x in $s) {
        $p = $x.Path
        if ($p -like '*\processor(_total)\% processor time') { $cpu = $x.CookedValue }
        elseif ($p -like '*\memory\available mbytes') { $avail = $x.CookedValue }
        elseif ($p -like '*\physicaldisk(_total)\% disk time') { $disk = [math]::Min(100, $x.CookedValue) }
        elseif ($p -like '*\physicaldisk(_total)\disk bytes/sec') { $diskBps = $x.CookedValue }
        elseif ($p -like '*\network interface(*') { $net += $x.CookedValue }
        elseif ($p -like '*gpu engine*') {
            if ($x.InstanceName -match 'pid_(\d+)_') { $gpuPid[$matches[1]] = [double]$gpuPid[$matches[1]] + $x.CookedValue }
        }
    }
    foreach ($v in $gpuPid.Values) { $gpu += $v }
    $procs = foreach ($q in Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -Property Name, IDProcess, PercentProcessorTime, WorkingSetPrivate, IODataBytesPersec) {
        if ($q.IDProcess -eq 0 -or $q.Name -eq '_Total') { continue }
        $g = [double]$gpuPid["$($q.IDProcess)"]
        [ordered]@{ p = [int]$q.IDProcess; n = ($q.Name -replace '#\d+$', ''); c = [math]::Round($q.PercentProcessorTime / $cores, 1); m = [math]::Round($q.WorkingSetPrivate / 1MB, 1); io = [math]::Round($q.IODataBytesPersec / 1KB); g = [math]::Round($g, 1) }
    }
    $o = [ordered]@{
        t = [DateTimeOffset]::Now.ToUnixTimeMilliseconds(); cpu = [math]::Round($cpu, 1); ramUsedMB = [math]::Round($totalMB - $avail); ramTotalMB = $totalMB
        disk = [math]::Round($disk, 1); diskMBs = [math]::Round($diskBps / 1MB, 1); netKBs = [math]::Round($net / 1KB); gpu = [math]::Round([math]::Min(100, $gpu), 1)
        procs = @($procs)
    }
    try { [Console]::Out.WriteLine(($o | ConvertTo-Json -Depth 3 -Compress)); [Console]::Out.Flush() } catch { exit }
}
