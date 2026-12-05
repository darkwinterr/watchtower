# Watchtower actions. Every change is small, specific and, where Windows allows it, reversible.
# Called by engine.js as:  actions.ps1 -Action <name> -Arg <base64 UTF-8 JSON>
# Prints one line "##R {json}" with { ok, msg, ... }.
param([Parameter(Mandatory)][string]$Action, [string]$Arg = '')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$a = $null
if ($Arg) { $a = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Arg)) | ConvertFrom-Json }

function Done($ok, $msg, $extra) {
    $o = [ordered]@{ ok = [bool]$ok; msg = "$msg" }
    if ($extra) { foreach ($k in $extra.Keys) { $o[$k] = $extra[$k] } }
    [Console]::Out.WriteLine('##R ' + ($o | ConvertTo-Json -Depth 6 -Compress)); [Console]::Out.Flush()
    exit 0
}
function T($d) { if ($d) { try { ([datetime]$d).ToString('s') } catch { "$d" } } }
# "HKEY_CURRENT_USER\..." -> "Registry::HKEY_CURRENT_USER\..." so every hive works with the *-Item cmdlets.
function RegPath($k) { 'Registry::' + ($k -replace '^HKLM:\\?', 'HKEY_LOCAL_MACHINE\' -replace '^HKCU:\\?', 'HKEY_CURRENT_USER\') }

try {
    switch ($Action) {

        # ---------------------------------------------------------------- autoruns
        'runkey-read' {
            $p = RegPath $a.key
            $k = Get-Item -LiteralPath $p
            $kind = $k.GetValueKind($a.name).ToString()
            $data = $k.GetValue($a.name, $null, 'DoNotExpandEnvironmentNames')
            Done $true 'read' @{ kind = $kind; data = "$data" }
        }
        'runkey-delete' {
            Remove-ItemProperty -LiteralPath (RegPath $a.key) -Name $a.name
            Done $true "Removed the Run value $($a.name)."
        }
        'runkey-restore' {
            $p = RegPath $a.key
            if (-not (Test-Path -LiteralPath $p)) { New-Item -Path $p -Force | Out-Null }
            New-ItemProperty -LiteralPath $p -Name $a.name -Value $a.data -PropertyType $a.kind -Force | Out-Null
            Done $true "Put back the Run value $($a.name)."
        }
        'task-disable' {
            $t = Get-ScheduledTask -TaskPath $a.taskPath -TaskName $a.name
            $t | Disable-ScheduledTask | Out-Null
            Done $true "Disabled the scheduled task $($a.name)."
        }
        'task-enable' {
            Get-ScheduledTask -TaskPath $a.taskPath -TaskName $a.name | Enable-ScheduledTask | Out-Null
            Done $true "Re-enabled the scheduled task $($a.name)."
        }
        'service-disable' {
            $svc = Get-CimInstance Win32_Service -Filter ("Name='{0}'" -f ($a.name -replace "'", "''"))
            if (-not $svc) { throw "Service $($a.name) was not found." }
            $prev = $svc.StartMode
            Set-Service -Name $a.name -StartupType Disabled
            try { Stop-Service -Name $a.name -Force -NoWait } catch {}
            Done $true "Stopped and disabled the service $($a.name)." @{ prevStart = "$prev" }
        }
        'service-restore' {
            $mode = switch -Regex ("$($a.prevStart)") { '^Auto' { 'Automatic' } '^Manual' { 'Manual' } default { 'Manual' } }
            Set-Service -Name $a.name -StartupType $mode
            Done $true "Set the service $($a.name) back to $mode."
        }

        # ---------------------------------------------------------------- hijacks
        'hijack-reset' {
            $p = RegPath $a.location
            switch ($a.kind) {
                'IFEO debugger' { Remove-ItemProperty -LiteralPath $p -Name 'Debugger'; $m = "Removed the debugger redirect on $($a.name)." }
                'IFEO verifier DLL' {
                    Remove-ItemProperty -LiteralPath $p -Name 'VerifierDlls'
                    try { Remove-ItemProperty -LiteralPath $p -Name 'GlobalFlag' } catch {}
                    $m = "Removed the verifier DLL injected into $($a.name)."
                }
                'Silent process exit' { Remove-Item -LiteralPath $p -Recurse; $m = "Removed the silent-exit monitor for $($a.name)." }
                'Winlogon' {
                    $def = @{ Shell = 'explorer.exe'; Userinit = 'C:\Windows\system32\userinit.exe,' }
                    if ($def.ContainsKey($a.name) -and $a.location -match 'HKEY_LOCAL_MACHINE') { Set-ItemProperty -LiteralPath $p -Name $a.name -Value $def[$a.name]; $m = "Reset Winlogon $($a.name) to the Windows default." }
                    else { Remove-ItemProperty -LiteralPath $p -Name $a.name; $m = "Removed the per-user Winlogon $($a.name) override." }
                }
                'AppInit DLL' {
                    Set-ItemProperty -LiteralPath $p -Name 'AppInit_DLLs' -Value ''
                    Set-ItemProperty -LiteralPath $p -Name 'LoadAppInit_DLLs' -Value 0 -Type DWord
                    $m = 'Cleared AppInit_DLLs and turned AppInit loading off.'
                }
                default { throw "Watchtower can't reset '$($a.kind)' automatically." }
            }
            Done $true $m
        }
        'wmi-remove' {
            $ns = 'root\subscription'
            $cons = @(Get-CimInstance -Namespace $ns -ClassName $a.cls | Where-Object { $_.Name -eq $a.consumer })
            if (-not $cons.Count) { throw 'The WMI consumer is already gone.' }
            $removed = 0
            foreach ($b in @(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding)) {
                if ("$($b.Consumer)" -match [regex]::Escape($a.consumer)) {
                    $fname = $b.Filter.Name
                    Remove-CimInstance -InputObject $b; $removed++
                    if ($fname) { Get-CimInstance -Namespace $ns -ClassName __EventFilter | Where-Object { $_.Name -eq $fname } | Remove-CimInstance }
                }
            }
            $cons | Remove-CimInstance
            Done $true "Removed WMI consumer '$($a.consumer)' and $removed binding(s)."
        }

        # ---------------------------------------------------------------- network / accounts
        'fw-disable' { Disable-NetFirewallRule -Name $a.id; Done $true "Turned off firewall rule '$($a.name)'." }
        'fw-enable' { Enable-NetFirewallRule -Name $a.id; Done $true "Turned firewall rule '$($a.name)' back on." }
        'account-disable' { Disable-LocalUser -Name $a.name; Done $true "Disabled the account $($a.name). It can be turned back on in Computer Management or from Quarantine." }
        'account-enable' { Enable-LocalUser -Name $a.name; Done $true "Re-enabled the account $($a.name)." }

        # ---------------------------------------------------------------- Defender
        'excl-remove' {
            switch ($a.type) {
                'Path' { Remove-MpPreference -ExclusionPath $a.value }
                'Process' { Remove-MpPreference -ExclusionProcess $a.value }
                'Extension' { Remove-MpPreference -ExclusionExtension $a.value }
                default { throw 'Unknown exclusion type.' }
            }
            Done $true "Defender will scan $($a.value) again."
        }
        'threats-remove' { Remove-MpThreat; Done $true 'Asked Defender to remove all active threats.' }
        'sig-update' {
            Update-MpSignature
            $s = Get-MpComputerStatus
            Done $true "Definitions updated to $($s.AntivirusSignatureVersion)."
        }
        'mp-scan' {
            switch ($a.type) {
                'quick' { Start-MpScan -ScanType QuickScan; Done $true 'Quick scan finished.' }
                'full' { Start-MpScan -ScanType FullScan; Done $true 'Full scan finished.' }
                'offline' { Start-MpWDOScan; Done $true 'The PC will restart and run the offline scan.' }
                default { throw 'Unknown scan type.' }
            }
        }
        'mp-status' {
            $s = Get-MpComputerStatus
            $t = @(Get-MpThreatDetection | Where-Object { $_.ThreatStatusID -notin 3, 4, 6, 106 } | ForEach-Object { $_.ThreatID })
            Done $true 'status' @{ active = $t.Count; quick = (T $s.QuickScanEndTime); full = (T $s.FullScanEndTime); sig = "$($s.AntivirusSignatureVersion)" }
        }

        # ---------------------------------------------------------------- processes
        'pids-for-path' {
            $ids = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath -ieq $a.path } | ForEach-Object { [int]$_.ProcessId })
            Done $true 'pids' @{ pids = $ids }
        }

        default { throw "Unknown action $Action" }
    }
} catch {
    Done $false ($_.Exception.Message -replace '\s+', ' ').Trim()
}
