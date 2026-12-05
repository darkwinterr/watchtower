# Builds dist\Watchtower (portable app folder) and dist\Watchtower-Setup.exe.
# Needs: the Electron 45 zip in %LOCALAPPDATA%\electron\Cache (or build\electron already extracted) and the built-in .NET 4 csc.exe.
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$build = Join-Path $root 'build'
$dist = Join-Path $root 'dist'
$app = Join-Path $dist 'Watchtower'
$csc = "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
New-Item -ItemType Directory -Force $build, $dist | Out-Null

# 1. Electron runtime
$el = Join-Path $build 'electron'
if (-not (Test-Path "$el\electron.exe")) {
    $npmDist = Join-Path $root 'node_modules\electron\dist'
    $cache = "$env:LOCALAPPDATA\electron\Cache"
    $zip = if (Test-Path $cache) { Get-ChildItem $cache -Recurse -Filter 'electron-v45.*-win32-x64.zip' | Sort-Object Name -Descending | Select-Object -First 1 }
    if (-not $zip -and -not (Test-Path "$npmDist\electron.exe") -and (Test-Path (Join-Path $root 'node_modules\electron\install.js'))) {
        Push-Location (Join-Path $root 'node_modules\electron'); node install.js; Pop-Location   # npm may have skipped the download script
    }
    if ($zip) { Expand-Archive -Force $zip.FullName $el }
    elseif (Test-Path "$npmDist\electron.exe") { Copy-Item -Recurse $npmDist $el }
    else { throw 'Electron 45 not found. Run "npm install" first.' }
}
Write-Host "Electron $(Get-Content "$el\version")"

# 2. App folder: renamed electron.exe, app in resources\app, no default_app.asar
if (Test-Path $app) { Remove-Item -Recurse -Force $app }
Copy-Item -Recurse $el $app
Rename-Item "$app\electron.exe" 'Watchtower.exe'
Remove-Item -Force "$app\resources\default_app.asar" -ErrorAction SilentlyContinue
Copy-Item -Recurse (Join-Path $root 'app') "$app\resources\app"
Copy-Item (Join-Path $root 'app\icon.ico') "$app\Watchtower.ico"

# 3. Icon + requireAdministrator manifest (rsrc.exe does what rcedit does)
& $csc -nologo -optimize "-out:$build\rsrc.exe" (Join-Path $root 'setup\rsrc.cs')
if ($LASTEXITCODE) { throw 'rsrc build failed' }
& "$build\rsrc.exe" "$app\Watchtower.exe" (Join-Path $root 'app\icon.ico') --admin
if ($LASTEXITCODE) { throw 'rsrc failed' }

# 4. Setup.exe with the app embedded
$payload = Join-Path $build 'payload.zip'
Remove-Item -Force $payload -ErrorAction SilentlyContinue
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($app, $payload, [IO.Compression.CompressionLevel]::Optimal, $false)
$setupExe = Join-Path $dist 'Watchtower-Setup.exe'
& $csc -nologo -optimize -target:winexe "-out:$setupExe" "-win32icon:$(Join-Path $root 'app\icon.ico')" "-win32manifest:$(Join-Path $root 'setup\setup.manifest')" `
    "-resource:$payload,payload.zip" -r:System.IO.Compression.dll -r:System.IO.Compression.FileSystem.dll -r:System.Windows.Forms.dll -r:System.Drawing.dll -r:Microsoft.CSharp.dll -r:System.Management.dll `
    (Join-Path $root 'setup\Setup.cs')
if ($LASTEXITCODE) { throw 'Setup build failed' }
'{0}  {1:N1} MB' -f $setupExe, ((Get-Item $setupExe).Length / 1MB)

# 5. Portable zip: the same app plus portable.txt, so it runs from any folder or USB stick without installing.
$portable = Join-Path $dist 'Watchtower-portable.zip'
$pdir = Join-Path $build 'portable'
if (Test-Path $pdir) { Remove-Item -Recurse -Force $pdir }
New-Item -ItemType Directory -Force $pdir | Out-Null
Copy-Item -Recurse $app (Join-Path $pdir 'Watchtower')
Set-Content -Encoding utf8 (Join-Path $pdir 'Watchtower\portable.txt') "Portable copy of Watchtower. Scan results and quarantine are kept in the Data folder next to Watchtower.exe. Delete this whole folder to remove it."
Remove-Item -Force $portable -ErrorAction SilentlyContinue
[IO.Compression.ZipFile]::CreateFromDirectory($pdir, $portable, [IO.Compression.CompressionLevel]::Optimal, $false)
'{0}  {1:N1} MB' -f $portable, ((Get-Item $portable).Length / 1MB)
