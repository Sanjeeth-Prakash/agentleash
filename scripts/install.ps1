# Installs AgentLeash on Windows: downloads the latest release, checks its SHA-256, puts agentleash.exe and the
# AgentLeash app (agentleash-app.exe) in %LOCALAPPDATA%\agentleash\bin, adds a Start menu shortcut and adds
# that folder to your user PATH.
#
#   irm https://raw.githubusercontent.com/Sanjeeth-Prakash/agentleash/master/scripts/install.ps1 | iex
#
# Options (when you download the script and run it yourself):
#   -Version v0.1.0      install a specific release instead of the latest
#   -InstallDir <path>   install somewhere else
#   -From <zip>          use a local zip instead of downloading (offline installs, testing)
#   -NoPath              do not touch your PATH
#   -NoShortcut          do not create the Start menu shortcut
param(
    [string]$Version = 'latest',
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'agentleash\bin'),
    [string]$From = '',
    [switch]$NoPath,
    [switch]$NoShortcut
)
$ErrorActionPreference = 'Stop'
$repo = 'Sanjeeth-Prakash/agentleash'
$asset = 'agentleash-x86_64-pc-windows-msvc.zip'
$work = Join-Path ([IO.Path]::GetTempPath()) ("agentleash-install-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $zip = Join-Path $work $asset
    if ($From) {
        Copy-Item -LiteralPath $From -Destination $zip
        Write-Host "Using local file $From (checksum not checked)"
    } else {
        $base = if ($Version -eq 'latest') { "https://github.com/$repo/releases/latest/download" } else { "https://github.com/$repo/releases/download/$Version" }
        Write-Host "Downloading $asset ($Version) ..."
        Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile $zip
        Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS.txt" -OutFile (Join-Path $work 'SHA256SUMS.txt')
        $line = Get-Content (Join-Path $work 'SHA256SUMS.txt') | Where-Object { $_ -match [regex]::Escape($asset) } | Select-Object -First 1
        if (-not $line) { throw "No checksum listed for $asset" }
        $want = ($line -split '\s+')[0].ToLower()
        $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLower()
        if ($want -ne $got) { throw "Checksum mismatch: expected $want but got $got. Nothing was installed." }
        Write-Host 'Checksum OK.'
    }
    Expand-Archive -LiteralPath $zip -DestinationPath (Join-Path $work 'x') -Force
    $exe = Get-ChildItem -Path (Join-Path $work 'x') -Recurse -Filter 'agentleash.exe' | Select-Object -First 1
    if (-not $exe) { throw 'agentleash.exe not found in the download' }
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -LiteralPath $exe.FullName -Destination (Join-Path $InstallDir 'agentleash.exe') -Force
    Write-Host "Installed to $InstallDir\agentleash.exe"
    $app = Get-ChildItem -Path (Join-Path $work 'x') -Recurse -Filter 'agentleash-app.exe' | Select-Object -First 1
    if ($app) {
        Copy-Item -LiteralPath $app.FullName -Destination (Join-Path $InstallDir 'agentleash-app.exe') -Force
        Write-Host "Installed the app: $InstallDir\agentleash-app.exe"
        if (-not $NoShortcut) {
            $menu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
            if (Test-Path $menu) {
                $sh = (New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path $menu 'AgentLeash.lnk'))
                $sh.TargetPath = Join-Path $InstallDir 'agentleash-app.exe'
                $sh.WorkingDirectory = $InstallDir
                $sh.Description = 'Approve or block what your AI agents do'
                $sh.Save()
                Write-Host 'Added AgentLeash to the Start menu.'
            }
        }
    }
    if (-not $NoPath) {
        $user = [Environment]::GetEnvironmentVariable('Path', 'User')
        $parts = @($user -split ';' | Where-Object { $_ })
        if ($parts -notcontains $InstallDir) {
            [Environment]::SetEnvironmentVariable('Path', (($parts + $InstallDir) -join ';'), 'User')
            Write-Host 'Added to your PATH. Open a new terminal to use it.'
        }
    }
    Write-Host ''
    Write-Host 'Next: open AgentLeash from the Start menu and press Protect next to each tool you want to keep an eye on.'
    Write-Host '(Prefer the command line? Run  agentleash wrap  instead.)'
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
