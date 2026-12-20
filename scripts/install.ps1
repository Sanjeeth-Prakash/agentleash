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
#   -Uninstall           remove AgentLeash (the program, the Start menu entry and the PATH entry)
# The whole script runs inside one scriptblock, so none of its variables (or $ErrorActionPreference)
# are left behind in your PowerShell session when it is run with  irm ... | iex.
# With options:  & ([scriptblock]::Create((irm <url>))) -Uninstall
& {
param(
    [string]$Version = 'latest',
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'agentleash\bin'),
    [string]$From = '',
    [switch]$NoPath,
    [switch]$NoShortcut,
    [switch]$Uninstall
)
    $ErrorActionPreference = 'Stop'
    $repo = 'Sanjeeth-Prakash/agentleash'
    $asset = 'agentleash-x86_64-pc-windows-msvc.zip'
    # The user PATH exactly as stored: names like %USERPROFILE% are not expanded, and the value kind
    # (REG_EXPAND_SZ or REG_SZ) is kept when it is written back.
    function Get-UserPathRaw {
        $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment')
        try {
            $names = $key.GetValueNames()
            if ($names -contains 'Path') {
                return [pscustomobject]@{ Value = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); Kind = $key.GetValueKind('Path') }
            }
            return [pscustomobject]@{ Value = ''; Kind = [Microsoft.Win32.RegistryValueKind]::ExpandString }
        } finally { $key.Close() }
    }
    function Set-UserPathRaw([string]$Value, $Kind) {
        $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
        try { $key.SetValue('Path', $Value, $Kind) } finally { $key.Close() }
            # Deleting a variable that does not exist changes nothing but tells running programs to re-read the environment.
            [Environment]::SetEnvironmentVariable('AGENTLEASH_REFRESH', $null, 'User')
        }
    if ($Uninstall) {
        $running = Get-Process -Name 'agentleash-app', 'agentleash' -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($InstallDir, [StringComparison]::OrdinalIgnoreCase) }
        if ($running) { throw 'AgentLeash is running. Close it (tray icon, then Quit), and stop any AI app that uses it, then run this again. Nothing was changed.' }
        $cli = Join-Path $InstallDir 'agentleash.exe'
        if (Test-Path -LiteralPath $cli) {
            # Put every protected tool's original settings back first, or those tools would break.
            Write-Host 'Restoring your AI apps'' original settings (agentleash unwrap) ...'
            & $cli unwrap --yes
            if ($LASTEXITCODE -ne 0) { throw "agentleash unwrap failed (exit code $LASTEXITCODE), so your protected AI tools were NOT restored. Nothing was removed. Fix the problem (or run  agentleash unwrap  yourself), then run this again." }
        } else {
            Write-Host "agentleash.exe was not found in $InstallDir. If you protected tools with it earlier, they may still point at it; run  agentleash unwrap  from wherever it is installed."
        }
        foreach ($f in 'agentleash.exe', 'agentleash-app.exe') { Remove-Item -LiteralPath (Join-Path $InstallDir $f) -Force -ErrorAction SilentlyContinue }
        if ((Test-Path $InstallDir) -and -not (Get-ChildItem -LiteralPath $InstallDir -Force)) { Remove-Item -LiteralPath $InstallDir -Force }
        $lnk = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\AgentLeash.lnk'
        if (Test-Path $lnk) { Remove-Item -LiteralPath $lnk -Force }
        if (-not $NoPath) {
            $p = Get-UserPathRaw
            $keep = @($p.Value -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ine $InstallDir.TrimEnd('\')) })
            Set-UserPathRaw ($keep -join ';') $p.Kind
        }
        Write-Host 'AgentLeash was removed. Your policies and audit logs are still in ~\.agentleash; delete that folder too if you do not need them.'
        return
    }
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
            try {
                Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile $zip
                Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS.txt" -OutFile (Join-Path $work 'SHA256SUMS.txt')
            } catch {
                throw "Could not download AgentLeash ($Version) from $base. Check your internet connection and the version name. ($($_.Exception.Message)) Nothing was installed."
            }
            $line = Get-Content (Join-Path $work 'SHA256SUMS.txt') | Where-Object { $_ -match ("\s\*?" + [regex]::Escape($asset) + "$") } | Select-Object -First 1
            if (-not $line) { throw "No checksum listed for $asset" }
            $want = ($line -split '\s+')[0].ToLower()
            $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLower()
            if ($want -ne $got) { throw "Checksum mismatch: expected $want but got $got. Nothing was installed." }
            Write-Host 'Checksum OK.'
        }
        Expand-Archive -LiteralPath $zip -DestinationPath (Join-Path $work 'x') -Force
        $exe = Get-ChildItem -Path (Join-Path $work 'x') -Recurse -Filter 'agentleash.exe' | Select-Object -First 1
        if (-not $exe) { throw 'agentleash.exe not found in the download' }
        $running = Get-Process -Name 'agentleash-app', 'agentleash' -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($InstallDir, [StringComparison]::OrdinalIgnoreCase) }
        if ($running) { throw 'AgentLeash is running. Close it (tray icon, then Quit), and close any AI app that uses it, then run the installer again. Nothing was changed.' }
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
            $p = Get-UserPathRaw
            $parts = @($p.Value -split ';' | Where-Object { $_ })
            if (-not ($parts | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') })) {
                Set-UserPathRaw (($parts + $InstallDir) -join ';') $p.Kind
                Write-Host 'Added to your PATH. Open a new terminal to use it.'
            }
        }
        Write-Host ''
        if ($app) {
            Write-Host 'Next: open AgentLeash from the Start menu and press Protect next to each tool you want to keep an eye on.'
            Write-Host '(Prefer the command line? Run  agentleash wrap  instead.)'
        } else {
            Write-Host 'Next: run  agentleash wrap  to put it in front of your AI client''s MCP servers.'
        }
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
} @args
