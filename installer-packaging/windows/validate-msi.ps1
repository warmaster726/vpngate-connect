[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$InstallerMsi,
    [Parameter(Mandatory = $true)]
    [string]$WixPath,
    [Parameter(Mandatory = $true)]
    [string]$PayloadWxsPath,
    [Parameter(Mandatory = $true)]
    [string]$ProductVersion,
    [Parameter(Mandatory = $true)]
    [string]$ProductIconPath,
    [Parameter(Mandatory = $true)]
    [string]$TempDirectory,
    [Parameter(Mandatory = $true)]
    [ValidateSet('x64', 'arm64')]
    [string]$Architecture
)

$ErrorActionPreference = 'Stop'

$InstallerMsi = [System.IO.Path]::GetFullPath($InstallerMsi)
$WixPath = [System.IO.Path]::GetFullPath($WixPath)
$PayloadWxsPath = [System.IO.Path]::GetFullPath($PayloadWxsPath)
$ProductIconPath = [System.IO.Path]::GetFullPath($ProductIconPath)
$TempDirectory = [System.IO.Path]::GetFullPath($TempDirectory)
$SourceWxsPath = Join-Path $PSScriptRoot 'VpngateConnect.wxs'

foreach ($path in @($InstallerMsi, $WixPath, $PayloadWxsPath, $ProductIconPath, $SourceWxsPath)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Required MSI validation input is missing: $path"
    }
}
New-Item -ItemType Directory -Path $TempDirectory -Force | Out-Null

function Get-OneMsiRecord {
    param(
        [Parameter(Mandatory = $true)] [object]$Database,
        [Parameter(Mandatory = $true)] [string]$Query
    )

    $view = $Database.OpenView($Query)
    try {
        $view.Execute() | Out-Null
        return $view.Fetch()
    }
    finally {
        $view.Close() | Out-Null
    }
}

function Get-MsiStringColumn {
    param(
        [Parameter(Mandatory = $true)] [object]$Database,
        [Parameter(Mandatory = $true)] [string]$Query
    )

    $values = [System.Collections.Generic.List[string]]::new()
    $view = $Database.OpenView($Query)
    try {
        $view.Execute() | Out-Null
        $record = $view.Fetch()
        while ($null -ne $record) {
            [void]$values.Add([string]$record.StringData(1))
            $record = $view.Fetch()
        }
    }
    finally {
        $view.Close() | Out-Null
    }
    return $values.ToArray()
}

function Get-DesktopFileRecord {
    param(
        [Parameter(Mandatory = $true)] [object]$Database,
        [Parameter(Mandatory = $true)] [string]$FileId
    )
    $query = "SELECT ``FileName``, ``Component_`` FROM ``File`` WHERE ``File`` = '$FileId'"
    return Get-OneMsiRecord -Database $Database -Query $query
}

# Inspect the production MSI before installing it. The main feature must contain both prebuilt
# Desktop executables, and the normal shortcut must resolve directly to the GUI executable.
$windowsInstaller = New-Object -ComObject WindowsInstaller.Installer
$database = $windowsInstaller.OpenDatabase($InstallerMsi, 0)
$productNameRecord = Get-OneMsiRecord -Database $database `
    -Query 'SELECT `Value` FROM `Property` WHERE `Property` = ''ProductName'''
if ($null -eq $productNameRecord -or [string]$productNameRecord.StringData(1) -ne 'VPN Gate Connect') {
    throw 'The production MSI ProductName must be VPN Gate Connect.'
}
$productVersionRecord = Get-OneMsiRecord -Database $database `
    -Query 'SELECT `Value` FROM `Property` WHERE `Property` = ''ProductVersion'''
if ($null -eq $productVersionRecord -or [string]$productVersionRecord.StringData(1) -ne $ProductVersion) {
    throw "The production MSI version does not match the checked-in Desktop version $ProductVersion."
}

$featureComponents = @(
    Get-MsiStringColumn -Database $database `
        -Query 'SELECT `Component_` FROM `FeatureComponents` WHERE `Feature_` = ''MainFeature'''
)
foreach ($clientFile in @(
    @{ Id = 'CliExecutable'; Name = 'vpngate.exe' },
    @{ Id = 'GuiExecutable'; Name = 'vpngate-gui.exe' }
)) {
    $fileRecord = Get-DesktopFileRecord -Database $database -FileId $clientFile.Id
    if ($null -eq $fileRecord) {
        throw "The production MSI has no File row for $($clientFile.Name) ($($clientFile.Id))."
    }
    $fileName = [string]$fileRecord.StringData(1)
    $componentId = [string]$fileRecord.StringData(2)
    if ($fileName -notmatch ('(^|\|)' + [regex]::Escape($clientFile.Name) + '$')) {
        throw "$($clientFile.Id) resolves to an unexpected filename: $fileName"
    }

    $componentQuery = 'SELECT `Directory_` FROM `Component` WHERE `Component` = ''{0}''' -f $componentId
    $componentRecord = Get-OneMsiRecord -Database $database -Query $componentQuery
    if ($null -eq $componentRecord -or [string]$componentRecord.StringData(1) -ne 'INSTALLDIR') {
        throw "$($clientFile.Name) is not authored directly into INSTALLDIR."
    }
    if ($componentId -notin $featureComponents) {
        throw "$($clientFile.Name) is not linked to the MSI MainFeature."
    }
}

$shortcutRecord = Get-OneMsiRecord -Database $database `
    -Query 'SELECT `Target`, `Component_` FROM `Shortcut` WHERE `Shortcut` = ''DesktopGuiShortcut'''
if ($null -eq $shortcutRecord) {
    throw 'The production MSI is missing its VPN Gate Connect GUI Start Menu shortcut.'
}
$shortcutTarget = [string]$shortcutRecord.StringData(1)
$shortcutComponent = [string]$shortcutRecord.StringData(2)
if ($shortcutTarget -notmatch '(?i)(vpngate-gui\.exe|#GuiExecutable)') {
    throw "The Start Menu shortcut does not target the GUI executable: $shortcutTarget"
}
if ($shortcutComponent -notin $featureComponents) {
    throw 'The VPN Gate Connect GUI shortcut is not linked to MainFeature.'
}

$allMsiFileNames = @(
    Get-MsiStringColumn -Database $database -Query 'SELECT `FileName` FROM `File`'
)
$installerAppFiles = @(
    $allMsiFileNames | Where-Object { $_ -match '(?i)(?:^|\|)vpngate-installer(?:-gui)?\.exe$' }
)
if ($installerAppFiles.Count -gt 0) {
    throw "The production MSI unexpectedly contains a separate installer app: $($installerAppFiles -join ', ')"
}
Write-Host 'Production MSI verified: the CLI and GUI install directly, and the Start Menu shortcut targets the GUI.'

$productNameRecord = $null
$productVersionRecord = $null
$fileRecord = $null
$componentRecord = $null
$shortcutRecord = $null
$database = $null
$windowsInstaller = $null
[GC]::Collect()
[GC]::WaitForPendingFinalizers()

function Build-SmokeMsi {
    param([Parameter(Mandatory = $true)] [string]$OutputPath)

    $wixArguments = @(
        'build',
        $SourceWxsPath,
        $PayloadWxsPath,
        '-arch', $Architecture,
        '-d', "ProductVersion=$ProductVersion",
        '-d', "ProductIconPath=$ProductIconPath",
        '-o', $OutputPath
    )
    & $WixPath @wixArguments
    if ($LASTEXITCODE -ne 0) {
        throw "WiX smoke MSI build failed with exit code $LASTEXITCODE."
    }
    if (-not (Test-Path -LiteralPath $OutputPath -PathType Leaf)) {
        throw "WiX did not create the smoke MSI: $OutputPath"
    }
}

$smokeMsi = Join-Path $TempDirectory "vpngate-installer-windows-$Architecture-smoke.msi"
Build-SmokeMsi -OutputPath $smokeMsi

$msiexec = Join-Path $env:WINDIR 'System32\msiexec.exe'
if (-not (Test-Path -LiteralPath $msiexec -PathType Leaf)) {
    throw "Windows Installer executable was not found: $msiexec"
}
$installLog = Join-Path $TempDirectory 'vpngate-desktop-msi-smoke-install.log'
$uninstallLog = Join-Path $TempDirectory 'vpngate-desktop-msi-smoke-uninstall.log'
$installedDirectory = Join-Path $env:LOCALAPPDATA 'Programs\VPN Gate Connect'
$installedCli = Join-Path $installedDirectory 'vpngate.exe'
$installedGui = Join-Path $installedDirectory 'vpngate-gui.exe'
$programMenu = [Environment]::GetFolderPath([Environment+SpecialFolder]::StartMenu)
$shortcutPath = Join-Path $programMenu 'Programs\VPN Gate Connect\VPN Gate Connect.lnk'

function Invoke-SilentMsi {
    param(
        [Parameter(Mandatory = $true)] [ValidateSet('install', 'uninstall')] [string]$Action,
        [Parameter(Mandatory = $true)] [string]$PackagePath,
        [Parameter(Mandatory = $true)] [string]$LogPath
    )

    $verb = if ($Action -eq 'install') { '/i' } else { '/x' }
    $argumentLine = "$verb `"$PackagePath`" /qn /norestart /L*V! `"$LogPath`""
    $logDirectory = Split-Path -Parent $LogPath
    New-Item -ItemType Directory -Path $logDirectory -Force | Out-Null
    Remove-Item -LiteralPath $LogPath -Force -ErrorAction SilentlyContinue
    Write-Host "Running silent MSI $Action smoke test."
    $process = Start-Process -FilePath $msiexec -ArgumentList $argumentLine `
        -NoNewWindow -Wait -PassThru
    Write-Host "msiexec $Action exit code: $($process.ExitCode); verbose log: $LogPath"
    $logExists = Test-Path -LiteralPath $LogPath -PathType Leaf
    return [pscustomobject]@{
        ExitCode = $process.ExitCode
        LogExists = $logExists
        LogPath = $LogPath
        ArgumentLine = $argumentLine
    }
}

if (Test-Path -LiteralPath $installedDirectory) {
    throw "MSI smoke-test target already exists; refusing to overwrite it: $installedDirectory"
}
if (Test-Path -LiteralPath $shortcutPath) {
    throw "MSI smoke-test shortcut already exists; refusing to overwrite it: $shortcutPath"
}

$installed = $false
try {
    $installResult = Invoke-SilentMsi -Action install -PackagePath $smokeMsi -LogPath $installLog
    $installExitCode = [int]$installResult.ExitCode
    if ($installExitCode -ne 0) {
        throw "MSI install smoke test failed with exit code $installExitCode. Log exists: $($installResult.LogExists). See $installLog"
    }
    $installed = $true
    if (-not $installResult.LogExists) {
        throw "MSI install returned success but created no verbose log at $installLog. Command line: $($installResult.ArgumentLine)"
    }

    foreach ($desktopFile in @($installedCli, $installedGui)) {
        if (-not (Test-Path -LiteralPath $desktopFile -PathType Leaf)) {
            throw "MSI smoke install did not install the prebuilt Desktop file: $desktopFile"
        }
    }
    if (-not (Test-Path -LiteralPath $shortcutPath -PathType Leaf)) {
        throw "MSI smoke install did not create the Desktop GUI Start Menu shortcut: $shortcutPath"
    }

    $cliOutput = & $installedCli --version 2>&1 | Out-String
    $cliExitCode = $LASTEXITCODE
    if ($cliExitCode -ne 0) {
        throw "Installed Desktop CLI --version failed with exit code $cliExitCode. Output: $cliOutput"
    }
    if ($cliOutput -notmatch [regex]::Escape($ProductVersion)) {
        throw "Installed Desktop CLI reported an unexpected version: $cliOutput"
    }

    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($shortcutPath)
    $shortcutTargetPath = [System.IO.Path]::GetFullPath([string]$shortcut.TargetPath)
    $expectedGuiPath = [System.IO.Path]::GetFullPath($installedGui)
    if (-not $shortcutTargetPath.Equals($expectedGuiPath, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Start Menu shortcut targets '$shortcutTargetPath', not the installed GUI '$expectedGuiPath'."
    }
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shortcut)
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)

    $uninstallResult = Invoke-SilentMsi -Action uninstall -PackagePath $smokeMsi -LogPath $uninstallLog
    $uninstallExitCode = [int]$uninstallResult.ExitCode
    if ($uninstallExitCode -ne 0) {
        throw "MSI uninstall smoke test failed with exit code $uninstallExitCode. Log exists: $($uninstallResult.LogExists). See $uninstallLog"
    }
    $installed = $false
    if (-not $uninstallResult.LogExists) {
        throw "MSI uninstall returned success but created no verbose log at $uninstallLog. Command line: $($uninstallResult.ArgumentLine)"
    }

    foreach ($desktopFile in @($installedCli, $installedGui)) {
        if (Test-Path -LiteralPath $desktopFile) {
            throw "MSI uninstall left a Desktop file behind: $desktopFile"
        }
    }
    if (Test-Path -LiteralPath $shortcutPath) {
        throw "MSI uninstall left the Desktop GUI shortcut behind: $shortcutPath"
    }
    if (Test-Path -LiteralPath $installedDirectory) {
        throw "MSI uninstall left the product install directory behind: $installedDirectory"
    }
}
finally {
    if ($installed) {
        try {
            $cleanupResult = Invoke-SilentMsi -Action uninstall -PackagePath $smokeMsi -LogPath $uninstallLog
            if ($cleanupResult.ExitCode -ne 0) {
                Write-Warning "Could not clean up the MSI smoke-test product (exit $($cleanupResult.ExitCode)). See $uninstallLog"
            }
        }
        catch {
            Write-Warning "Could not clean up the MSI smoke-test product: $_"
        }
    }
}

Write-Host 'MSI direct Desktop install/uninstall smoke test passed; the Start Menu shortcut launches the GUI.'
Write-Host "Verbose MSI logs: $installLog and $uninstallLog"
