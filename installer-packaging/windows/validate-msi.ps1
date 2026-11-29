[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$InstallerMsi,
    [Parameter(Mandatory = $true)]
    [string]$WixPath,
    [Parameter(Mandatory = $true)]
    [string]$MsiCaPath,
    [Parameter(Mandatory = $true)]
    [string]$PayloadWxsPath,
    [Parameter(Mandatory = $true)]
    [string]$ProductVersion,
    [Parameter(Mandatory = $true)]
    [string]$SourceRoot,
    [Parameter(Mandatory = $true)]
    [string]$TempDirectory
)

$ErrorActionPreference = 'Stop'

$InstallerMsi = [System.IO.Path]::GetFullPath($InstallerMsi)
$WixPath = [System.IO.Path]::GetFullPath($WixPath)
$MsiCaPath = [System.IO.Path]::GetFullPath($MsiCaPath)
$PayloadWxsPath = [System.IO.Path]::GetFullPath($PayloadWxsPath)
$SourceRoot = [System.IO.Path]::GetFullPath($SourceRoot)
$TempDirectory = [System.IO.Path]::GetFullPath($TempDirectory)
$SourceWxsPath = Join-Path $PSScriptRoot 'VpngateConnect.wxs'

foreach ($path in @($InstallerMsi, $WixPath, $MsiCaPath, $PayloadWxsPath, $SourceWxsPath)) {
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

# Check the built production MSI database before attempting installation. This catches a missing
# File row, an orphaned payload component, or a component installed somewhere other than INSTALLDIR.
$windowsInstaller = New-Object -ComObject WindowsInstaller.Installer
$database = $windowsInstaller.OpenDatabase($InstallerMsi, 0)
$fileRecord = Get-OneMsiRecord -Database $database `
    -Query 'SELECT `FileName`, `Component_` FROM `File` WHERE `File` = ''InstallerExecutable'''
if ($null -eq $fileRecord) {
    throw 'The production MSI has no File row for the installer CLI (InstallerExecutable).'
}
$fileName = [string]$fileRecord.StringData(1)
$componentId = [string]$fileRecord.StringData(2)
if ($fileName -notmatch '(^|\|)vpngate-installer\.exe$') {
    throw "InstallerExecutable resolves to an unexpected filename: $fileName"
}

$componentQuery = 'SELECT `Directory_` FROM `Component` WHERE `Component` = ''{0}''' -f $componentId
$componentRecord = Get-OneMsiRecord -Database $database -Query $componentQuery
if ($null -eq $componentRecord) {
    throw "The installer CLI component is missing from the MSI Component table: $componentId"
}
$componentDirectory = [string]$componentRecord.StringData(1)
if ($componentDirectory -ne 'INSTALLDIR') {
    throw "The installer CLI is authored for '$componentDirectory', not INSTALLDIR."
}

$featureComponents = @(
    Get-MsiStringColumn -Database $database `
        -Query 'SELECT `Component_` FROM `FeatureComponents` WHERE `Feature_` = ''MainFeature'''
)
if ($componentId -notin $featureComponents) {
    throw "The installer CLI component '$componentId' is not linked to MainFeature."
}

$installActionRecord = Get-OneMsiRecord -Database $database `
    -Query 'SELECT `Target` FROM `CustomAction` WHERE `Action` = ''SetInstallClient'''
if ($null -eq $installActionRecord) {
    throw 'The production MSI is missing the SetInstallClient deferred-action data authoring.'
}
$installActionTarget = [string]$installActionRecord.StringData(1)
if ($installActionTarget -notmatch '^\[INSTALLDIR\]vpngate-installer\.exe\|') {
    throw "InstallClient does not launch the CLI from INSTALLDIR: $installActionTarget"
}
Write-Host 'Production MSI database verified: InstallerExecutable is a MainFeature file in INSTALLDIR.'
$fileRecord = $null
$componentRecord = $null
$installActionRecord = $null
$database = $null
$windowsInstaller = $null
[GC]::Collect()
[GC]::WaitForPendingFinalizers()

function Build-SmokeMsi {
    param(
        [Parameter(Mandatory = $true)] [string]$OutputPath,
        [Parameter(Mandatory = $true)] [string]$InstallArguments,
        [Parameter(Mandatory = $true)] [string]$UninstallArguments
    )

    $wixArguments = @(
        'build',
        $SourceWxsPath,
        $PayloadWxsPath,
        '-arch', 'x64',
        '-d', "ProductVersion=$ProductVersion",
        '-d', "MsiCaPath=$MsiCaPath",
        '-d', "InstallClientArguments=$InstallArguments",
        '-d', "UninstallClientArguments=$UninstallArguments",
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

$smokeMsi = Join-Path $TempDirectory 'vpngate-installer-windows-x64-smoke.msi'
$sourceArguments = "install|--source|$SourceRoot|--user-only|--yes|--skip-openvpn|--skip-deps|--dry-run"
$uninstallArguments = 'uninstall|--user-only|--yes|--skip-openvpn|--dry-run'
Build-SmokeMsi -OutputPath $smokeMsi `
    -InstallArguments $sourceArguments `
    -UninstallArguments $uninstallArguments

$msiexec = Join-Path $env:WINDIR 'System32\msiexec.exe'
if (-not (Test-Path -LiteralPath $msiexec -PathType Leaf)) {
    throw "Windows Installer executable was not found: $msiexec"
}
$installLog = Join-Path $TempDirectory 'vpngate-installer-msi-smoke-install.log'
$uninstallLog = Join-Path $TempDirectory 'vpngate-installer-msi-smoke-uninstall.log'
$installedCli = Join-Path $env:LOCALAPPDATA 'VPN Gate Connect\Installer\vpngate-installer.exe'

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
if (Test-Path -LiteralPath $installedCli) {
    throw "MSI smoke-test target already exists; refusing to overwrite it: $installedCli"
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

    $installText = [System.IO.File]::ReadAllText($installLog)
    if ($installText -notmatch '\[MSI\] Running installer CLI action: install ') {
        throw "MSI install did not launch the installer CLI. See $installLog"
    }
    if ($installText -notmatch '\[CLI\].*\[dry-run\] Source checks passed') {
        throw "MSI install did not complete the installer CLI dry-run. See $installLog"
    }
    if (-not (Test-Path -LiteralPath $installedCli -PathType Leaf)) {
        throw "MSI install succeeded but did not place the CLI at its deferred-action path: $installedCli"
    }

    $uninstallResult = Invoke-SilentMsi -Action uninstall -PackagePath $smokeMsi -LogPath $uninstallLog
    $uninstallExitCode = [int]$uninstallResult.ExitCode
    if ($uninstallExitCode -ne 0) {
        throw "MSI uninstall smoke test failed with exit code $uninstallExitCode. Log exists: $($uninstallResult.LogExists). See $uninstallLog"
    }
    $installed = $false
    if (-not $uninstallResult.LogExists) {
        throw "MSI uninstall returned success but created no verbose log at $uninstallLog. Command line: $($uninstallResult.ArgumentLine)"
    }

    $uninstallText = [System.IO.File]::ReadAllText($uninstallLog)
    if ($uninstallText -notmatch '\[MSI\] Running installer CLI action: uninstall ') {
        throw "MSI uninstall did not launch the installer CLI. See $uninstallLog"
    }
    if ($uninstallText -notmatch '\[CLI\].*No installer manifest was found; no manifest-owned files were removed') {
        throw "MSI uninstall did not complete the installer CLI dry-run. See $uninstallLog"
    }
    if (Test-Path -LiteralPath $installedCli) {
        throw "MSI uninstall left its installer CLI behind: $installedCli"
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

Write-Host 'MSI install/uninstall smoke test passed with the CLI in dry-run mode.'
Write-Host "Verbose MSI logs: $installLog and $uninstallLog"
