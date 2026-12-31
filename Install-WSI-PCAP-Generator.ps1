param([switch]$BuildFromSource)
$ErrorActionPreference = 'Stop'

$repository = 'https://github.com/Maloyroyorko/PCAP-Generator-For-CTF'
$version = '1.3.3'
$commit = 'de9c4f5c81073b14539196a63e927b2f4748fa0a'
$setupName = "WSI-PCAP-Generator-Setup-v$version.exe"
$folder = Join-Path ([System.IO.Path]::GetTempPath()) ("WSI-PCAP-" + [guid]::NewGuid().ToString('N'))

Write-Host 'WSI PCAP CTF Generator' -ForegroundColor Cyan
Write-Host 'Maloy Roy Orko | Web Security Insights'
Write-Host "Installer files: $folder"

try {
    New-Item -ItemType Directory -Path $folder | Out-Null
    $setup = Join-Path $folder $setupName
    if ($BuildFromSource) {
        if (-not (Get-Command py -ErrorAction SilentlyContinue)) {
            throw 'Install Python 3.12 x64 with Tcl/Tk from https://www.python.org/downloads/windows/.'
        }
        Write-Host 'Downloading the pinned project source. Inno Setup 6 is required.'
        $zip = Join-Path $folder 'source.zip'
        Invoke-WebRequest -UseBasicParsing -Uri "$repository/archive/$commit.zip" -OutFile $zip
        $sourceDir = Join-Path $folder 'source'
        Expand-Archive -LiteralPath $zip -DestinationPath $sourceDir
        $project = Join-Path $sourceDir "PCAP-Generator-For-CTF-$commit"
        $build = Join-Path $project 'build-windows.ps1'
        if (-not (Test-Path -LiteralPath $build -PathType Leaf)) { throw 'The source archive does not contain the expected build script.' }
        & $build
        $builtSetup = Join-Path $project "release\$setupName"
        if (-not (Test-Path -LiteralPath $builtSetup -PathType Leaf)) { throw 'The installer build did not produce the expected EXE.' }
        Copy-Item -LiteralPath $builtSetup -Destination $setup
        Copy-Item -LiteralPath (Join-Path $project 'release\SHA256SUMS.txt') -Destination (Join-Path $folder 'SHA256SUMS.txt')
    } else {
        Write-Host 'Downloading the published Windows installer and checksum manifest.'
        $base = "$repository/releases/download/v$version"
        try {
            Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS.txt" -OutFile (Join-Path $folder 'SHA256SUMS.txt')
        } catch {
            throw 'The release is not downloadable yet or the network request failed. Check GitHub Releases. To build from the pinned source, install Python 3.12 x64 and Inno Setup 6 and rerun with -BuildFromSource.'
        }
        Invoke-WebRequest -UseBasicParsing -Uri "$base/$setupName" -OutFile $setup
    }
    $escapedName = [regex]::Escape($setupName)
    $entries = @(Get-Content -LiteralPath (Join-Path $folder 'SHA256SUMS.txt') | Where-Object { $_ -match "^[a-fA-F0-9]{64}  $escapedName$" })
    if ($entries.Count -ne 1) { throw 'Missing or ambiguous installer checksum.' }
    $expected = $entries[0].Substring(0,64)
    $actual = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash
    if ($expected -ine $actual) { throw 'Installer checksum mismatch. Installation stopped.' }
    Write-Host "SHA-256 verified: $actual"
    Write-Host 'The installer is unsigned. Choose a writable installation directory in the setup wizard.'
    $answer = Read-Host 'Launch the verified installer? [Y/N]'
    if ($answer -notin @('y','Y','yes','YES','Yes')) {
        Write-Host "Install manually from: $setup"
        exit 0
    }
    $process = Start-Process -FilePath $setup -PassThru -Wait
    if ($process.ExitCode -ne 0) { throw "Setup finished with exit code $($process.ExitCode)." }
    Write-Host 'Installation wizard completed.'
} catch {
    Write-Error $_ -ErrorAction Continue
    exit 1
}
