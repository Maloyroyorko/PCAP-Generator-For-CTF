param([switch]$Install)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$version = '1.5.0'
$setup = Join-Path $PSScriptRoot "release\WSI-PCAP-Generator-Setup-v$version.exe"
$portable = Join-Path $PSScriptRoot 'dist\WSI-PCAP-Generator.exe'

function Assert-Success([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "$Step failed (exit $LASTEXITCODE)." }
}

if (-not (Get-Command py -ErrorAction SilentlyContinue)) {
    throw 'Install Python 3.12 x64 with Tcl/Tk and the Python launcher from https://www.python.org/downloads/windows/, then retry.'
}
& py -3.12 -c "import struct, tkinter; assert struct.calcsize('P') == 8"
Assert-Success 'Python 3.12 x64 and Tk prerequisite check'

$iscc = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if ($iscc) { $compiler = $iscc.Source } else {
    $locations = @()
    if (${env:ProgramFiles(x86)}) { $locations += (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe') }
    if ($env:LOCALAPPDATA) { $locations += (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe') }
    if ($env:ProgramFiles) { $locations += (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe') }
    $compiler = $locations | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
}
if (-not $compiler) { throw 'Install Inno Setup 6 from https://jrsoftware.org/isdl.php, then retry.' }

Write-Host 'Step 1/4 - Prepare isolated build environment'
& py -3.12 -m venv .venv
Assert-Success 'Virtual environment creation'
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
& $python -m pip install --disable-pip-version-check 'pyinstaller==6.12.0' -r requirements.txt
Assert-Success 'PyInstaller installation'

Write-Host 'Step 2/4 - Run regression tests'
& $python -m unittest discover -s tests -v
Assert-Success 'Regression tests'

Write-Host 'Step 3/4 - Build portable application'
if (Test-Path -LiteralPath $portable) { Remove-Item -LiteralPath $portable }
& $python -m PyInstaller --clean --noconfirm --onefile --windowed --name WSI-PCAP-Generator --icon wsi.ico --add-data 'wsi.ico;.' --add-data 'logo.png;.' --add-data 'docs/manual.html;docs' app.py
Assert-Success 'Portable EXE build'
if (-not (Test-Path -LiteralPath $portable -PathType Leaf)) { throw 'Portable EXE is missing.' }

Write-Host 'Step 4/4 - Build installation wizard'
if (Test-Path -LiteralPath $setup) { Remove-Item -LiteralPath $setup }
& $compiler 'installer\WSI-PCAP-Generator.iss'
Assert-Success 'Inno Setup compilation'
if (-not (Test-Path -LiteralPath $setup -PathType Leaf)) { throw 'Installer is missing.' }
$hashes = @($portable, $setup) | ForEach-Object {
    $hash = Get-FileHash -LiteralPath $_ -Algorithm SHA256
    "$($hash.Hash.ToLowerInvariant())  $([IO.Path]::GetFileName($_))"
}
$hashes | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'release\SHA256SUMS.txt') -Encoding ASCII
Write-Host "Build completed: $setup"
Write-Host "Portable application: $portable"
Write-Host 'These binaries are unsigned.'
if ($Install) { Start-Process -FilePath $setup }
