# Reproducible Windows standalone build & credential-hygiene verification script.
# Builds dist\UniversalClipboard.exe and a clean portable transfer zip with zero runtime secrets.

$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$VenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPy)) {
    throw "Project virtual environment not found at $VenvPy"
}

Write-Host "[1/5] Checking PyInstaller availability..."
$ErrorActionPreference = 'Continue'
& $VenvPy -c "import PyInstaller" 2>$null
$hasPyInstaller = ($LASTEXITCODE -eq 0)
$ErrorActionPreference = 'Stop'
if (-not $hasPyInstaller) {
    Write-Host "Installing PyInstaller (build tool only) into .venv..."
    & $VenvPy -m pip install "pyinstaller>=6.0,<7.0"
    if ($LASTEXITCODE -ne 0) { throw "Failed to install PyInstaller" }
}

Write-Host "[2/5] Generating application icon (packaging/assets/uclip.ico)..."
& $VenvPy (Join-Path $RepoRoot "packaging\make_icon.py")
if ($LASTEXITCODE -ne 0) { throw "Failed to generate uclip.ico" }

Write-Host "[3/5] Building standalone Windows executable via PyInstaller..."
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $RepoRoot "build\universal_clipboard")
Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $RepoRoot "dist\UniversalClipboard.exe")

& $VenvPy -m PyInstaller --clean --noconfirm (Join-Path $RepoRoot "packaging\universal_clipboard.spec")
if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed" }

$ExePath = Join-Path $RepoRoot "dist\UniversalClipboard.exe"
if (-not (Test-Path $ExePath)) {
    throw "Expected output executable missing: $ExePath"
}

Write-Host "[4/5] Running credential-hygiene audit on build inputs & dist..."
$ForbiddenPatterns = @("*.dpapi", "*.pem", "*.key", "trusted_peers*", "settings.json", "*.part", "history.db*", "*.uclipenc")
$LeakHits = @()
foreach ($dir in @((Join-Path $RepoRoot "packaging"), (Join-Path $RepoRoot "dist"), (Join-Path $RepoRoot "build\universal_clipboard"))) {
    if (Test-Path $dir) {
        $LeakHits += Get-ChildItem -Path $dir -Recurse -File -Include $ForbiddenPatterns -ErrorAction SilentlyContinue
    }
}
if ($LeakHits.Count -gt 0) {
    $LeakHits | ForEach-Object { Write-Error "SECRET LEAK DETECTED IN BUILD TREE: $($_.FullName)" }
    throw "Credential hygiene audit failed!"
}
Write-Host "Audit passed: 0 private keys, certificates, peer stores, or runtime configs in build/dist."

Write-Host "[5/5] Creating clean portable transfer zip..."
$StageDir = Join-Path $RepoRoot "dist\UniversalClipboard-v0.8.0-win64"
$ZipPath  = Join-Path $RepoRoot "dist\UniversalClipboard-v0.8.0-win64-portable.zip"
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $StageDir
Remove-Item -Force -ErrorAction SilentlyContinue $ZipPath
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

Copy-Item $ExePath (Join-Path $StageDir "UniversalClipboard.exe")
foreach ($doc in @(
    "README.md",
    "docs\WINDOWS_INSTALLATION_GUIDE.md",
    "docs\PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md",
    "docs\SECURITY_ARCHITECTURE.md",
    "docs\RELIABILITY_ENGINEERING.md",
    "docs\CLIPBOARD_FORMATS_AND_COMPATIBILITY.md",
    "docs\FILE_TRANSFER_ARCHITECTURE.md",
    "docs\CLIPBOARD_HISTORY_USER_GUIDE.md",
    "docs\DESIGN_SYSTEM.md",
    "docs\PERFORMANCE_ENGINEERING.md"
)) {
    $srcDoc = Join-Path $RepoRoot $doc
    if (Test-Path $srcDoc) {
        Copy-Item $srcDoc (Join-Path $StageDir (Split-Path -Leaf $srcDoc))
    }
}
Compress-Archive -Path "$StageDir\*" -DestinationPath $ZipPath -CompressionLevel Optimal

Write-Host "Build complete:"
Write-Host "  EXE: $ExePath ($([math]::Round((Get-Item $ExePath).Length / 1MB, 2)) MB)"
Write-Host "  ZIP: $ZipPath ($([math]::Round((Get-Item $ZipPath).Length / 1MB, 2)) MB)"
