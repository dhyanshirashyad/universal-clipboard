# Reproducible Windows standalone build & credential-hygiene verification script.
# Builds dist\UniversalClipboard.exe and a clean portable transfer zip with zero runtime secrets.

param(
    [string]$PythonPath,
    [string]$WorkDirectory,
    [string]$OutputDirectory,
    [string]$SourceCommit
)

$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$VenvPy = if ($PythonPath) { $PythonPath } else { Join-Path $RepoRoot ".venv\Scripts\python.exe" }
if (-not (Test-Path $VenvPy)) {
    throw "Project virtual environment not found at $VenvPy"
}

Write-Host "[1/5] Verifying pinned build dependencies..."
$DistDir = if ($OutputDirectory) { $OutputDirectory } else { Join-Path $RepoRoot "dist" }
$BuildDir = if ($WorkDirectory) { $WorkDirectory } else { Join-Path $RepoRoot "build" }
New-Item -ItemType Directory -Force -Path $DistDir, $BuildDir | Out-Null
$DistDir = (Resolve-Path -LiteralPath $DistDir).Path
$BuildDir = (Resolve-Path -LiteralPath $BuildDir).Path
$InventoryPath = Join-Path $DistDir "windows-build-sbom.json"
& $VenvPy (Join-Path $RepoRoot "packaging\build_inventory.py") $InventoryPath
if ($LASTEXITCODE -ne 0) { throw "Install packaging/windows-build-lock.txt in this environment and rebuild" }

Write-Host "[2/5] Generating application icon (packaging/assets/uclip.ico)..."
& $VenvPy (Join-Path $RepoRoot "packaging\make_icon.py")
if ($LASTEXITCODE -ne 0) { throw "Failed to generate uclip.ico" }

Write-Host "[3/5] Building standalone Windows executable via PyInstaller..."
& $VenvPy -m PyInstaller --clean --noconfirm --workpath $BuildDir --distpath $DistDir (Join-Path $RepoRoot "packaging\universal_clipboard.spec")
if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed" }

$ExePath = Join-Path $DistDir "UniversalClipboard.exe"
if (-not (Test-Path $ExePath)) {
    throw "Expected output executable missing: $ExePath"
}

if (-not $SourceCommit) {
    $SourceCommit = (& git rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0) { throw "Unable to identify source commit" }
    if (@(& git status --porcelain --untracked-files=no).Count) { $SourceCommit += "-dirty" }
}
& $VenvPy (Join-Path $RepoRoot "packaging\build_inventory.py") $InventoryPath $ExePath $SourceCommit
if ($LASTEXITCODE -ne 0) { throw "Unable to inventory the packaged runtime" }
$NoticesPath = Join-Path $DistDir "third-party-notices.zip"

Write-Host "[4/5] Running credential-hygiene audit on build inputs & dist..."
$ForbiddenPatterns = @("*.dpapi*", "*.secret*", "*.pem", "*.key", "trusted_peers*", "settings*.json*", "*.part", "history.db*", "*.uclipenc*", "*.uclipbak*")
$LeakHits = @()
foreach ($dir in @((Join-Path $RepoRoot "packaging"), $DistDir, (Join-Path $BuildDir "universal_clipboard"))) {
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
$Version = (& $VenvPy -c "import runpy; print(runpy.run_path('src/uclip/__init__.py')['__version__'])").Trim()
if ($LASTEXITCODE -ne 0 -or $Version -notmatch '^\d+\.\d+\.\d+$') {
    throw "Unable to read the release version"
}
$StageDir = Join-Path $DistDir "UniversalClipboard-v$Version-win64"
$ZipPath  = Join-Path $DistDir "UniversalClipboard-v$Version-win64-portable.zip"
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

Copy-Item $ExePath (Join-Path $StageDir "UniversalClipboard.exe")
Copy-Item $InventoryPath (Join-Path $StageDir "windows-build-sbom.json")
Copy-Item $NoticesPath (Join-Path $StageDir "third-party-notices.zip")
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
    "docs\PERFORMANCE_ENGINEERING.md",
    "docs\PRIVACY_AND_SECURITY_V090.md",
    "docs\STABILIZATION_V091.md",
    "docs\BUILD_AND_INSTALL_V010.md",
    "docs\PHYSICAL_VALIDATION_V010.md",
    "docs\PROTOCOL_V1.md"
)) {
    $srcDoc = Join-Path $RepoRoot $doc
    if (Test-Path $srcDoc) {
        Copy-Item $srcDoc (Join-Path $StageDir (Split-Path -Leaf $srcDoc))
    }
}
Compress-Archive -LiteralPath @((Get-ChildItem -LiteralPath $StageDir -File).FullName) -DestinationPath $ZipPath -CompressionLevel Optimal -Force
$ArtifactHashes = foreach ($Artifact in @($ExePath, $ZipPath, $InventoryPath, $NoticesPath)) {
    $Hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Artifact).Hash.ToLowerInvariant()
    "$Hash  $(Split-Path -Leaf $Artifact)"
}
$ArtifactHashes | Set-Content -LiteralPath (Join-Path $DistDir "SHA256SUMS.txt") -Encoding ascii

Write-Host "Build complete:"
Write-Host "  EXE: $ExePath ($([math]::Round((Get-Item $ExePath).Length / 1MB, 2)) MB)"
Write-Host "  ZIP: $ZipPath ($([math]::Round((Get-Item $ZipPath).Length / 1MB, 2)) MB)"
