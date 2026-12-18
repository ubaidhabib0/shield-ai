$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (Test-Path android) { throw "Platform files already exist. Run flutter pub get instead." }
$temp = Join-Path ([System.IO.Path]::GetTempPath()) ("shield-" + [guid]::NewGuid())
try {
  flutter create --project-name ubix_shield_ai --org com.ubix --platforms android,ios,web,windows,macos,linux $temp
  if ($LASTEXITCODE -ne 0) { throw "Flutter platform generation failed." }
  foreach ($folder in @("android","ios","web","windows","macos","linux")) {
    if (Test-Path (Join-Path $temp $folder)) { Copy-Item -Recurse (Join-Path $temp $folder) . }
  }
  if (Test-Path (Join-Path $temp ".metadata")) { Copy-Item (Join-Path $temp ".metadata") . }
  python configure_platforms.py
  if ($LASTEXITCODE -ne 0) { throw "Platform configuration failed." }
  flutter pub get
  if ($LASTEXITCODE -ne 0) { throw "Dependency setup failed." }
  python configure_platforms.py
  if ($LASTEXITCODE -ne 0) { throw "Post-dependency platform configuration failed." }
} finally {
  if (Test-Path $temp) { Remove-Item -Recurse -Force $temp }
}
