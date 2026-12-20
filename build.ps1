# Build winhop.exe into dist\
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

$python = "python"
& $python -m pip install --quiet --disable-pip-version-check -r requirements.txt
& $python -m PyInstaller winhop.spec --noconfirm --distpath dist --workpath build

$exe = Join-Path $PSScriptRoot "dist\winhop.exe"
if (-not (Test-Path $exe)) { throw "build failed: $exe missing" }
$info = Get-Item $exe
"{0}  {1:N0} bytes  {2}" -f $info.Name, $info.Length, $info.LastWriteTime
