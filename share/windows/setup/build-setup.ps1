# Builds the setup program from the finished MSI package: build-setup.ps1 -Msi <file> -Version <a.b.c.d> -Out <file>
param([Parameter(Mandatory)] $Msi, [Parameter(Mandatory)] $Version, [Parameter(Mandatory)] $Out)
$ErrorActionPreference = 'Stop'

$usbIpUrl = 'https://github.com/vadimgrn/usbip-win2/releases/download/v.0.9.8.1/USBip-0.9.8.1-x64.exe'
$usbIpHash = '38cad6d4432b52d5bb9409d9ad03b72fdffc4ada4cd3a48fbeca1a2752a8518a'

$source = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$work = New-Item -ItemType Directory -Force (Join-Path ([IO.Path]::GetTempPath()) "keepassxc-setup-$PID")

$usbIp = "$work\USBip-setup.exe"
Invoke-WebRequest $usbIpUrl -OutFile $usbIp
if ((Get-FileHash $usbIp -Algorithm SHA256).Hash -ne $usbIpHash) { throw 'The USBip installer is not the expected file' }

$visualStudio = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -products * -latest -property installationPath
$runtime = Get-ChildItem "$visualStudio\VC\Redist\MSVC\*\vc_redist.x64.exe" |
    Sort-Object { $_.VersionInfo.FileMajorPart }, { $_.VersionInfo.FileMinorPart } | Select-Object -Last 1
if (-not $runtime -or (Get-AuthenticodeSignature $runtime).Status -ne 'Valid') { throw 'No signed Visual C++ runtime found' }

Add-Type -AssemblyName System.Drawing
$large = [Drawing.Image]::FromFile("$source\share\icons\application\256x256\apps\keepassxc.png")
$logo = [Drawing.Bitmap]::new($large, 64, 64)
$logo.Save("$work\logo.png", [Drawing.Imaging.ImageFormat]::Png)
$logo.Dispose(); $large.Dispose()

$wix = Join-Path $env:WIX 'bin'
& "$wix\candle.exe" -nologo -arch x64 -ext WixBalExtension -ext WixUtilExtension -out "$work\" `
    "-dVersion=$Version" "-dSourceDir=$source" "-dLogo=$work\logo.png" `
    "-dMsi=$((Resolve-Path $Msi).Path)" "-dRuntime=$runtime" "-dRuntimeMinor=$($runtime.VersionInfo.FileMinorPart)" `
    "-dUsbIp=$usbIp" "$PSScriptRoot\Setup.wxs"
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& "$wix\light.exe" -nologo -ext WixBalExtension -ext WixUtilExtension -out $Out "$work\Setup.wixobj"
if ($LASTEXITCODE) { exit $LASTEXITCODE }
Remove-Item $work -Recurse -Force
