# Chay PowerShell bang quyen Administrator:
#   .\install.ps1 -Server https://IP:8443 -Cert C:\ogk\cert.pem -Pin SHA256 -Secret CHUOI -Code MA_GHEP
param([Parameter(Mandatory)]$Server, [Parameter(Mandatory)]$Cert, [Parameter(Mandatory)]$Pin,
      [Parameter(Mandatory)]$Secret, [Parameter(Mandatory)]$Code)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$dir = "$env:ProgramData\OGK"
New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item $Cert "$dir\cert.pem"
Set-Content "$dir\service.env" -Encoding UTF8 -Value @("OGK_SERVER_URL=$Server", "OGK_CA_CERT=$dir\cert.pem", "OGK_CERT_SHA256=$Pin", "OGK_POLICY_SECRET=$Secret")
icacls "$dir\service.env" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null
python -m pip install -r requirements.txt
python enroll.py $Code
if ($LASTEXITCODE) { throw "Ghep may that bai" }
python service_main.py --startup auto install
python service_main.py start
