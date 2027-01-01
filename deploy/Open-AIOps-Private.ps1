# Opens the private dashboard using your existing Oracle Cloud SSH key.
# The permanent admin token stays on the server.
param(
    [string]$Server = "ubuntu@144.21.56.22",
    [string]$Key = "$HOME\.ssh\aiops_oci",
    [string]$Site = "https://144-21-56-22.sslip.io"
)
$ErrorActionPreference = "Stop"
if ($Site -notmatch '^https://[a-zA-Z0-9.-]+(:[0-9]+)?$') { throw "Use an HTTPS origin." }
$code = & ssh.exe -i $Key $Server "sudo docker exec aiops-iot-backend-1 python -m backend.dashboard_session issue"
if ($LASTEXITCODE -ne 0 -or $code -isnot [string] -or $code -cnotmatch '^[A-Za-z0-9_-]{43}$') {
    throw "Private sign-in failed. Check SSH and that the dashboard upgrade is deployed."
}
Start-Process "$Site/admin#login=$code"
