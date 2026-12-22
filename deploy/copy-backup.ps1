# Copy the newest nightly backup from the server to this computer (Windows).
#   powershell -ExecutionPolicy Bypass -File deploy\copy-backup.ps1 -Server ubuntu@<server address>
#
# The server is only read. The copy is checked against the original, and the newest 7 copies are kept.
# A backup contains device credentials: keep the folder private and out of Git.
param(
    [Parameter(Mandatory)][string]$Server,
    [string]$Key = "$HOME\.ssh\aiops_oci",
    [string]$Folder = "$HOME\Documents\AIOps-backups",
    [int]$Keep = 7
)
$ErrorActionPreference = 'Stop'
$ssh = @('-i', $Key, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=20', $Server)

$remote = & ssh.exe @ssh "sudo sh -c 'ls /opt/aiops/backups/daily-*.dump | sort | tail -n 1 | xargs sha256sum'"
if ($LASTEXITCODE -ne 0 -or "$remote" -notmatch '^([0-9a-f]{64})\s+(/opt/aiops/backups/(daily-\d{4}-\d\d-\d\d\.dump))$') {
    throw 'Could not find a nightly backup on the server.'
}
$hash, $path, $name = $Matches[1], $Matches[2], $Matches[3]

New-Item -ItemType Directory -Force $Folder | Out-Null
$target = Join-Path $Folder $name
$part = "$target.part"
if ((Test-Path $target) -and (Get-FileHash $target).Hash -eq $hash) {
    "Already copied: $target"
    return
}
try {
    # Start-Process writes the bytes unchanged; a PowerShell pipe would damage the file.
    $arguments = "-i `"$Key`" -o BatchMode=yes -o ConnectTimeout=20 $Server sudo cat $path"
    $p = Start-Process ssh.exe -ArgumentList $arguments -RedirectStandardOutput $part -NoNewWindow -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "The copy stopped early (ssh exit code $($p.ExitCode))." }
    if ((Get-FileHash $part).Hash -ne $hash) { throw 'The copy differs from the original.' }
    Move-Item -Force $part $target
} finally {
    if (Test-Path $part) { Remove-Item $part }
}
Get-ChildItem $Folder -Filter 'daily-*.dump' | Sort-Object Name -Descending | Select-Object -Skip $Keep | Remove-Item
"Backup copied and checked: $target ($([math]::Round((Get-Item $target).Length / 1MB)) MB)"
