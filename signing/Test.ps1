# Offline policy tests plus a native Windows trust test using the installed PowerShell.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/Authorize.ps1"
function Assert-Rejected([scriptblock]$action) {
    try { & $action } catch { return }
    throw "Unexpected acceptance of $action"
}
$contexts = @(
    @('sylin-org/s2','push','refs/heads/main',1),
    @('sylin-org/koi','push','refs/heads/main',2),
    @('sylin-org/ghostlight','workflow_dispatch','refs/heads/dev',3),
    @('sylin-org/suzu','workflow_dispatch','refs/tags/v1.2.3',2)
)
foreach ($context in $contexts) {
    $repo,$event,$ref,$count = $context
    if (@(Get-Targets $repo $event $ref $false).Count -ne $count) { throw 'Incorrect inventory' }
    Assert-Rejected { Get-Targets $repo 'pull_request' $ref $false }
    Assert-Rejected { Get-Targets $repo $event 'refs/heads/untrusted' $false }
    Assert-Rejected { Get-Targets 'fork/suzu' $event $ref $false }
}
Assert-Rejected { Get-Targets 'sylin-org/koi' workflow_dispatch refs/heads/main $false }
$tmp = [IO.Directory]::CreateTempSubdirectory()
try {
    $file = Join-Path $tmp.FullName 's2-windows-x86_64.exe'
    $params = @{Subject='CN=Unknown'; ProfileEku='1.3.6.1.4.1.311.97.1'}
    Assert-Rejected { Test-Inventory $tmp.FullName @('missing.exe') }
    Set-Content -LiteralPath $file -Value 'invalid'
    Assert-Rejected { Test-Inventory $tmp.FullName @('other.exe') }
    Assert-Rejected { Test-Inventory $tmp.FullName @('s2-windows-x86_64.exe') }
    Assert-Rejected { & "$PSScriptRoot/Verify.ps1" -Path $file @params }
    $exe = Join-Path $PSHOME pwsh.exe
    Assert-Rejected { & "$PSScriptRoot/Verify.ps1" -Path $exe @params }
    $cert = (Get-AuthenticodeSignature $exe).SignerCertificate
    if ($cert.Subject -notlike 'CN=Microsoft Corporation,*') { throw 'Use Microsoft PowerShell' }
    $params = @{Subject=$cert.Subject; ProfileEku='1.3.6.1.5.5.7.3.3'}
    $sums = Join-Path $tmp.FullName 'sums.txt'
    Set-Content -LiteralPath $sums -Value "$('0' * 64)  pwsh.exe"
    Assert-Rejected { & "$PSScriptRoot/Verify.ps1" -Path $exe -Checksums $sums @params }
    Set-Content -LiteralPath $sums -Value "$((Get-FileHash $exe).Hash)  pwsh.exe"
    & "$PSScriptRoot/Verify.ps1" -Path $exe -Checksums $sums @params
    $archive = Join-Path $tmp.FullName 'koi-1.0.0-x86_64-pc-windows-msvc.zip'
    $zip = [IO.Compression.ZipFile]::Open($archive, 'Create')
    try {
        foreach ($name in 'koi.exe','koi-k8s.exe') {
            [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $exe, $name)
        }
    } finally { $zip.Dispose() }
    Set-Content -LiteralPath $sums -Value "$((Get-FileHash $archive).Hash)  $([IO.Path]::GetFileName($archive))"
    & "$PSScriptRoot/Verify.ps1" -Path $archive -Checksums $sums @params
} finally { $tmp.Delete($true) }
