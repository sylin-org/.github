# Run from the pinned automation repository. Never run scripts from the input artifact.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-Targets($repo, $event, $ref, $proof) {
    $main = $ref -ceq 'refs/heads/main'
    $dispatch = $event -ceq 'workflow_dispatch'
    $production = $main -and $event -ceq 'push' -and !$proof
    $trial = $main -and $dispatch -and $proof
    switch -CaseSensitive ($repo) {
        'sylin-org/suzu' {
            if ($trial -or ($dispatch -and !$proof -and $ref -cmatch '^refs/tags/v\d+\.\d+\.\d+(-[\w.-]+)?$')) {
                return 'suzu-windows-x86_64.exe','install.ps1'
            }
        }
        'sylin-org/s2' { if ($trial -or $production) { return 's2-windows-x86_64.exe' } }
        'sylin-org/koi' { if ($trial -or $production) { return 'koi.exe','koi-k8s.exe' } }
        'sylin-org/ghostlight' {
            if ($dispatch -and $ref -ceq 'refs/heads/dev') {
                return 'ghostlight.exe','ghostlight-desktop.exe','ghostlight-service.exe'
            }
        }
    }
    throw 'Unexpected repository, event, ref or signing mode'
}

function Test-Inventory([string]$directory, [string[]]$names) {
    $items = @(Get-ChildItem -LiteralPath $directory -Force)
    if ($items.Count -ne $names.Count -or (Compare-Object $names $items.Name -CaseSensitive)) {
        throw 'Missing or unexpected signing input'
    }
    foreach ($item in $items) {
        if ($item.PSIsContainer -or $item.LinkType -or !$item.Length -or
            (Get-AuthenticodeSignature -LiteralPath $item.FullName).Status -ne 'NotSigned') {
            throw "Expected an unsigned regular file: $($item.Name)"
        }
        if ($item.Extension -eq '.exe') {
            $pe = [System.Reflection.PortableExecutable.PEReader]::new($item.OpenRead())
            try {
                if (!$pe.PEHeaders.IsExe -or $pe.PEHeaders.CoffHeader.Machine -ne 'Amd64' -or
                    $pe.PEHeaders.PEHeader.CertificateTableDirectory.Size) { throw 'Expected an unsigned x64 executable' }
            } finally { $pe.Dispose() }
        }
    }
    $items.FullName -join ','
}

if ($MyInvocation.InvocationName -eq '.') { return }
$repo = $env:GITHUB_REPOSITORY
$proof = $env:PROOF -eq 'true'
$names = @(Get-Targets $repo $env:GITHUB_EVENT_NAME $env:GITHUB_REF $proof)
if ($env:CALLER -cne "$repo/.github/workflows/release.yml@$env:GITHUB_REF" -or
    ($proof -and $env:GITHUB_SHA -cne $env:PROOF_SHA)) { throw 'Unapproved workflow or proof revision' }
if (!$env:SUBJECT_DN -or $env:PROFILE_EKU -notmatch '^1\.3\.6\.1\.4\.1\.311\.97\.(\d+\.)*\d+$') {
    throw 'Configure the verified publisher and Public Trust profile EKU before signing'
}
function Get-RepositoryData($path) {
    Invoke-RestMethod "https://api.github.com/repos/$repo/$path" -Headers @{Authorization="Bearer $env:GH_TOKEN"}
}
$branch = if ($repo -eq 'sylin-org/ghostlight') { 'dev' } else { 'main' }
$head = Get-RepositoryData "branches/$branch"
if ($head.commit.sha -cne $env:GITHUB_SHA) { throw "Expected current $branch commit" }
$workflow = Get-RepositoryData "contents/.github/workflows/release.yml?ref=$env:GITHUB_SHA"
$bytes = [Convert]::FromBase64String($workflow.content)
if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)) -ne $env:WORKFLOW_HASH) {
    throw 'Release workflow differs from reviewed contents'
}
if ($repo -eq 'sylin-org/suzu') {
    $ci = Get-RepositoryData "actions/workflows/ci.yml/runs?event=push&branch=main&head_sha=$env:GITHUB_SHA"
    if ($ci.workflow_runs[0].conclusion -ne 'success') { throw 'Missing green main CI' }
    $installer = Get-RepositoryData "contents/packaging/windows/install.ps1?ref=$env:GITHUB_SHA"
    $source = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($installer.content))
    $inputText = [IO.File]::ReadAllText((Resolve-Path payload/install.ps1))
    if ($inputText.Replace("`r`n","`n") -cne $source.Replace("`r`n","`n")) { throw 'Unexpected installer' }
}
"files=$(Test-Inventory payload $names)" >> $env:GITHUB_OUTPUT
