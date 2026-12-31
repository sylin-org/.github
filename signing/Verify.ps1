# Validate embedded Authenticode using Windows trust and the RFC 3161 imprint using .NET.
# Use PowerShell 7.4+ on Windows. No publisher thumbprints survive between releases.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Subject,
    [Parameter(Mandatory)][string]$ProfileEku,
    [string]$Checksums
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$sha256 = '2.16.840.1.101.3.4.2.1'

function Read-EmbeddedSignature($file) {
    if ($file.Extension -eq '.ps1') {
        $scriptText = Get-Content -LiteralPath $file.FullName -Raw
        $block = [regex]::Match($scriptText, '(?ms)^# SIG # Begin signature block\r?\n(.+?)^# SIG # End signature block\s*\z')
        if (!$block.Success) { throw 'Missing PowerShell signature block' }
        return ,([Convert]::FromBase64String(($block.Groups[1].Value -replace '(?m)^# ', '')))
    }
    # IMAGE_DIRECTORY_ENTRY_SECURITY contains a file offset, unlike other PE directories.
    $reader = [IO.BinaryReader]::new($file.OpenRead())
    try {
        $reader.BaseStream.Position = 0x3c
        $pe = $reader.ReadUInt32()
        $reader.BaseStream.Position = $pe
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0x8664) { throw 'Expected an x64 PE' }
        $reader.BaseStream.Position = $pe + 24
        if ($reader.ReadUInt16() -ne 0x20b) { throw 'Expected PE32+' }
        $reader.BaseStream.Position = $pe + 24 + 112 + 4 * 8
        $offset = $reader.ReadUInt32()
        $size = $reader.ReadUInt32()
        if (!$offset -or $size -lt 9 -or $offset + $size -gt $file.Length) { throw 'Invalid PE certificate table' }
        $reader.BaseStream.Position = $offset
        $length = $reader.ReadUInt32()
        if ($length -lt 9 -or $length -gt $size -or $size - $length -gt 7 -or $reader.ReadUInt32() -ne 0x00020200) {
            throw 'Expected one WIN_CERTIFICATE'
        }
        return ,$reader.ReadBytes($length - 8)
    } finally { $reader.Dispose() }
}

function Test-SignedFile($file) {
    $signature = Get-AuthenticodeSignature -LiteralPath $file.FullName
    if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or !$signature.TimeStamperCertificate) {
        throw "$($file.Name) requires valid timestamped Authenticode ($($signature.Status))"
    }
    $leaf = $signature.SignerCertificate
    if ($leaf.Subject -cne $Subject -or
        $ProfileEku -notin $leaf.Extensions['2.5.29.37'].EnhancedKeyUsages.Value) {
        throw "Unexpected publisher or signing profile for $($file.Name)"
    }
    $cms = [Security.Cryptography.Pkcs.SignedCms]::new()
    $cms.Decode((Read-EmbeddedSignature $file))
    $signer = $cms.SignerInfos[0]
    if ($cms.SignerInfos.Count -ne 1 -or $signer.DigestAlgorithm.Value -ne $sha256 -or
        !$leaf.Equals($signer.Certificate)) { throw 'Unexpected embedded signer or digest' }
    $stamps = @($signer.UnsignedAttributes | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.3.3.1' })
    if ($stamps.Count -ne 1 -or $stamps[0].Values.Count -ne 1) { throw 'Expected one RFC 3161 timestamp' }
    $token = $tsa = $null
    $used = 0
    $bytes = $stamps[0].Values[0].RawData
    if (![Security.Cryptography.Pkcs.Rfc3161TimestampToken]::TryDecode($bytes, [ref]$token, [ref]$used) -or
        $used -ne $bytes.Length -or $token.TokenInfo.HashAlgorithmId.Value -ne $sha256 -or
        !$token.VerifySignatureForSignerInfo($signer, [ref]$tsa, $null) -or
        !$tsa.Equals($signature.TimeStamperCertificate)) { throw 'Invalid SHA-256 timestamp or imprint' }
    $line = "$($file.Name) verified | $($token.TokenInfo.Timestamp.ToString('o')) | $((Get-FileHash -LiteralPath $file.FullName).Hash)"
    Write-Output $line
    if ($env:GITHUB_STEP_SUMMARY) { Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value "- $line" }
}

$item = Get-Item -LiteralPath $Path
if ($Checksums) {
    $rows = @(Get-Content -LiteralPath $Checksums | Where-Object { $_ -match ('^[a-f0-9]{64}\s+\*?' + [regex]::Escape($item.Name) + '$') })
    if ($rows.Count -ne 1 -or $rows[0].Substring(0,64) -ne (Get-FileHash -LiteralPath $item.FullName).Hash) {
        throw "Missing, duplicate or incorrect checksum for $($item.Name)"
    }
}
if ($item.Extension -in '.zip','.mcpb') {
    if (!$Checksums) { throw 'Supply -Checksums for a release archive' }
    $expected = switch -Regex ($item.Name) {
        '^suzu-windows-x86_64\.zip$' { 'suzu.exe','install.ps1' }
        '^koi-[\w.-]+-x86_64-pc-windows-msvc\.zip$' { 'koi.exe','koi-k8s.exe' }
        '^ghostlight-v[\d.]+(-x86_64-pc-windows-msvc\.zip|\.mcpb)$' { 'ghostlight.exe','ghostlight-desktop.exe','ghostlight-service.exe' }
        default { throw 'Unknown Windows archive' }
    }
    $tmp = [IO.Directory]::CreateTempSubdirectory()
    $zip = [IO.Compression.ZipFile]::OpenRead($item.FullName)
    try {
        $entries = @($zip.Entries | Where-Object { $_.Name -match '\.(exe|dll|ps1)$' })
        if ($entries.Count -ne $expected.Count -or (Compare-Object $expected $entries.Name -CaseSensitive)) { throw 'Unexpected archive inventory' }
        foreach ($entry in $entries) {
            $target = Join-Path $tmp.FullName $entry.Name
            try {
                [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target)
                Write-Output $entry.FullName
                Test-SignedFile (Get-Item -LiteralPath $target)
            } finally { Remove-Item -LiteralPath $target -ErrorAction SilentlyContinue }
        }
    } finally { $zip.Dispose(); Remove-Item -LiteralPath $tmp.FullName }
} else {
    Test-SignedFile $item
}
