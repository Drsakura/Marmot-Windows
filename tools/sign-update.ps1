# PowerShell 7 on the release machine. Only the public CNG blob belongs in git.
param([switch]$Initialize,[string]$Exe,[string]$Version)
$ErrorActionPreference='Stop'
$keys=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Tuboshu-Release'
$secret=Join-Path $keys 'windows-x64.dpapi'
$public=Join-Path $PSScriptRoot '../src-tauri/update-public.bin'
$rsa=[Security.Cryptography.RSACng]::new(3072)
try {
    if ($Initialize) {
        if ((Test-Path -LiteralPath $public) -or (Test-Path -LiteralPath $secret)) {throw 'A release key already exists. Refusing to rotate it.'}
        [void][IO.Directory]::CreateDirectory($keys)
        $bytes=$rsa.ExportPkcs8PrivateKey()
        try {
            $sealed=[Security.Cryptography.ProtectedData]::Protect($bytes,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
            $file=[IO.File]::Open($secret,[IO.FileMode]::CreateNew)
            try {$file.Write($sealed)} finally {$file.Dispose()}
        } finally {[Array]::Clear($bytes,0,$bytes.Length)}
        [IO.File]::WriteAllBytes($public,$rsa.Key.Export([Security.Cryptography.CngKeyBlobFormat]::GenericPublicBlob))
        return
    }
    if ($Version -notmatch '^\d+\.\d+\.\d+$' -or !(Test-Path -LiteralPath $Exe -PathType Leaf)) {throw 'Missing version or executable'}
    $bytes=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($secret),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
    try {
        $read=0
        $rsa.ImportPkcs8PrivateKey($bytes,[ref]$read)
    } finally {[Array]::Clear($bytes,0,$bytes.Length)}
    if ([Convert]::ToBase64String($rsa.Key.Export([Security.Cryptography.CngKeyBlobFormat]::GenericPublicBlob)) -cne [Convert]::ToBase64String([IO.File]::ReadAllBytes($public))) {throw 'Wrong release key'}
    $dir=Split-Path -Parent (Split-Path -Parent $Exe)
    $asset=Join-Path $dir "Tuboshu-$Version-update-x64.bin"
    Copy-Item -LiteralPath $Exe -Destination $asset -Force
    $sha=(Get-FileHash -LiteralPath $asset -Algorithm SHA256).Hash.ToLowerInvariant()
    $size=(Get-Item -LiteralPath $asset).Length
    $message="Tuboshu/Windows/x64/1|$Version|$size|$sha"
    $sig=$rsa.SignData([Text.Encoding]::ASCII.GetBytes($message),[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
    [ordered]@{version=$Version;size=$size;sha256=$sha;signature=[Convert]::ToBase64String($sig)} | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $dir 'Tuboshu-update-x64.json') -Encoding utf8NoBOM
} finally {$rsa.Dispose()}
