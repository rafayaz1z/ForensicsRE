# LAB ONLY: Windows' own view of each file listed in the "ours" file of lab/oracle_signer_chain.py. Read only.
param([string]$OursFile, [string]$OutFile)
$out = New-Object System.Collections.Generic.List[string]
foreach ($line in Get-Content -LiteralPath $OursFile -Encoding UTF8) {
    $j = $line | ConvertFrom-Json
    $s = Get-AuthenticodeSignature -LiteralPath $j.path
    $chain = @()
    # The EMBEDDED signer (Get-AuthenticodeSignature prefers a catalog signature when Windows has one for the file).
    $emb = $null
    try { $emb = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 ([System.Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($j.path)) } catch { }
    if ($emb) {
        $ch = New-Object System.Security.Cryptography.X509Certificates.X509Chain
        $ch.ChainPolicy.RevocationMode = 'NoCheck'
        $ch.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromMilliseconds(1)
        $ch.ChainPolicy.VerificationFlags = 'AllowUnknownCertificateAuthority,IgnoreNotTimeValid'
        [void]$ch.Build($emb)
        $chain = @($ch.ChainElements | ForEach-Object { $_.Certificate.Thumbprint })
    }
    $rec = [ordered]@{ path = $j.path; status = [string]$s.Status;
                       signer = if ($emb) { $emb.Thumbprint } else { $null };
                       status_signer = if ($s.SignerCertificate) { $s.SignerCertificate.Thumbprint } else { $null };
                       chain = $chain }
    $out.Add(($rec | ConvertTo-Json -Compress))
}
[System.IO.File]::WriteAllLines($OutFile, $out)
