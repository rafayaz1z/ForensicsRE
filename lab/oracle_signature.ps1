# Lab answer key for the signature check (G3): what Windows itself says about signatures. Reads files only, runs none.
# Usage: powershell -NoProfile -File lab\oracle_signature.ps1 -Out FILE [-Copies FOLDER] [-Max 1500]
param([string]$Out, [string]$Copies = "", [int]$Max = 1500)
if ($Copies) { $files = Get-ChildItem -LiteralPath $Copies -File }
else {
    $files = Get-ChildItem -Path "C:\Windows\System32", "C:\Program Files", "C:\Program Files (x86)" -Recurse -File -Include *.exe, *.dll, *.sys -ErrorAction SilentlyContinue |
        Where-Object { $_.Length -lt 30MB } | Get-Random -Count ($Max * 4) -SetSeed 1217
}
$n = 0
$lines = foreach ($f in $files) {
    $s = Get-AuthenticodeSignature -LiteralPath $f.FullName
    if ($Copies -or $s.SignatureType -eq "Authenticode") {
        $cn = if ($s.SignerCertificate) { $s.SignerCertificate.GetNameInfo("SimpleName", $false) } else { "" }
        "{0}`t{1}`t{2}`t{3}" -f $s.SignatureType, $s.Status, $cn, $f.FullName
        $n++; if (-not $Copies -and $n -ge $Max) { break }
    }
}
[IO.File]::WriteAllLines($Out, [string[]]$lines, (New-Object Text.UTF8Encoding $false))
