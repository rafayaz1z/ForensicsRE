# LAB ONLY (G3, re-12): what Windows says about the files of a JSON list: status, stamping certificate, root certificates.
# powershell -NoProfile -ExecutionPolicy Bypass -File lab\oracle_stamps.ps1 OURS.json OUT.json
param($ours, $out)
Add-Type -AssemblyName System.Security
$rows = Get-Content $ours -Raw -Encoding UTF8 | ConvertFrom-Json
$res = foreach ($r in $rows) {
  $s = Get-AuthenticodeSignature -LiteralPath $r.path
  [pscustomobject]@{ path = $r.path; status = "$($s.Status)"; stamper = if ($s.TimeStamperCertificate) { $s.TimeStamperCertificate.GetNameInfo('SimpleName', $false) } else { $null } }
}
$roots = @(Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\AuthRoot | ForEach-Object Thumbprint | Sort-Object -Unique)
@{ files = @($res); roots = $roots } | ConvertTo-Json -Depth 4 | Out-File $out -Encoding utf8
