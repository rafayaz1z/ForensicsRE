# Lab only: compare an exported findings CSV with findings.jsonl, using only PowerShell's own readers.
# Differences that the export makes on purpose (leading ', [U+XXXX] codes, cut cells) are counted on their own.
param([string]$CaseDir, [string]$Csv)
$rows = @(Import-Csv -Path $Csv -Encoding UTF8)
$src = @(Get-Content -Path (Join-Path $CaseDir 'findings.jsonl') -Encoding UTF8 | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
$same = 0; $marked = 0; $wrong = 0
for ($i = 0; $i -lt $src.Count; $i++) {
    $r = $rows[$i]; $s = $src[$i]
    $pairs = @(@($r.finding_id, $s.id), @($r.title, $s.title), @($r.detail, $s.detail), @($r.severity, $s.severity), @($r.confidence, $s.confidence),
        @($r.source, $s.source), @($r.evidence_id, $s.evidence_id), @($r.location, $s.location), @($r.not_checked, ($s.not_checked -join "`n")), @($r.tags, ($s.tags -join '; ')))
    foreach ($p in $pairs) {
        $a = [string]$p[0]; $b = ([string]$p[1]) -replace "`r`n", "`n"
        if ($a -ceq $b) { $same++ }
        elseif ($a -ceq ("'" + $b) -or $a -match '\[U\+[0-9A-F]{4,6}\]|characters left out' -or ($a -eq 'not recorded' -and $b -eq '')) { $marked++ }
        else { $wrong++; "DIFFERENT in $($s.id): [$a] / [$b]" }
    }
}
"rows $($rows.Count) of $($src.Count); fields equal $same, marked on purpose $marked, different $wrong"
