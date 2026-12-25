# LAB ONLY. Oracle for the picture readers (session d task 3b): reads each file named in the list with
# .NET System.Drawing (Windows' own picture decoder, GDI+) and prints one JSON line per file: width, height and the
# EXIF items 0x010F Make, 0x0110 Model, 0x0132 DateTime, 0x9003 DateTimeOriginal (ASCII).
# Each file is opened through a read-only stream ([System.IO.File]::OpenRead); nothing is written except -Out.
#   powershell -NoProfile -ExecutionPolicy Bypass -File lab\oracle_drawing.ps1 -List lab\out\oracle-list.txt -Out lab\out\oracle-drawing.jsonl
param([Parameter(Mandatory = $true)][string]$List, [Parameter(Mandatory = $true)][string]$Out)
Add-Type -AssemblyName System.Drawing
$ids = @{ "271" = "Make"; "272" = "Model"; "306" = "DateTime"; "36867" = "DateTimeOriginal" }
$lines = New-Object System.Collections.Generic.List[string]
foreach ($path in [System.IO.File]::ReadAllLines($List)) {
    if (-not $path) { continue }
    $rec = [ordered]@{ path = $path }
    $stream = $null; $img = $null
    try {
        $stream = [System.IO.File]::OpenRead($path)
        $img = [System.Drawing.Image]::FromStream($stream, $false, $false)
        $rec.width = $img.Width; $rec.height = $img.Height
        foreach ($p in $img.PropertyItems) {
            $key = [string]$p.Id
            if ($ids.ContainsKey($key) -and $p.Type -eq 2) {
                $rec[$ids[$key]] = [System.Text.Encoding]::ASCII.GetString($p.Value).TrimEnd([char]0)
            }
        }
        $rec.status = "ok"
    } catch {
        $rec.status = "error"; $rec.error = $_.Exception.GetType().Name
    } finally {
        if ($img) { $img.Dispose() }
        if ($stream) { $stream.Dispose() }
    }
    $lines.Add(($rec | ConvertTo-Json -Compress))
}
$utf8 = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllLines($Out, $lines, $utf8)
"wrote $($lines.Count) lines to $Out"
