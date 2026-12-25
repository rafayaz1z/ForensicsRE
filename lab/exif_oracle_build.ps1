# LAB ONLY (session 2026-12-13, task 1d). EXIF oracle with Windows' own picture library (System.Drawing / GDI+).
# Builds 20 small JPEG files (64x48) in the folder -Dir: each gets EXIF property items set through
# System.Drawing.Imaging.PropertyItem (Make 0x010F, Model 0x0110, Software 0x0131, DateTime 0x0132,
# DateTimeOriginal 0x9003, Orientation 0x0112 and, where GDI+ accepts it, GPS latitude/longitude 0x0001-0x0004),
# then saves it as JPEG so GDI+ writes the EXIF block itself. Afterwards every file is opened again (read-only
# stream) and what System.Drawing reads back is written as one JSON line per file to -Out.
# Writes only inside -Dir and -Out (both under lab\out). Never part of the product.
#   powershell -NoProfile -ExecutionPolicy Bypass -File lab\exif_oracle_build.ps1 -Dir lab\out\exif-oracle -Out lab\out\exif-oracle-drawing.jsonl
param([Parameter(Mandatory = $true)][string]$Dir, [Parameter(Mandatory = $true)][string]$Out)
Add-Type -AssemblyName System.Drawing
$Dir = [System.IO.Path]::GetFullPath($Dir)
$Out = [System.IO.Path]::GetFullPath($Out)
if (-not (Test-Path $Dir)) { New-Item -ItemType Directory -Path $Dir | Out-Null }

function New-Item-Prop([int]$id, [int16]$type, [byte[]]$value) {
    $p = [System.Runtime.Serialization.FormatterServices]::GetUninitializedObject([System.Drawing.Imaging.PropertyItem])
    $p.Id = $id; $p.Type = $type; $p.Len = $value.Length; $p.Value = $value
    return $p
}
function Ascii([string]$s) { return [System.Text.Encoding]::ASCII.GetBytes($s + [char]0) }
function Short([int]$v) { return [System.BitConverter]::GetBytes([uint16]$v) }
function Rationals([int[]]$pairs) {
    $out = New-Object System.Collections.Generic.List[byte]
    foreach ($v in $pairs) { $out.AddRange([System.BitConverter]::GetBytes([uint32]$v)) }
    return $out.ToArray()
}

$makes = "Canon", "NIKON CORPORATION", "SONY", "FUJIFILM", "Apple", "samsung", "Google", "OLYMPUS IMAGING CORP.",
         "Panasonic", "RICOH IMAGING COMPANY, LTD.", "Leica Camera AG", "HUAWEI", "Xiaomi", "OnePlus", "Hasselblad",
         "PENTAX", "GoPro", "DJI", "Motorola", "Nokia"
$models = "Canon EOS R5", "NIKON Z 6_2", "ILCE-7M4", "X-T5", "iPhone 15 Pro", "SM-S918B", "Pixel 8", "E-M1MarkIII",
          "DC-GH6", "GR III", "LEICA Q2", "ELS-NX9", "2211133G", "CPH2449", "X2D 100C", "K-3 Mark III", "HERO12 Black",
          "FC3582", "moto g84", "Nokia G42"
$soft = "GIMP 2.10.36", "Adobe Photoshop 25.0 (Windows)", "Ver.1.00", "Digital Camera X-T5 Ver2.00", "17.1",
        "S918BXXU1AWBD", "HDR+ 1.0.540104767zd", "Version 1.4", "Ver.1.2", "GR Firmware 1.70", "1.0.0",
        "ELS-NX9 2.0.0.150", "MIUI 14", "CPH2449_13.1", "Phocus 4.0", "K-3 III Ver 1.40", "HD12.01.01.10.00",
        "10.00.0002", "T1TD33.3-8", "00WW_2_270"
$lines = New-Object System.Collections.Generic.List[string]
for ($i = 0; $i -lt 20; $i++) {
    $name = "exif-{0:D2}.jpg" -f ($i + 1)
    $path = Join-Path $Dir $name
    $bmp = New-Object System.Drawing.Bitmap 64, 48
    try {
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.Clear([System.Drawing.Color]::FromArgb(40 + $i * 9, 120, 200 - $i * 7)); $g.Dispose()
        $dt = "{0:D4}:{1:D2}:{2:D2} {3:D2}:{4:D2}:{5:D2}" -f (2001 + $i), (($i % 12) + 1), (($i * 3 % 28) + 1), ($i % 24), ($i * 7 % 60), ($i * 11 % 60)
        $dto = "{0:D4}:{1:D2}:{2:D2} {3:D2}:{4:D2}:{5:D2}" -f (2000 + $i), (12 - ($i % 12)), (($i * 5 % 28) + 1), (23 - $i), ($i * 13 % 60), ($i * 17 % 60)
        $props = @(
            (New-Item-Prop 0x010F 2 (Ascii $makes[$i])),
            (New-Item-Prop 0x0110 2 (Ascii $models[$i])),
            (New-Item-Prop 0x0131 2 (Ascii $soft[$i])),
            (New-Item-Prop 0x0132 2 (Ascii $dt)),
            (New-Item-Prop 0x9003 2 (Ascii $dto)),
            (New-Item-Prop 0x0112 3 (Short (($i % 8) + 1))))
        if ($i % 2 -eq 0) {                       # GPS on every second file (synthetic coordinates)
            $props += (New-Item-Prop 0x0000 1 ([byte[]](2, 2, 0, 0)))
            $props += (New-Item-Prop 0x0001 2 (Ascii $(if ($i % 4 -eq 0) { "N" } else { "S" })))
            $props += (New-Item-Prop 0x0002 5 (Rationals @((10 + $i), 1, (20 + $i), 1, (3000 + $i * 37), 100)))
            $props += (New-Item-Prop 0x0003 2 (Ascii $(if ($i % 3 -eq 0) { "E" } else { "W" })))
            $props += (New-Item-Prop 0x0004 5 (Rationals @((100 + $i), 1, (40 - $i), 1, (1500 + $i * 11), 100)))
        }
        $setErrors = @()
        foreach ($p in $props) {
            try { $bmp.SetPropertyItem($p) } catch { $setErrors += ("0x{0:X4}" -f $p.Id) }
        }
        $bmp.Save($path, [System.Drawing.Imaging.ImageFormat]::Jpeg)
    } finally { $bmp.Dispose() }

    $rec = [ordered]@{ file = $name; set_errors = $setErrors; written = [ordered]@{
        Make = $makes[$i]; Model = $models[$i]; Software = $soft[$i]; DateTime = $dt; DateTimeOriginal = $dto;
        Orientation = ($i % 8) + 1; gps = ($i % 2 -eq 0) } }
    $stream = $null; $img = $null
    try {
        $stream = [System.IO.File]::OpenRead($path)
        $img = [System.Drawing.Image]::FromStream($stream, $false, $false)
        $back = [ordered]@{ width = $img.Width; height = $img.Height }
        foreach ($p in $img.PropertyItems) {
            $key = "0x{0:X4}" -f $p.Id
            if ($p.Type -eq 2) { $back[$key] = [System.Text.Encoding]::ASCII.GetString($p.Value).TrimEnd([char]0) }
            elseif ($p.Type -eq 3) { $back[$key] = [int][System.BitConverter]::ToUInt16($p.Value, 0) }
            elseif ($p.Type -eq 5) {
                $vals = @(); for ($k = 0; $k + 7 -lt $p.Value.Length; $k += 8) {
                    $vals += ,@([System.BitConverter]::ToUInt32($p.Value, $k), [System.BitConverter]::ToUInt32($p.Value, $k + 4)) }
                $back[$key] = $vals
            }
        }
        $rec.read_back = $back; $rec.status = "ok"
    } catch { $rec.status = "error"; $rec.error = $_.Exception.GetType().Name }
    finally { if ($img) { $img.Dispose() }; if ($stream) { $stream.Dispose() } }
    $lines.Add(($rec | ConvertTo-Json -Compress -Depth 6))
}
$utf8 = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllLines($Out, $lines, $utf8)
"wrote $($lines.Count) files and lines to $Out"
