# LAB ONLY. Asks the Excel of this PC how it stores each Excel 4 macro function: every name of lab\xlm_names.txt is
# written into a cell of a macro sheet with 0 to 6 arguments (the first count Excel accepts), and the book is saved
# as .xls. lab\make_xlm_table.py then reads the function numbers from those files with our own reader.
# Excel runs hidden with macros forced off (AutomationSecurity 3) and manual calculation: formulas are only stored.
# A few names make Excel stop while it stores them (=CALLER() did on 2026-12-21): such a name is logged as
# "stopped Excel" and left out, a new Excel is started, and the same part is written again without it.
#   powershell -NoProfile -ExecutionPolicy Bypass -File lab\make_xlm_table.ps1 <names file> <output folder>
param([Parameter(Mandatory = $true)][string]$Names, [Parameter(Mandatory = $true)][string]$Out, [string]$Arg = "1")
# -Arg A1: arguments are a cell reference (for names Excel refuses with numbers, such as GOTO or SET.VALUE).
$ErrorActionPreference = "Stop"
$list = [System.Collections.ArrayList]@((Get-Content $Names -Raw).Split(" `r`n", [System.StringSplitOptions]::RemoveEmptyEntries))
New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path $Out).Path
$log = Join-Path $Out "progress.txt"
$start = 0
$part = 1
$PART_SIZE = 60
while ($start -lt $list.Count) {
  $xl = New-Object -ComObject Excel.Application
  $xl.Visible = $false
  $xl.DisplayAlerts = $false
  $xl.AutomationSecurity = 3
  $wb = $xl.Workbooks.Add()
  $xl.Calculation = -4135
  $ms = $wb.Excel4MacroSheets.Add()
  $ms.Name = "Table"
  $row = 1
  $dead = $null
  $i = $start
  while ($i -lt $list.Count -and $i -lt $start + $PART_SIZE -and $null -eq $dead) {
    $name = $list[$i]
    $done = $false
    for ($n = 0; $n -le 6 -and -not $done -and $null -eq $dead; $n++) {
      $formula = "=" + $name + "(" + ((@($Arg) * $n) -join ",") + ")"
      try {
        $ms.Cells.Item($row, 1).Formula = $formula
        $ms.Cells.Item($row, 2).Value2 = "$name $n"
        $done = $true
      } catch {
        if ($_.Exception.Message -match "0x800706B[AE]") { $dead = $i; Add-Content -Path $log -Value "$name $n stopped Excel: left out" -Encoding ascii }
      }
    }
    if ($done) { $row++ } elseif ($null -eq $dead) { Add-Content -Path $log -Value "$name refused with 0 to 6 arguments" -Encoding ascii }
    $i++
  }
  if ($null -eq $dead) {
    $wb.SaveAs((Join-Path $Out ("table-{0:D2}.xls" -f $part)), 56)
    $wb.Close($false)
    $xl.Quit()
    Add-Content -Path $log -Value ("part {0}: names {1} to {2} stored" -f $part, $start, ($i - 1)) -Encoding ascii
    $part++
    $start = $i
  } else {
    $list.RemoveAt($dead)            # write the same part again without that name
  }
  [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($xl)
  $xl = $null
  [GC]::Collect()
  Start-Sleep -Milliseconds 500
}
Write-Output "done: $($part - 1) parts; see $log"
