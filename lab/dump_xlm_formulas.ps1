# LAB ONLY (xlm-03): the formulas of every Excel 4 macro sheet as Excel itself reads them back, for lab/oracle_xlm_rebuild.py.
#   powershell -NoProfile -ExecutionPolicy Bypass -File lab\dump_xlm_formulas.ps1 <file> <output text file>
# Excel is started hidden with macros forced off (AutomationSecurity 3); opening a workbook by automation does not start
# Auto_Open either. Nothing is run or saved. Output lines: sheet TAB cell TAB formula (UTF-8).
param([Parameter(Mandatory = $true)][string]$File, [Parameter(Mandatory = $true)][string]$Out)
$ErrorActionPreference = "Stop"
$File = (Resolve-Path $File).Path
$xl = New-Object -ComObject Excel.Application
$lines = New-Object System.Collections.Generic.List[string]
try {
  $xl.Visible = $false
  $xl.DisplayAlerts = $false
  $xl.AutomationSecurity = 3
  $wb = $xl.Workbooks.Open($File, 0, $true)          # no link updates, read-only
  foreach ($ms in $wb.Excel4MacroSheets) {
    foreach ($c in $ms.UsedRange.Cells) {
      if ($c.HasFormula) { $lines.Add("$($ms.Name)`t$($c.Address($false, $false))`t$($c.Formula)") }
    }
  }
  $wb.Close($false)
} finally {
  $xl.Quit()
  [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($xl)
}
[IO.File]::WriteAllLines($Out, $lines, (New-Object System.Text.UTF8Encoding $false))
Write-Output "$($lines.Count) formulas"
