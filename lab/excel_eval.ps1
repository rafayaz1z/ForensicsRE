# LAB ONLY (xlm-03): Excel works out plain text expressions (MID, LOWER, CHAR, &): a third answer key for the rebuilt text
# where XLMMacroDeobfuscator stops. Only worksheet functions on constants are given; no workbook is opened, nothing is run.
#   powershell -NoProfile -ExecutionPolicy Bypass -File lab\excel_eval.ps1 <file with one expression per line>
param([Parameter(Mandatory = $true)][string]$File)
$ErrorActionPreference = "Stop"
$xl = New-Object -ComObject Excel.Application
try {
  $xl.Visible = $false
  $xl.AutomationSecurity = 3
  foreach ($e in [IO.File]::ReadAllLines((Resolve-Path $File).Path)) { Write-Output "$e => $($xl.Evaluate($e))" }
} finally {
  $xl.Quit()
  [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($xl)
}
