# LAB ONLY. Makes our own harmless Excel 4 (XLM) macro test files with the Excel of this PC, for the XLM reader (xlm-01).
#   powershell -NoProfile -ExecutionPolicy Bypass -File lab\make_xlm_samples.ps1 <output folder>
# Excel is started hidden with macros forced off (AutomationSecurity 3): formulas are only written into cells and saved,
# nothing is run. EXEC, CALL and REGISTER below name harmless things (calc.exe, GetTickCount) and never run.
param([Parameter(Mandatory = $true)][string]$Out)
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path $Out).Path

$common = @(
  '=ALERT("Hello from a test macro")',
  '=CHAR(72)&CHAR(105)&"!"',
  '=FORMULA("=1+2",R10C1)',
  '=SET.VALUE(B1,42)',
  '=IF(B1>40,GOTO(A8),HALT())',
  '=SUM(1,2.5,-3)*2^3/4%',
  '=CONCATENATE("a","b""c",TRUE,FALSE)',
  '=EXEC("calc.exe")',
  '=CALL("Kernel32","GetTickCount","J")',
  '=REGISTER("Kernel32","GetTickCount","J","Ticks",,1,9)',
  '=GET.WORKSPACE(1)',
  '=ROUND(AVERAGE(Sheet1!A1:B3),2)',
  '=MID("abcdef",2,3)&LEN("xyz")',
  '=NOW()<>TODAY()',
  '=ISNUMBER(SEARCH("x","box"))',
  '=WAIT(NOW()+"00:00:01")',
  '=FOPEN("test.txt",3)',
  '=FWRITELN(1,"line")',
  '=GET.CELL(5,A1)',
  '=RETURN()'
)

function New-Book([string]$name, [int]$format, [int]$visible, [bool]$autoOpen, [string[]]$formulas, [string]$sheetName) {
  $xl = New-Object -ComObject Excel.Application
  try {
    $xl.Visible = $false
    $xl.DisplayAlerts = $false
    $xl.AutomationSecurity = 3          # msoAutomationSecurityForceDisable: no macro runs
    $wb = $xl.Workbooks.Add()
    $wb.RemovePersonalInformation = $true   # release 1.0: Excel leaves the name of the person out of the file
    $wb.Worksheets.Item(1).Name = "Sheet1"
    $wb.Worksheets.Item(1).Range("A1").Value2 = 7
    $wb.Worksheets.Item(1).Range("B3").Value2 = "plain cell"
    if ($formulas.Count -gt 0) {
      $ms = $wb.Excel4MacroSheets.Add()
      $ms.Name = $sheetName
      for ($i = 0; $i -lt $formulas.Count; $i++) { $ms.Cells.Item($i + 1, 1).Formula = $formulas[$i] }
      $ms.Cells.Item(1, 3).Value2 = "a label on the macro sheet"
      if ($autoOpen) { [void]$wb.Names.Add("Auto_Open", "=$($sheetName)!`$A`$1") }
      $ms.Visible = $visible            # -1 shown, 0 hidden, 2 very hidden
    }
    $path = Join-Path $Out $name
    $wb.SaveAs($path, $format)
    $wb.Close($false)
    Write-Output "made $name"
  } finally {
    $xl.Quit()
    [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($xl)
  }
}

New-Book "xlm-plain.xls"        56 -1 $false @()      "Macro1"
New-Book "xlm-basic.xls"        56 -1 $true  $common  "Macro1"
New-Book "xlm-hidden.xls"       56  0 $true  $common  "Macro1"
New-Book "xlm-veryhidden.xls"   56  2 $true  $common  "Data"
New-Book "xlm-noauto.xls"       56 -1 $false $common[0..5] "Macro1"
New-Book "xlm-basic.xlsm"       52 -1 $true  $common  "Macro1"
New-Book "xlm-veryhidden.xlsm"  52  2 $true  $common  "Data"
New-Book "xlm-basic.xlsb"       50 -1 $true  $common  "Macro1"
