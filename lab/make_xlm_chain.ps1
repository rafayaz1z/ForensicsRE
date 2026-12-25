# LAB ONLY (xlm-03). Makes our own harmless Excel 4 test files with text built from pieces (CHAR chains, & joins, FORMULA and
# SET.VALUE chains), array constants, a shared formula and a shared string, in .xls, .xlsm and .xlsb.
#   powershell -NoProfile -ExecutionPolicy Bypass -File lab\make_xlm_chain.ps1 <output folder>
# Excel is started hidden with macros forced off (AutomationSecurity 3): formulas are only written into cells and saved,
# nothing is run. The built texts are harmless words and ALERT or GET.WORKSPACE formulas.
param([Parameter(Mandatory = $true)][string]$Out)
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path $Out).Path

$column_a = @(
  '=CHAR(104)&CHAR(101)&CHAR(108)&CHAR(108)&CHAR(111)',
  '=SET.VALUE(B1,"note"&"."&"txt")',
  '=FORMULA("=ALERT("""&A1&" "&B1&""")",A20)',
  '=FORMULA(CHAR(61)&"GET.WORKSPACE(1)",A21)',
  '=SET.VALUE(B2,CHAR(C1)&CHAR(C2)&CHAR(C3)&CHAR(C4))',
  '=ALERT(MID("xxsecretxx",3,6)&LOWER("ABC"))',
  '=SUM({1,2;3,4})',
  '=INDEX({"a","b","c"},2)',
  '=ALERT(E1&E2&E3&E4)',
  '=ALERT(Sheet1!B3)',
  '=ALERT(F1&" "&B2)',
  '=INDEX({TRUE,#N/A,1.5,"x"},1,4)',
  '=SUM({-1,2.5})',
  '=ALERT(G1&G2&H3)',
  '=RETURN()'
)

function New-Chain([string]$name, [int]$format, [string[]]$column_a) {
  $xl = New-Object -ComObject Excel.Application
  try {
    $xl.Visible = $false
    $xl.DisplayAlerts = $false
    $xl.AutomationSecurity = 3          # msoAutomationSecurityForceDisable: no macro runs
    $wb = $xl.Workbooks.Add()
    $wb.RemovePersonalInformation = $true   # release 1.0: Excel leaves the name of the person out of the file
    $wb.Worksheets.Item(1).Name = "Sheet1"
    $wb.Worksheets.Item(1).Range("B3").Value2 = "plain cell"
    $ms = $wb.Excel4MacroSheets.Add()
    $ms.Name = "Macro1"
    for ($i = 0; $i -lt $column_a.Count; $i++) { $ms.Cells.Item($i + 1, 1).Formula = $column_a[$i] }
    $c = 116, 101, 115, 116
    $d = 119, 111, 114, 107
    for ($i = 0; $i -lt 4; $i++) { $ms.Cells.Item($i + 1, 3).Value2 = $c[$i]; $ms.Cells.Item($i + 1, 4).Value2 = $d[$i] }
    $ms.Range("E1:E4").Formula = "=CHAR(D1)"          # one formula for four cells: Excel keeps it as a shared formula
    $ms.Range("F1").Value2 = "shared text one"
    $ms.Range("G1").Formula = '=CHAR(D1)&"x"'
    [void]$ms.Range("G1").AutoFill($ms.Range("G1:G4"))   # AutoFill: Excel keeps a shared formula in .xls and .xlsb too
    $ms.Range("H1").Formula = '=D1+$D$2'
    [void]$ms.Range("H1").Copy($ms.Range("H2:H4"))
    [void]$wb.Names.Add("Auto_Open", "=Macro1!`$A`$1")
    $path = Join-Path $Out $name
    $wb.SaveAs($path, $format)
    $wb.Close($false)
    Write-Output "made $name"
  } finally {
    $xl.Quit()
    [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($xl)
  }
}

New-Chain "xlm-chain.xls"  56 $column_a
New-Chain "xlm-chain.xlsm" 52 $column_a
New-Chain "xlm-chain.xlsb" 50 $column_a
# For the answer key only: XLMMacroDeobfuscator 0.2.7 stops at array constants, so the same book with them made plain.
$plain = $column_a | ForEach-Object { if ($_ -match '\{') { '=1+1' } else { $_ } }
New-Chain "xlm-chain-plain.xls"  56 $plain
New-Chain "xlm-chain-plain.xlsm" 52 $plain
New-Chain "xlm-chain-plain.xlsb" 50 $plain
