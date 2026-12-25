# LAB ONLY (Windows, rx-28): Excel 4 macro sheets of our own, typed into Excel through COM and saved as Excel 5.0/95 (BIFF5, FileFormat 39)
# and as Excel 97-2003 (BIFF8, FileFormat 56). Nothing is calculated or run: Excel is told not to calculate, and no macro is started.
# Answer key: the formula text Excel itself gives back for every cell (written next to each file as NAME.formulas.txt).
#   powershell -NoProfile -File lab\xlm5_samples.ps1 OUTFOLDER
param([string]$Out)
New-Item -ItemType Directory -Force $Out | Out-Null
$xl = New-Object -ComObject Excel.Application
$xl.Visible = $false; $xl.DisplayAlerts = $false; $xl.EnableEvents = $false
$xl.AutomationSecurity = 3                                   # msoAutomationSecurityForceDisable: no macro may run
try {
    $wb = $xl.Workbooks.Add()
    $wb.RemovePersonalInformation = $true   # release 1.0: Excel leaves the name of the person out of the file
    $xl.Calculation = -4135                                 # xlCalculationManual
    $wb.Worksheets.Item(1).Name = "Data"
    $data = $wb.Worksheets.Item(1)
    $data.Range("A1").Value2 = "lab"; $data.Range("B2").Value2 = 42
    $m = $wb.Excel4MacroSheets.Add()
    $m.Name = "Macro1"
    $formulas = @(
        '=ALERT("rx28 lab",2)', '=CHAR(72)&CHAR(105)', '=A1+B$2*$C3', '=SUM(A1:B4)', '=Data!B2*2', '=Data!$A$1:$B$2',
        '=IF(A1>0,"yes","no")', '=CONCATENATE("a","b",CHAR(99))', '=MID("abcdef",2,3)', '=FORMULA("=1+1",A20)',
        '=SET.VALUE(B20,5)', '=GOTO(A1)', '=SUM({1,2;3,4})', '=-A1%', '=ROUND(PI(),2)', '=LEN("tab")', '="text with ""quotes"""',
        '=TRUE', '=#N/A', '=NOW()', '=INDEX({"ab","c";TRUE,#N/A},1,2)', '=RETURN()')
    $r = 1
    foreach ($f in $formulas) { $m.Cells.Item($r, 1).Formula = $f; $r++ }
    $wb.Names.Add("Auto_Open", "=Macro1!`$A`$1") | Out-Null
    foreach ($kind in @(@("biff5", 39), @("biff8", 56))) {
        $path = Join-Path $Out ("xlm-" + $kind[0] + ".xls")
        $wb.SaveAs($path, $kind[1])
        $lines = @()
        $used = $m.UsedRange
        foreach ($c in $used.Cells) { if ($c.HasFormula) { $lines += ($c.Address($false, $false) + "`t" + $c.Formula) } }
        $lines | Out-File -Encoding utf8 ($path + ".formulas.txt")
        "$path $((Get-Item $path).Length) bytes, $($lines.Count) formulas"
    }
    $wb.Close($false)

    # A second book: hidden and very hidden macro sheets, a sheet name outside ASCII, a defined name used in a formula, text and number
    # cells, and a filled range (Excel may keep it as one shared formula). The risky names are only text in our own file: nothing is run.
    $wb = $xl.Workbooks.Add()
    $wb.RemovePersonalInformation = $true   # release 1.0: Excel leaves the name of the person out of the file
    $xl.Calculation = -4135
    $d = $wb.Worksheets.Item(1); $d.Name = "Donn" + [char]0xE9 + "es"
    $d.Range("A1").Value2 = "notepad.exe"; $d.Range("B1").Value2 = 7
    $m = $wb.Excel4MacroSheets.Add(); $m.Name = "Mac Hidden"
    $v = $wb.Excel4MacroSheets.Add(); $v.Name = "Deep"
    $wb.Names.Add("Target", "='" + $d.Name + "'!`$A`$1") | Out-Null
    $wb.Names.Add("Auto_Open", "='Mac Hidden'!`$A`$1") | Out-Null
    $m.Range("A1").Formula = '=EXEC(Target)'
    $m.Range("A2").Formula = "='" + $d.Name + "'!B1+1"
    $m.Range("A3").Formula = '=CALL("Kernel32","GetTickCount","J")'
    $m.Range("A4").Formula = '=REGISTER("Kernel32","Sleep","JJ","Nap",,1,9)'
    $m.Range("A5").Formula = '=FOPEN("rx28.txt",3)'
    $m.Range("A6").Formula = '=RUN(Deep!$A$1)'
    $m.Range("A7").Formula = '=HALT()'
    $m.Range("B1").Value2 = "plain text"; $m.Range("B2").Value2 = 3.25
    $m.Range("C1:C6").Formula = '=B1*2'
    $v.Range("A1").Formula = '=ON.TIME(NOW()+"00:00:05","Deep!A2")'
    $v.Range("A2").Formula = '=SUM(Deep!A1:A1,-1)'
    $v.Range("A3").Formula = '=RETURN()'
    $m.Visible = 0; $v.Visible = 2
    foreach ($kind in @(@("biff5", 39), @("biff8", 56))) {
        $path = Join-Path $Out ("xlm-hidden-" + $kind[0] + ".xls")
        $wb.SaveAs($path, $kind[1])
        $lines = @()
        foreach ($sh in @($m, $v)) { foreach ($c in $sh.UsedRange.Cells) { if ($c.HasFormula) { $lines += ($sh.Name + "!" + $c.Address($false, $false) + "`t" + $c.Formula) } } }
        $lines | Out-File -Encoding utf8 ($path + ".formulas.txt")
        "$path $((Get-Item $path).Length) bytes, $($lines.Count) formulas"
    }
    $wb.Close($false)
} finally { $xl.Quit(); [System.Runtime.InteropServices.Marshal]::ReleaseComObject($xl) | Out-Null }
