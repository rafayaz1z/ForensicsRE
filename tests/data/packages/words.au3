; harmless lab program: every kind of word that a script can hold
#NoTrayIcon
Global Const $NAME = "lab ""quoted"" text", $BIG = 5000000000, $HALF = 0.5, $MINUS = -7
Global $list[3] = [1, 2, 3]
Enum $ONE = 1, $TWO
FileInstall("words-note.txt", @TempDir & "\forensicsre-note.txt", 1)
Func add(ByRef $a, $b = Default)
	Local $sum = $a + $b - 1 * 2 / 2 ^ 2
	If $sum > 3 And Not ($sum = 5) Then
		$sum += 1
	ElseIf $sum <> 4 Or $sum <= 1 Then
		$sum -= 1
	Else
		$sum *= 2
	EndIf
	If $b == "x" Then Return False
	Return $sum >= 2 ? $sum : Null
EndFunc
For $i = 0 To 2 Step 1
	$list[$i] = add($list[$i], $i)
	If $i = 1 Then ContinueLoop
Next
For $x In $list
	ConsoleWrite($x & @CRLF)
Next
Do
	$list[0] += 1
Until $list[0] > 9
While True
	ExitLoop
WEnd
Switch $list[1]
	Case 1 To 3
		ConsoleWrite(StringUpper("few"))
	Case Else
		ConsoleWrite("more")
EndSwitch
Select
	Case $list[2] < 5
		ConsoleWrite(Hex(255, 4))
EndSelect
Local $o = ObjCreate("Scripting.Dictionary")
With $o
	.Add("a", 1)
EndWith
ConsoleWrite("Ünïcödé Привет" & 0x1F & @CRLF)
Exit 0
