# How the P-code table of `forensicsre/engines/document/pcode.py` was made (re-25)

Microsoft does not publish the compiled form of VBA: MS-OVBA 2.3.4.3 calls it "implementation-specific and version-dependent". So the public
documents cover 0 opcodes. The table is our own work, made from samples only. No code and no table of another tool was read for it.

1. 58 public documents with macros, all under free licences (Apache-2.0, MIT, BSD-2; list in `docs/oracle/pcode-2026-12-19.txt`). Every one
   holds the source text and the compiled form of the same macros.
2. The compiled part of a module starts with `FE CA`, a number, the number of lines, then 12 bytes for each line (length and place).
   There are as many lines as in the source, so line n of one form belongs to line n of the other.
3. A line is a row of words of 2 bytes: low 10 bits the opcode, high 6 bits marks. Short lines give the first opcodes ("End Sub" is one word).
   With these, longer lines are solved: what is left over must be the operands. A layout is kept only when every line with it ends exactly.
4. Result: 31,025 of 31,025 different lines (76,158 in all) end exactly, with one table. 32-bit Office uses lower numbers after 0xAD, because it has
   no whole numbers of 8 bytes.
5. Names stand in the stream `_VBA_PROJECT`. The order in that table is the number in the line. Check: 104,795 of 104,795 names stand in the right source line.
6. The meaning of an opcode is the source construct that always comes with it.

Not known: opcodes that no sample uses, what the marks mean beyond those listed in the code, documents of Access, Office 97 to 2003 formats that are not among the samples.
