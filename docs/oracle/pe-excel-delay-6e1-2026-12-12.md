Oracle: pefile 2024.8.26, MAX_IMPORT_SYMBOLS 100000

### C:/Program Files/Microsoft Office/root/Office16/EXCEL.EXE

SHA-256 `e19a5ad31aaf6adaf351eb6bacd346373d80e372a26daa3f1fe880f285428555`, 81610040 bytes

| Field | Result | Ours | pefile |
|---|---|---|---|
| machine | PASS | 34404 | 34404 |
| number_of_sections | PASS | 10 | 10 |
| timestamp | PASS | 1796051958 | 1796051958 |
| characteristics | PASS | 34 | 34 |
| magic | PASS | 523 | 523 |
| entry_point | PASS | 148960 | 148960 |
| image_base | PASS | 5368709120 | 5368709120 |
| subsystem | PASS | 2 | 2 |
| dll_characteristics | PASS | 49504 | 49504 |
| size_of_image | PASS | 81702912 | 81702912 |
| size_of_headers | PASS | 1024 | 1024 |
| checksum_field | PASS | 81661300 | 81661300 |
| data_directories | PASS | 16 items | 16 items |
| sections | PASS | 10 items | 10 items |
| section_entropy | PASS | 10 items | 10 items |
| imports | PASS | 17 items | 17 items |
| delay_imports | **FAIL** | 48 items | 48 items; first differences: [(19, ('OLEAUT32.dll', [(None, 4), (None, 7), (None, 6), (None, 8), (None, 9), (None, 2), (None, 11), (None, 12), (None, 15), (None, 23), (None, 24), (None, 16), (None, 20), (None, 19), (None, 25), (None, 17), (None, 77), (None, 27), (None, 26), (None, 10), (None, 200), (None, 201), (None, 149), (None, 18), (None, 411), (None, 22), (None, 21), (None, 147), (None, 5), (None, 150), (None, 148), (None, 39), (None, 420), (None, 161), (None, 163), (None, 33), (None, 34), (None, 162), (None, 202), (None, 184), (None, 330), (None, 331), (None, 332), (None, 185), (None, 71)]), ('OLEAUT32.dll', [('SysAllocStringLen', None), ('SysStringLen', None), ('SysFreeString', None), ('VariantInit', None), ('VariantClear', None), ('SysAllocString', None), ('VariantCopyInd', None), ('VariantChangeType', None), ('SafeArrayCreate', None), ('SafeArrayAccessData', None), ('SafeArrayUnaccessData', None), ('SafeArrayDestroy', None), ('SafeArrayGetLBound', None), ('SafeArrayGetUBound', None), ('SafeArrayGetElement', None), ('SafeArrayGetDim', None), ('SafeArrayGetVartype', None), ('SafeArrayCopy', None), ('SafeArrayPutElement', None), ('VariantCopy', None), ('GetErrorInfo', None), ('SetErrorInfo', None), ('SysStringByteLen', None), ('SafeArrayGetElemsize', None), ('SafeArrayCreateVector', None), ('SafeArrayUnlock', None), ('SafeArrayLock', None), ('VariantChangeTypeEx', None), ('SysReAllocStringLen', None), ('SysAllocStringByteLen', None), ('SafeArrayPtrOfIndex', None), ('SafeArrayDestroyData', None), ('OleCreateFontIndirect', None), ('LoadTypeLib', None), ('RegisterTypeLib', None), ('RegisterActiveObject', None), ('RevokeActiveObject', None), ('LoadRegTypeLib', None), ('CreateErrorInfo', None), ('SystemTimeToVariantTime', None), ('VarDateFromUdate', None), ('VarUdateFromDate', None), ('GetAltMonthNames', None), ('VariantTimeToSystemTime', None), ('VarR4FromR8', None)]))] |
| imphash | PASS | 'ee5b6eca10e88db035a0ae1731f14c93' | 'ee5b6eca10e88db035a0ae1731f14c93' |
| exports | PASS | 9 items | 9 items |
| certificate_present | PASS | True | True |
| overlay_offset | PASS | 81588736 | 81588736 |
| is_dotnet | PASS | False | False |
| resources | PASS | 1227 items | 1227 items |
| pdb_path | **FAIL** | 'D:\\dbs\\el\\omr\\Target\\x64\\ship\\postc2r\\x-none\\excel.pdb' | 'D:\\dbs\\el\\omr\\Target\\x64\\ship\\postc2r\\x-none\\excel.pdb\x000000000000000000000000... |

#### imports: per library

| # | Library (ours) | Library (pefile) | Ours | pefile | Differing entries | of which G2 |
|---|---|---|---|---|---|---|
| 1 | AppVIsvSubsystems64.dll | AppVIsvSubsystems64.dll | 1 | 1 | 0 | 0 |
| 2 | KERNEL32.dll | KERNEL32.dll | 217 | 217 | 0 | 0 |
| 3 | VCRUNTIME140.dll | VCRUNTIME140.dll | 22 | 22 | 0 | 0 |
| 4 | VCRUNTIME140_1.dll | VCRUNTIME140_1.dll | 1 | 1 | 0 | 0 |
| 5 | MSVCP140.dll | MSVCP140.dll | 156 | 156 | 0 | 0 |
| 6 | MSVCP140_ATOMIC_WAIT.dll | MSVCP140_ATOMIC_WAIT.dll | 3 | 3 | 0 | 0 |
| 7 | api-ms-win-crt-heap-l1-1-0.dll | api-ms-win-crt-heap-l1-1-0.dll | 5 | 5 | 0 | 0 |
| 8 | api-ms-win-crt-runtime-l1-1-0.dll | api-ms-win-crt-runtime-l1-1-0.dll | 26 | 26 | 0 | 0 |
| 9 | api-ms-win-crt-stdio-l1-1-0.dll | api-ms-win-crt-stdio-l1-1-0.dll | 24 | 24 | 0 | 0 |
| 10 | api-ms-win-crt-string-l1-1-0.dll | api-ms-win-crt-string-l1-1-0.dll | 35 | 35 | 0 | 0 |
| 11 | api-ms-win-crt-multibyte-l1-1-0.dll | api-ms-win-crt-multibyte-l1-1-0.dll | 1 | 1 | 0 | 0 |
| 12 | api-ms-win-crt-convert-l1-1-0.dll | api-ms-win-crt-convert-l1-1-0.dll | 20 | 20 | 0 | 0 |
| 13 | api-ms-win-crt-math-l1-1-0.dll | api-ms-win-crt-math-l1-1-0.dll | 23 | 23 | 0 | 0 |
| 14 | api-ms-win-crt-filesystem-l1-1-0.dll | api-ms-win-crt-filesystem-l1-1-0.dll | 5 | 5 | 0 | 0 |
| 15 | api-ms-win-crt-utility-l1-1-0.dll | api-ms-win-crt-utility-l1-1-0.dll | 2 | 2 | 0 | 0 |
| 16 | api-ms-win-crt-time-l1-1-0.dll | api-ms-win-crt-time-l1-1-0.dll | 5 | 5 | 0 | 0 |
| 17 | api-ms-win-crt-locale-l1-1-0.dll | api-ms-win-crt-locale-l1-1-0.dll | 5 | 5 | 0 | 0 |

Libraries: ours 17, pefile 17. Functions: ours 551, pefile 551. Differing entries: 0, of which G2: 0.

#### delay_imports: per library

| # | Library (ours) | Library (pefile) | Ours | pefile | Differing entries | of which G2 |
|---|---|---|---|---|---|---|
| 1 | ole32.dll | ole32.dll | 82 | 82 | 0 | 0 |
| 2 | ADVAPI32.dll | ADVAPI32.dll | 59 | 59 | 0 | 0 |
| 3 | MPR.dll | MPR.dll | 1 | 1 | 0 | 0 |
| 4 | Normaliz.dll | Normaliz.dll | 1 | 1 | 0 | 0 |
| 5 | OLEACC.dll | OLEACC.dll | 3 | 3 | 0 | 0 |
| 6 | SHELL32.dll | SHELL32.dll | 8 | 8 | 0 | 0 |
| 7 | SHLWAPI.dll | SHLWAPI.dll | 7 | 7 | 0 | 0 |
| 8 | UIAutomationCore.DLL | UIAutomationCore.DLL | 7 | 7 | 0 | 0 |
| 9 | USER32.dll | USER32.dll | 237 | 237 | 0 | 0 |
| 10 | UxTheme.dll | UxTheme.dll | 1 | 1 | 0 | 0 |
| 11 | VERSION.dll | VERSION.dll | 3 | 3 | 0 | 0 |
| 12 | WINHTTP.dll | WINHTTP.dll | 15 | 15 | 0 | 0 |
| 13 | WININET.dll | WININET.dll | 1 | 1 | 0 | 0 |
| 14 | d2d1.dll | d2d1.dll | 3 | 3 | 0 | 0 |
| 15 | DWrite.dll | DWrite.dll | 1 | 1 | 0 | 0 |
| 16 | GDI32.dll | GDI32.dll | 138 | 138 | 0 | 0 |
| 17 | gdiplus.dll | gdiplus.dll | 23 | 23 | 0 | 0 |
| 18 | MSIMG32.dll | MSIMG32.dll | 1 | 1 | 0 | 0 |
| 19 | NInput.dll | NInput.dll | 10 | 10 | 0 | 0 |
| 20 | OLEAUT32.dll | OLEAUT32.dll | 45 | 45 | 45 | 45 |
| 21 | api-ms-win-core-winrt-string-l1-1-0.dll | api-ms-win-core-winrt-string-l1-1-0.dll | 1 | 1 | 0 | 0 |
| 22 | api-ms-win-core-winrt-l1-1-0.dll | api-ms-win-core-winrt-l1-1-0.dll | 1 | 1 | 0 | 0 |
| 23 | srpapi.dll | srpapi.dll | 4 | 4 | 0 | 0 |
| 24 | WindowsCodecs.dll | WindowsCodecs.dll | 1 | 1 | 0 | 0 |
| 25 | WTSAPI32.dll | WTSAPI32.dll | 2 | 2 | 0 | 0 |
| 26 | RstrtMgr.DLL | RstrtMgr.DLL | 4 | 4 | 0 | 0 |
| 27 | osf.dll | osf.dll | 2 | 2 | 0 | 0 |
| 28 | osf99.dll | osf99.dll | 27 | 27 | 0 | 0 |
| 29 | osfui.dll | osfui.dll | 13 | 13 | 0 | 0 |
| 30 | osfshared.dll | osfshared.dll | 31 | 31 | 0 | 0 |
| 31 | Csi.dll | Csi.dll | 15 | 15 | 0 | 0 |
| 32 | officescr.dll | officescr.dll | 52 | 52 | 0 | 0 |
| 33 | RICHED20.dll | RICHED20.dll | 3 | 3 | 0 | 0 |
| 34 | msosvg.dll | msosvg.dll | 1 | 1 | 0 | 0 |
| 35 | biplat.dll | biplat.dll | 8 | 8 | 0 | 0 |
| 36 | chart.dll | chart.dll | 8 | 8 | 0 | 0 |
| 37 | gfx.dll | gfx.dll | 72 | 72 | 0 | 0 |
| 38 | igx.dll | igx.dll | 21 | 21 | 0 | 0 |
| 39 | oart.dll | oart.dll | 1920 | 1920 | 0 | 0 |
| 40 | oartodf.dll | oartodf.dll | 19 | 19 | 0 | 0 |
| 41 | Microsoft.Office.PolicyTips.dll | Microsoft.Office.PolicyTips.dll | 1 | 1 | 0 | 0 |
| 42 | MSO.dll | MSO.dll | 1737 | 1737 | 0 | 0 |
| 43 | Mso98Win32Client.dll | Mso98Win32Client.dll | 619 | 619 | 0 | 0 |
| 44 | mso40uiWin32Client.dll | mso40uiWin32Client.dll | 1244 | 1244 | 0 | 0 |
| 45 | Mso30Win32Client.dll | Mso30Win32Client.dll | 413 | 413 | 0 | 0 |
| 46 | Mso20Win32Client.dll | Mso20Win32Client.dll | 783 | 783 | 0 | 0 |
| 47 | OcsClientWin32.dll | OcsClientWin32.dll | 2 | 2 | 0 | 0 |
| 48 | Microsoft.Ink.Intelligence.TextInput.Skill.Win32.dll | Microsoft.Ink.Intelligence.TextInput.Skill.Win32.dll | 2 | 2 | 0 | 0 |

Libraries: ours 48, pefile 48. Functions: ours 7652, pefile 7652. Differing entries: 45, of which G2: 45.

Result: 22/24 fields match.

TOTAL MISMATCHES: 2
