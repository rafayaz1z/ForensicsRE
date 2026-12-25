"""re-25 (gap G8): the compiled form (P-code) of macros next to the source. Built byte by byte; nothing is run."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import document_builders as make  # noqa: E402
from forensicsre.engines.document import examine, pcode  # noqa: E402

W = struct.Struct("<H").pack
# x = Twice(4) : MsgBox "hello world" : If x > 2 Then
NAMES = ["x", "Twice", "MsgBox", "CreateObject", "Run"]


def project_stream(names=NAMES, base=0x106, fixed=((0x52, "FALSE"),)):
    rows = b"".join(b"\0\0" + W(n - 1) + bytes([len(t), 0x80]) + bytes(6) + t.encode() for n, t in fixed)
    rows += b"".join(bytes([len(t), 4]) + t.encode() + b"\x12\x34\x10\x00" for t in names)
    return (b"\xcc\x61\xb5\x00" + bytes(40) + b"\x80\x00\x00\x00\x00\x00" + struct.pack("<HHHI", base + len(names), len(names) + len(fixed), base, len(rows))
            + rows + b"\x02\xff\xff\x01\x01")


def n(text, names=NAMES, base=0x106):
    return W((base + 1 + names.index(text)) * 2)


def text(s, op=0xB9):
    return W(op) + W(len(s)) + s.encode() + b"\0" * (len(s) & 1)


LINES = [W(0xAC) + W(4) + W(0x24) + n("Twice") + W(1) + W(0x27) + n("x"), b"", text("hello world") + W(0x41 | 16 << 10) + n("MsgBox") + W(1),
         W(0x20) + n("x") + W(0xAC) + W(2) + W(0x0A) + W(0x9C), W(0xBA) + W(0x27) + n("x"), W(0x6B)]


def compiled(lines=LINES):
    code, rows = b"", b""
    for line in lines:
        rows += struct.pack("<BBBBHHI", 0, 0x80, 0, 0, len(line), 0, len(code) if line else 0xFFFFFFFF)
        code += line
    return bytes(30) + b"\xfe\xca\x01\x00" + W(len(lines)) + rows + b"\xff\xff\xff\xff\x01\x01" + struct.pack("<I", len(code)) + code


def document(source, lines=LINES, **more):
    streams = make.project({"A": source}, compiled=compiled(lines), **more)
    streams["VBA/_VBA_PROJECT"] = project_stream()
    return examine.examine(make.ole(streams), "ole")


SOURCE = 'Sub T()\r\n x = Twice(4)\r\n MsgBox "hello world"\r\n If x > 2 Then\r\n x = False\r\n End If\r\nEnd Sub\r\n' + "'" + "=" * 300


class PcodeTests(unittest.TestCase):
    def test_names(self):
        names = pcode.Names(project_stream())
        self.assertEqual(names.own, NAMES)
        self.assertEqual(names.name(0x107 * 2), ("x", True))
        self.assertEqual(names.name(0x52 * 2), ("FALSE", True))
        self.assertEqual(names.name(0x25 * 2), ("CStr", True))
        self.assertEqual(names.name(0x200 * 2), ("name-512", False))
        self.assertEqual(names.name(0x01 * 2), ("built-in-word-1", False))
        with self.assertRaises(ValueError):
            pcode.Names(bytes(200))

    def test_lines(self):
        res = pcode.module(compiled(), pcode.Names(project_stream()))
        self.assertEqual(res["steps"], [["number 4", "get-with-arguments Twice (1)", "store x"], [], ['text "hello world"', "call MsgBox (1)"],
                                        ["get x", "number 2", "greater", "if"], ["False", "store x"], ["end-if"]])
        self.assertEqual((res["unread"], res["numbering"]), (0, "64-bit"))

    def test_numbering_of_32_bit_office(self):
        low = [line.replace(W(0xB9), W(0xB6)).replace(W(0xBA), W(0xB7)) for line in LINES]
        res = pcode.module(compiled(low), pcode.Names(project_stream()))
        self.assertEqual((res["unread"], res["numbering"], res["steps"][2][0]), (0, "32-bit", 'text "hello world"'))

    def test_unknown_and_damaged_lines_are_not_guessed(self):
        names = pcode.Names(project_stream())
        res = pcode.module(compiled([W(0x200), W(0x20), W(0xB9) + W(500) + b"ab", b"\x20", W(0x6B)]), names)
        self.assertEqual(res["unread"], 4)
        self.assertTrue(all(s[0].startswith("not read (") for s in res["steps"][:4]))
        self.assertIn("opcode 200 is not in the table", res["steps"][0][0])
        self.assertEqual(res["steps"][4], ["end-if"])
        whole = compiled()
        for cut in range(len(whole)):
            try:
                pcode.module(whole[:cut], names)
            except ValueError:
                pass
        with self.assertRaises(ValueError):
            pcode.module(b"nothing here", names)

    def test_equal_forms_give_no_sign(self):
        res = document(SOURCE)
        self.assertEqual(res["signs"], [])
        self.assertEqual(res["compiled"][0]["only_compiled"], [])
        self.assertIn("get-with-arguments Twice (1)", res["compiled"][0]["text"])
        self.assertIn("compiled form", " ".join(examine.finding(res)["not_checked"]))

    def test_compiled_form_with_other_words_than_the_source(self):
        lines = [text("WScript.Shell") + W(0x24) + n("CreateObject") + W(1) + W(0x27) + n("x"), text("calc.exe") + W(0x20) + n("x") + W(0x42 | 16 << 10) + n("Run") + W(1)]
        res = document("Sub T()\r\nEnd Sub\r\n' " + "=" * 300, lines)
        sign = next(s for s in res["signs"] if s["id"] == "compiled_differs")
        self.assertEqual(sign["severity"], "medium")
        self.assertIn("CreateObject", sign["where"][0])
        self.assertIn("late_objects", {s["id"] for s in res["signs"]})
        self.assertIn("compiled form", next(s for s in res["signs"] if s["id"] == "late_objects")["title"])

    def test_missing_source_shows_the_compiled_form(self):
        res = document(SOURCE, missing=("A",))
        self.assertIn("no_source", {s["id"] for s in res["signs"]})
        self.assertNotIn("compiled_differs", {s["id"] for s in res["signs"]})
        self.assertIn('text "hello world"', res["compiled"][0]["text"])
        self.assertIn('text "hello world"', examine.finding(res)["detail"])


if __name__ == "__main__":
    unittest.main()
