"""rx-26 (G55, G20): more C# in the rebuilt source, and the owner's Q4 decision on future dates.

The sample tests/data/rx26/attrs2-opt.dll is our own harmless program lab/roundtrip_attrs2.cs, compiled in release mode with the .NET 10 SDK
(SHA-256 ca5bb087...3e4a). lab/dotnet_roundtrip3.py WORKDIR lab/roundtrip_attrs2.cs compiles the text rebuilt from it again and checks that both
programs print the same (what reflection sees of attributes, MarshalAs, the fixed buffer and the interface included)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import dotnet, dotnet_source, pe  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "rx26" / "attrs2-opt.dll"
IOP = "System.Runtime.InteropServices."


def rebuilt(data: bytes) -> tuple:
    program = dotnet.read(data, pe.parse(data))
    return "\n".join(dotnet_source.source(program)), program


class MoreCSharpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text, cls.program = rebuilt(DATA.read_bytes())
        cls.lines = [x.strip() for x in cls.text.splitlines()]

    def test_assembly_and_module_attributes(self):
        self.assertIn('[assembly: Mark("assembly")]', self.lines)
        self.assertIn('[module: Mark("module")]', self.lines)

    def test_parameter_and_return_attributes(self):
        self.assertIn(f"[return: {IOP}MarshalAs({IOP}UnmanagedType.I1)]", self.lines)
        self.assertIn('[return: Mark("returns")]', self.lines)
        self.assertIn(f'public static bool Check([Mark("first")] int a, [{IOP}In] [{IOP}Out] int[] list, '
                      f'[{IOP}MarshalAs({IOP}UnmanagedType.LPWStr)] string text, [{IOP}Optional] object extra)', self.lines)

    def test_marshal_as_on_fields(self):
        for line in (f"[{IOP}MarshalAs({IOP}UnmanagedType.ByValTStr, SizeConst = 16)]",
                     f"[{IOP}MarshalAs({IOP}UnmanagedType.ByValArray, SizeConst = 3, ArraySubType = {IOP}UnmanagedType.U2)]",
                     f"[{IOP}MarshalAs({IOP}UnmanagedType.Bool)]"):
            self.assertIn(line, self.lines)

    def test_declarative_security(self):
        self.assertIn("[System.Security.Permissions.SecurityPermission(System.Security.Permissions.SecurityAction.Demand, "
                      "Flags = (System.Security.Permissions.SecurityPermissionFlag)2)]", self.lines)

    def test_interfaces_and_explicit_members(self):
        self.assertIn("public class Box : IShape", self.lines)
        self.assertIn("int IShape.Size", self.lines)
        self.assertIn("event System.EventHandler IShape.Changed", self.lines)
        self.assertIn("string IShape.Name()", self.lines)
        self.assertFalse([x for x in self.lines if "IShape.get_Size" in x or "private virtual" in x and "IShape." in x])

    def test_lambda_and_local_function_attributes(self):
        self.assertTrue([x for x in self.lines if '[Mark("lambda")] [return: Mark("lambda returns")] ([Mark("lambda param")] int v) =>' in x])
        self.assertIn('[Mark("local")]', self.lines)
        self.assertTrue([x for x in self.lines if '([Mark("local param")] int w)' in x])

    def test_indexers(self):
        self.assertIn("int this[int x, int y] { get; set; }", self.lines)
        self.assertIn("public string this[string key]", self.lines)
        self.assertIn("int IGrid.this[int x, int y]", self.lines)
        self.assertFalse([x for x in self.lines if "get_Item" in x or "set_Item" in x])

    def test_fixed_buffers(self):
        self.assertIn("public unsafe struct Buffer", self.lines)
        self.assertIn("public fixed int Values[4];", self.lines)
        self.assertIn("public fixed byte Name[8];", self.lines)
        self.assertNotIn("e__FixedBuffer", self.text)
        self.assertNotIn("FixedElementField", self.text)

    def test_async_iterator_with_yield_inside_try(self):
        at = self.lines.index("public static async System.Collections.Generic.IAsyncEnumerable<int> Count(int n)")
        body = self.lines[at:at + 24]
        for line in ("try", "while (i < n)", "await V_2;", "yield return i * 2;", "finally", 'System.Console.WriteLine("count done");'):
            self.assertIn(line, body)
        self.assertEqual(self.program.rebuilt["helpers_left"], 0)
        self.assertNotIn("d__2", self.text)

    def test_every_method_rebuilt(self):
        self.assertEqual(self.program.rebuilt["not_rebuilt"], 0)


class DateDecisionTests(unittest.TestCase):
    def test_future_date_is_a_low_sign(self):
        data = bytearray(DATA.read_bytes())
        at = int.from_bytes(data[0x3C:0x40], "little") + 8
        data[at:at + 4] = (0xEF126F8F).to_bytes(4, "little")
        notes = {a["id"]: a for a in pe.parse(bytes(data))["anomalies"]}
        if "timestamp_future" in notes:                                  # this build has a REPRO entry: then it is a hash, not a date
            self.assertEqual(notes["timestamp_future"]["severity"], "low")
        else:
            self.assertIn("a hash, not a date", pe.parse(bytes(data)).get("timestamp_note", ""))


if __name__ == "__main__":
    unittest.main()
