"""rx-21 (G55): C# attributes, events and async iterators in the rebuilt source.

The sample tests/data/rx21/attrs-opt.dll is our own harmless program lab/roundtrip_attrs.cs, compiled in release mode with the .NET 10 SDK.
lab/dotnet_roundtrip3.py compiles the text rebuilt from it again and checks that both programs print the same (attributes seen by reflection
included)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import dotnet, dotnet_attrs, dotnet_source, pe  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "rx21" / "attrs-opt.dll"


def rebuilt(data: bytes) -> tuple:
    program = dotnet.read(data, pe.parse(data))
    return "\n".join(dotnet_source.source(program)), program


class AttributeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text, cls.program = rebuilt(DATA.read_bytes())
        cls.lines = [x.strip() for x in cls.text.splitlines()]

    def test_attributes_with_their_values(self):
        for line in ('[Note("class", Level = 3)]', "[Note(typeof(System.String), true, 2.5)]", '[System.Obsolete("old shop")]',
                     '[Note("field")]', "[Note(new int[] { 1, 2, 3 })]", '[Note("method", 2, Kind.Two, Sort = Kind.Big)]', '[Note("prop")]',
                     "[System.AttributeUsage((System.AttributeTargets)32767, AllowMultiple = true)]"):
            self.assertIn(line, self.lines)

    def test_attributes_made_from_flags(self):
        for line in ("[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Explicit, Size = 16)]",
                     "[System.Runtime.InteropServices.FieldOffset(8)]", "[System.Serializable]", "[System.NonSerialized]",
                     '[System.Runtime.InteropServices.DllImport("libc", EntryPoint = "getpid", SetLastError = true)]',
                     "[System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]",
                     "public static extern int Pid();"):
            self.assertIn(line, self.lines)

    def test_labels_of_the_compiler_are_left_out(self):
        for word in ("CompilerGenerated", "AsyncIteratorStateMachine", "NullableContext", "DebuggerBrowsable"):
            self.assertNotIn(word, self.text)

    def test_events(self):
        self.assertIn("public event System.EventHandler Opened;", self.lines)
        self.assertIn("public event System.EventHandler Closed", self.lines)
        self.assertIn("add", self.lines)
        self.assertIn("remove", self.lines)
        self.assertNotIn("add_Opened", self.text)                     # the accessors and their field are not shown on their own
        self.assertTrue(any(x.endswith(".Opened += new System.EventHandler((o, e) => System.Console.WriteLine(\"opened \" + ((Shop)o).Count.ToString()));")
                            for x in self.lines))
        self.assertTrue(any(x.endswith(".Closed += V_1;") for x in self.lines))       # the release build keeps the variable h without its name
        self.assertTrue(any(x.endswith(".Closed -= V_1;") for x in self.lines))

    def test_auto_properties(self):
        self.assertIn("public int Level { get; set; }", self.lines)
        self.assertNotIn("k__BackingField", self.text)

    def test_async_iterators(self):
        self.assertIn("public static async System.Collections.Generic.IAsyncEnumerable<int> Squares(int n)", self.lines)
        self.assertIn("public static async System.Collections.Generic.IAsyncEnumerable<string> Words(string text)", self.lines)
        for line in ("yield return i * i;", "yield return word.ToUpper();", 'yield return "end";', "await System.Threading.Tasks.Task.Delay(1);"):
            self.assertIn(line, self.lines)
        self.assertNotIn("d__", self.text)                            # no helper class of the compiler is left
        self.assertNotIn("promiseOfValueOrEnd", self.text)
        self.assertEqual(self.program.rebuilt["helpers_left"], 0)
        self.assertEqual(self.program.rebuilt["not_rebuilt"], 0)

    def test_enum_number_for_another_program_keeps_its_type(self):
        self.assertIn("it = text.Split(' ', (System.StringSplitOptions)0);", self.lines)

    def test_damaged_attribute_values_are_not_guessed(self):
        data = bytearray(DATA.read_bytes())
        at = data.index(b"\x08old shop")
        data[at] = 0x7F                                               # the text now runs past the end of its blob
        text, _ = rebuilt(bytes(data))
        self.assertIn("[System.Obsolete] // its values could not be read: a text in an attribute runs past its end", [x.strip() for x in text.splitlines()])

    def test_short_names(self):
        self.assertEqual(dotnet_attrs.short("System.ObsoleteAttribute"), "System.Obsolete")
        self.assertEqual(dotnet_attrs.short("Attribute"), "Attribute")
        self.assertEqual(dotnet_attrs._type_from_text("A.B+C, Lib, Version=1.0.0.0"), "A.B.C")


if __name__ == "__main__":
    unittest.main()
