"""reva-final-02 (G55): the forms of C# that were still missing in the rebuilt source.

The samples in tests/data/final02 are our own harmless programs lab/roundtrip_async2.cs, _forms3.cs, _ptr4.cs and _wide5.cs, compiled with the .NET 10 SDK.
lab/dotnet_roundtrip3.py compiles the text rebuilt from them again and checks that both programs print the same (for forms3 that is also what
reflection sees: const, readonly, sealed, limits of type parameters, default values)."""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import dotnet, dotnet_attrs, dotnet_declare, dotnet_source, pe  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "final02"


def rebuilt(name: str) -> tuple:
    data = (DATA / name).read_bytes()
    program = dotnet.read(data, pe.parse(data))
    return "\n".join(dotnet_source.source(program)), program.rebuilt


class AsyncIteratorTests(unittest.TestCase):
    def test_no_helper_class_is_left(self):
        for name in ("async2-opt.dll", "async2-debug.dll"):
            with self.subTest(name):
                text, numbers = rebuilt(name)
                self.assertEqual((numbers["not_rebuilt"], numbers["helpers_left"], numbers["with_goto"]), (0, 0, 0))
                self.assertNotIn("shown with the helper classes", text)
                body = text[text.index("IAsyncEnumerable<string> Guarded("):text.index("IAsyncEnumerable<int> Two(")]
                self.assertIn("[System.Runtime.CompilerServices.EnumeratorCancellation] System.Threading.CancellationToken token", body)
                self.assertIn("yield break;", body)
                self.assertRegex(body, r"finally\s*\{\s*V_\d+ = it\.DisposeAsync\(\);\s*await V_\d+;\s*\}")        # runs too when the caller stops early
                self.assertRegex(body, r'yield return "last";\s*\}\s*finally\s*\{\s*log\.Dispose\(\);\s*\}\s*Log\.Lines\.Add\("behind"\);')
                self.assertNotIn("ExceptionDispatchInfo", body)

    def test_named_indexer(self):
        text, _ = rebuilt("async2-opt.dll")
        self.assertIn('[System.Runtime.CompilerServices.IndexerName("Row")]\n    public int this[int i]', text)
        self.assertNotIn("get_Row", text)
        self.assertNotIn("DefaultMember", text)


class DeclarationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text, cls.numbers = rebuilt("forms3-opt.dll")
        cls.lines = [x.strip() for x in cls.text.splitlines()]

    def has(self, *lines):
        for line in lines:
            self.assertIn(line, self.lines)

    def test_delegates(self):
        self.has("public delegate int Work(int a, ref string b);", "public delegate T Make<out T, in U>(U from) where U : class;")

    def test_types(self):
        self.has("public abstract class Animal : INamed, System.IComparable<Animal>", "public sealed class Dog : Animal", "public static class Tools", "public ref struct Window",
                 "public interface IShape<in T, out R> where T : struct", 'public class Box<[Tag("item")] T> where T : System.IComparable<T>', "public enum Marks : byte")
        inner = self.text.index("    public class Lid")                    # a class inside another one stands inside it
        self.assertLess(self.text.index("public class Box<"), inner)

    def test_fields_and_constants(self):
        self.has("public const int Legs = 4;", 'public const string Kind = "animal\\t\\"x\\"";', "public const System.DayOfWeek Day = (System.DayOfWeek)1;",
                 "protected internal static readonly double Weight;", "internal volatile int count;", "private readonly System.Collections.Generic.List<T> items;")

    def test_methods(self):
        self.has("public abstract string Sound(int times = 1, string end = \"!\", bool loud = false, char c = 'x', double d = 0.5, System.DayOfWeek day = (System.DayOfWeek)5, object o = null);",
                 "public sealed override string Speak()", "public virtual string Speak()", "public int CompareTo(Animal other)", "public static string Twice(this string s)",
                 "public static int Sum(params int[] all)", "public static bool Half(int n, out int half)", "public static ref int Largest(int[] all)", "public static int Peek(in Overlay o)",
                 "public static T New<T>() where T : struct", "public static T Fresh<T>() where T : class, new()", "public static int Size<T>(T x) where T : unmanaged, System.Enum", "~Box()")
        self.assertIn('public static T Pick<[Tag("type")] T, U>(T a, U b, bool first = true) where T : class, INamed where U : T', self.lines)
        self.assertNotIn("base.Finalize", self.text)

    def test_operators(self):
        self.has("public static Money operator +(Money a, Money b)", "public static Money operator -(Money a)", "public static Money operator ++(Money a)", "public static bool operator true(Money a)",
                 "public static implicit operator Money(int whole)", "public static explicit operator int(Money m)")
        self.assertNotIn("op_", self.text)

    def test_properties(self):
        self.has("public string Name { get; private set; }", "public int A { get; init; }", "public required string B { get; set; }", "public T this[int i]", "public T this[string which]")

    def test_calls(self):
        self.assertIn("Tools.Half(9, out V_3)", self.text)
        self.assertIn("((IShape<int, string>)new Circle()).Draw(4, 2)", self.text)
        self.assertIn("typeof(Box<>)", self.text)
        self.assertIn("V_1.Equals((object)3)", self.text)                 # without (object) another Equals would be called

    def test_the_operator_of_a_record_does_not_call_itself(self):
        """ceq compares two addresses; left == right would call the operator again, without an end."""
        body = self.text[self.text.index("public static bool operator ==(Point left, Point right)"):][:300]
        self.assertIn("(object)left != right", body)
        self.assertIn("left is null", body)

    def test_names_of_the_compiler(self):
        self.has("// an anonymous type of the program (new { ... }); it is written with names that C# accepts")
        self.assertIn("class AnonymousType0<A_TPar, B_TPar>", self.text)
        self.assertNotRegex(self.text, r"<\w*>[\w$]")

    def test_plain_names(self):
        for given, wanted in (("x.<Clone>$()", "x.Clone__()"), ("List<int>.Enumerator<T> a", "List<int>.Enumerator<T> a"), ("Span<<>y__InlineArray2<object>, object>", "Span<y__InlineArray2<object>, object>"),
                              ('f("<>c", <>c.<Main>b__0)', 'f("<>c", c.Main_b__0)'), ("// <>c", "// <>c"), ("<0>__Get", "_0__Get")):
            self.assertEqual(dotnet_declare.plain(given), wanted)

    def test_a_permission_set_written_as_xml(self):
        text = '<PermissionSet class="NamedPermissionSet"/>'
        program = mock.Mock(rows=[0] * 0x0E + [1] + [0] * 0x40)
        program._row.return_value = (2, (0x02, 1), 5)
        program._heap_item.return_value = text.encode("utf-16-le")
        fake = dotnet_attrs.Attributes.__new__(dotnet_attrs.Attributes)
        fake.p = program
        self.assertEqual(fake.security((0x02, 1)), ['[System.Security.Permissions.PermissionSet(System.Security.Permissions.SecurityAction.Demand, XML = "'
                                                     + text.replace('"', '\\"') + '")]'])


class PointerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text, cls.numbers = rebuilt("ptr4-opt.dll")

    def test_function_pointers(self):
        self.assertEqual(self.numbers["not_rebuilt"], 0)
        for line in ("public unsafe struct Table", "public delegate* unmanaged[Cdecl]<int, int, int> Add;", "public delegate* unmanaged<int*, int, int> Total;",
                     "public delegate*<string, int> Length;", "V_0.Raw = (void*)(delegate*<string, void>)&Pointers.Hello;", 'V_5("pointer");'):
            self.assertIn(line, self.text)

    def test_a_fixed_block_over_a_text_that_may_be_null(self):
        self.assertIn("fixed (char* pin0 = s)", self.text)
        self.assertNotIn("(nuint)0", self.text)

    def test_types_of_function_pointers(self):
        for given, wanted in (("method int *(string, method void *(int))", "delegate*<string, delegate*<int, void>, int>"), ("method unmanaged stdcall void *()", "delegate* unmanaged[Stdcall]<void>"),
                              ("method bool *(int&)", "delegate*<ref int, bool>")):
            self.assertEqual(dotnet_source.type_name(given), wanted)


class NumberTests(unittest.TestCase):
    """The machine says in each step whether a number has a sign and how many bits it has; C# asks the types (lab/oracle_csharp_numbers.py)."""
    @classmethod
    def setUpClass(cls):
        cls.text, cls.numbers = rebuilt("wide5-opt.dll")

    def body(self, name):
        start = self.text.index(f" {name}(")
        return self.text[start:self.text.index("\n    }", start)]

    def test_wider_with_and_without_sign(self):
        for name, wanted in (("FromInt", "return (ulong)(uint)x;"), ("Signed", "return (ulong)x;"), ("FromUint", "return (long)x;"), ("Back", "return (long)(int)x;"), ("Low", "return x & 4294967295L;"),
                             ("RealInt", "return (float)(uint)x;"), ("Cut", "return (uint)(byte)x;"), ("Rem", "return (ulong)(uint)a % b;")):
            with self.subTest(name):
                self.assertIn(wanted, self.body(name))

    def test_comparisons(self):
        for name, wanted in (("Less", "(uint)a < (uint)b"), ("Above", "(ulong)a >= (ulong)b"), ("Most", "3500166455u >= b"), ("Below", "(long)(ulong)x < 0L")):
            with self.subTest(name):
                self.assertIn(wanted, self.body(name))

    def test_only_the_last_step_is_checked(self):
        self.assertIn("checked(unchecked((short)b) + a)", self.body("Inside"))
        self.assertIn("checked((uint)unchecked((int)x))", self.body("Known"))

    def test_a_division_nobody_reads_stays(self):
        self.assertIn("_ = 7 / a;", self.body("Unread"))

    def test_two_ways_with_other_sizes(self):
        self.assertNotIn("(byte)a", self.body("Two"))

    def test_constants(self):
        for v, kind, wanted in ((-1, "uint", "4294967295u"), (-1, "ulong", "18446744073709551615UL"), (4294967295, "int", "-1"), (5, "long", "5L")):
            self.assertEqual(dotnet_source._number(v, kind).text, wanted)
        number = dotnet_source._number
        for word, base, a, b, wanted in (("div", "div", number(-7, "int"), number(2, "int"), -3), ("rem", "rem", number(-7, "int"), number(2, "int"), -1), ("shr", "shr", number(-8, "int"), number(33, "int"), -4),
                                         ("shr", "shr.un", number(-8, "int"), number(1, "int"), 2147483644), ("add", "add", number(2147483647, "int"), number(1, "int"), -2147483648)):
            self.assertEqual(dotnet_source._worked_out(word, base, a, b).value, wanted)
        self.assertIsNone(dotnet_source._worked_out("add", "add.ovf", number(2147483647, "int"), number(1, "int")))
        self.assertIsNone(dotnet_source._worked_out("div", "div", number(1, "int"), number(0, "int")))


if __name__ == "__main__":
    unittest.main()
