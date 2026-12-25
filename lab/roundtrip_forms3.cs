// LAB ONLY (reva-final-02): own harmless program for lab/dotnet_roundtrip3.py: many forms of the language, each used once. It prints what it does.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Permissions;
using System.Text;

[AttributeUsage(AttributeTargets.All, AllowMultiple = true)]
public class TagAttribute : Attribute { public string Text; public TagAttribute(string text) { Text = text; } }

public delegate int Work(int a, ref string b);
public delegate T Make<out T, in U>(U from) where U : class;

public interface IShape<in T, out R> where T : struct { R Draw(T x, int times = 2); }
public interface INamed { string Name { get; } }

public abstract class Animal : INamed, IComparable<Animal>
{
    public const int Legs = 4;
    public const string Kind = "animal\t\"x\"";
    public const DayOfWeek Day = DayOfWeek.Monday;
    protected internal static readonly double Weight = 1.5;
    internal volatile int count;
    protected Animal(string name) { Name = name; }
    public string Name { get; private set; }
    public abstract string Sound(int times = 1, string end = "!", bool loud = false, char c = 'x', double d = 0.5, DayOfWeek day = DayOfWeek.Friday, object o = null);
    public virtual string Speak() { return Name + " " + Sound(); }
    public int CompareTo(Animal other) { return string.CompareOrdinal(Name, other.Name); }
    public override string ToString() { return "<" + Name + ">"; }
}

public sealed class Dog : Animal
{
    public Dog(string name) : base(name) { }
    public override string Sound(int times, string end, bool loud, char c, double d, DayOfWeek day, object o)
    {
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < times; i++) text.Append(loud ? "WOOF" : "woof");
        text.Append(end).Append(c).Append(day).Append(o ?? "none");
        text[0] = 'W';
        return text.ToString() + text[1];
    }
    public sealed override string Speak() { return base.Speak() + "."; }
}

public struct Money : IEquatable<Money>
{
    public readonly long Cents;
    public Money(long cents) { Cents = cents; }
    public static Money operator +(Money a, Money b) { return new Money(a.Cents + b.Cents); }
    public static Money operator -(Money a) { return new Money(-a.Cents); }
    public static Money operator ++(Money a) { return new Money(a.Cents + 1); }
    public static bool operator ==(Money a, Money b) { return a.Cents == b.Cents; }
    public static bool operator !=(Money a, Money b) { return a.Cents != b.Cents; }
    public static bool operator true(Money a) { return a.Cents != 0; }
    public static bool operator false(Money a) { return a.Cents == 0; }
    public static implicit operator Money(int whole) { return new Money(whole * 100L); }
    public static explicit operator int(Money m) { return (int)(m.Cents / 100); }
    public bool Equals(Money other) { return Cents == other.Cents; }
    public override bool Equals(object o) { return o is Money m && Equals(m); }
    public override int GetHashCode() { return Cents.GetHashCode(); }
    public override string ToString() { return Cents / 100 + "." + (Cents % 100).ToString("00"); }
}

[StructLayout(LayoutKind.Explicit, Size = 8)]
public struct Overlay { [FieldOffset(0)] public int A; [FieldOffset(0)] public float B; [FieldOffset(4)] public byte C; }

public static class Tools
{
    public static T Pick<[Tag("type")] T, U>(T a, U b, bool first = true) where T : class, INamed where U : T { return first ? a : b; }
    public static T New<T>() where T : struct { return new T(); }
    public static T Fresh<T>() where T : class, new() { return new T(); }
    public static int Size<T>(T x) where T : unmanaged, Enum { return x.ToString().Length; }
    public static string Twice(this string s) { return s + s; }
    public static int Sum(params int[] all) { int n = 0; foreach (int x in all) n += x; return n; }
    public static bool Half(int n, out int half) { half = n / 2; return n % 2 == 0; }
    public static ref int Largest(int[] all) { int at = 0; for (int i = 1; i < all.Length; i++) if (all[i] > all[at]) at = i; return ref all[at]; }
    public static int Peek(in Overlay o) { return o.A; }
}

public class Box<[Tag("item")] T> where T : IComparable<T>
{
    private readonly List<T> items = new List<T>();
    public static int Made;
    static Box() { Made = 100; }
    public Box() { Made++; }
    ~Box() { Made--; }
    public Box<T> Put(T x) { items.Add(x); items.Sort(); return this; }
    public T this[int i] { get { return items[i]; } }
    public T this[string which] { get { return which == "last" ? items[items.Count - 1] : items[0]; } }
    public IEnumerator<T> GetEnumerator() { foreach (T x in items) yield return x; }
    public class Lid { public T Top; public Lid(Box<T> b) { Top = b["last"]; } }
}

public class Circle : IShape<int, string> { string IShape<int, string>.Draw(int x, int times) { return "o" + x * times; } }

public record Point(int X, int Y) { public int Sum => X + Y; }
public record struct Pair(string A, int B);
public ref struct Window { public Span<int> Data; public int First => Data[0]; }
public class Early { public int A { get; init; } public required string B { get; set; } }

[Flags] public enum Marks : byte { None = 0, One = 1, Two = 2, Both = One | Two }

public static class Program
{
    [SecurityCritical]
    static string Text(object o)
    {
        switch (o)
        {
            case null: return "null";
            case int i when i > 5: return "big " + i;
            case int i: return "int " + i;
            case string { Length: > 3 } s: return "long " + s;
            case string s: return "text " + s;
            case (int x, int y): return "two " + (x + y);
            case int[] and [1, .., var last]: return "list " + last;
            default: return o.GetType().Name;
        }
    }
    static string Season(int month) => month switch { 12 or 1 or 2 => "winter", >= 3 and <= 5 => "spring", 6 or 7 or 8 => "summer", _ => "autumn" };
    static int Word(string s)
    {
        switch (s) { case "one": return 1; case "two": return 2; case "three": return 3; case "four": return 4; case "five": return 5; case "six": return 6; case "seven": return 7; case "eight": return 8; default: return 0; }
    }
    static unsafe int Raw(byte[] data)
    {
        int n = 0;
        fixed (byte* p = data) { for (byte* q = p; q < p + data.Length; q++) n += *q; }
        int* room = stackalloc int[4];
        room[2] = 7;
        return n + room[2] + sizeof(Overlay);
    }
    static int Checked(int a) { try { return checked(a * 2); } catch (OverflowException) when (a > 0) { return -1; } finally { Console.Write("[f]"); } }

    public static void Main()
    {
        Dog dog = new Dog("rex");
        Console.WriteLine(dog.Speak() + ((Animal)dog).Sound(2, loud: true) + Animal.Legs + Animal.Kind + Animal.Day + dog);
        foreach (ParameterInfo p in typeof(Animal).GetMethod("Sound").GetParameters()) Console.Write(p.Name + "=" + (p.HasDefaultValue ? p.DefaultValue ?? "null" : "-") + " ");
        Console.WriteLine();
        Money m = 3; m += new Money(50); m++; m = -m;
        Console.WriteLine(m + " " + (int)m + (m == new Money(-351)) + (m ? "yes" : "no") + m.Equals((object)3));
        Overlay o = new Overlay { B = 1f, C = 9 }; Console.WriteLine(o.A + " " + o.C + Tools.Peek(in o));
        Console.WriteLine(Tools.Pick<Animal, Dog>(dog, dog) + " " + Tools.New<int>() + Tools.Fresh<List<int>>().Count + Tools.Size(Marks.Both) + "ab".Twice() + Tools.Sum(1, 2, 3) + Tools.Half(9, out int half) + half);
        int[] all = { 3, 9, 4 }; Tools.Largest(all) = 1; Console.WriteLine(string.Join(",", all));
        Box<string> box = new Box<string>().Put("b").Put("a"); foreach (string s in box) Console.Write(s); Console.WriteLine(box[0] + box["last"] + new Box<string>.Lid(box).Top + Box<string>.Made);
        IShape<int, string> shape = new Circle(); Console.WriteLine(shape.Draw(4));
        Point pt = new Point(1, 2); Console.WriteLine(pt with { Y = 5 }); Console.WriteLine((pt == new Point(1, 2)) + " " + pt.Sum); var (px, py) = pt; Console.WriteLine(px + py);
        Console.WriteLine(new Pair("q", 1) + " " + new Pair("q", 1).Equals(new Pair("q", 1)));
        Window w = new Window { Data = new[] { 8, 9 } }; Console.WriteLine(w.First + " " + w.Data[1..].Length + " " + all[^1]);
        Console.WriteLine(new Early { A = 1, B = "b" }.B);
        foreach (object x in new object[] { null, 9, 2, "abcd", "ab", (3, 4), new[] { 1, 2, 7 }, 2.5 }) Console.Write(Text(x) + "; ");
        Console.WriteLine(Season(1) + Season(4) + Season(9) + Word("seven") + Word("no"));
        Console.WriteLine(Raw(new byte[] { 1, 2, 3 }) + " " + Checked(4) + Checked(int.MaxValue));
        Work work = (int a, ref string b) => { b += a; return a + 1; }; string r = "r"; Console.WriteLine(work(5, ref r) + r);
        Make<object, string> make = t => t.Length; Console.WriteLine(make("four"));
        var anon = new { A = 1, B = "x" }; Console.WriteLine(anon + $" {anon.A,4:D2}|{half:X}");
        Console.WriteLine(string.Join(" ", from x in all where x > 1 orderby x descending select x * 2));
        int? maybe = null; Console.WriteLine((maybe ?? 4) + (maybe?.ToString() ?? "n") + (maybe.HasValue ? 1 : 0));
        decimal money = 12.50m; Console.WriteLine(money * 2 + " " + (Marks.Both & ~Marks.One) + (char)('a' + 1) + (5 >> 1) + (-5 >>> 28));
        foreach (Type t in new[] { typeof(Animal), typeof(Dog), typeof(Tools), typeof(Work), typeof(Marks), typeof(Box<>), typeof(IShape<,>), typeof(Overlay) })
            Console.WriteLine(t.Name + " " + (t.Attributes & ~TypeAttributes.BeforeFieldInit) + " " + string.Join(",", t.GetGenericArguments().Select(g => g.Name + ":" + g.GenericParameterAttributes + ":" + string.Join("+", g.GetGenericParameterConstraints().Select(c => c.Name)) + g.GetCustomAttributes<TagAttribute>().Count())));
        foreach (FieldInfo f in typeof(Animal).GetFields(BindingFlags.Static | BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic).Where(f => !f.Name.StartsWith("<"))) Console.WriteLine(f.Name + " " + f.Attributes + " " + (f.IsLiteral ? f.GetRawConstantValue() : ""));
        foreach (MethodInfo g in typeof(Tools).GetMethods().Where(g => g.IsGenericMethod)) Console.WriteLine(g.Name + string.Join(",", g.GetGenericArguments().Select(a => a.GenericParameterAttributes + ":" + string.Join("+", a.GetGenericParameterConstraints().Select(c => c.Name)))));
        goto end;
        end: Console.WriteLine("end");
    }
}
