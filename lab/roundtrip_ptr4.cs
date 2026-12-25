// LAB ONLY (reva-final-02, G55): our own harmless program for function pointers, fixed blocks over a text that may be null, flags with 64 bits.
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

[Flags] public enum Wide : ulong { None = 0, Low = 1, High = 0x80000000000, Top = 0x8000000000000000 }

public unsafe struct Table
{
    public delegate* unmanaged[Cdecl]<int, int, int> Add;
    public delegate* unmanaged<int*, int, int> Total;
    public delegate*<string, int> Length;
    public void* Raw;
}

public class Flagged
{
    public Wide flags;
    public bool IsHigh => (flags & Wide.High) != 0;
    public bool InFact(Wide w) => (flags & w) != 0;
    public bool Not(Wide w) => (flags & w) == 0;
    public void Set(Wide w) { flags |= w; }
    public void Clear() { flags &= ~Wide.High; }
}

public static unsafe class Pointers
{
    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })] static int AddThem(int a, int b) => a + b;
    [UnmanagedCallersOnly] static int TotalOf(int* p, int n) { int s = 0; for (int i = 0; i < n; i++) s += p[i]; return s; }
    static int LengthOf(string s) => s == null ? -1 : s.Length;
    static ref int First(int[] a) => ref a[0];
    static void Hello(string s) { Console.WriteLine("hello " + s); }

    public static Table Make()
    {
        Table t = default;
        t.Add = &AddThem;
        t.Total = &TotalOf;
        t.Length = &LengthOf;
        t.Raw = (void*)(delegate*<string, void>)&Hello;
        return t;
    }

    public static int Use(ref Table t, int[] numbers)
    {
        int r = t.Add(3, 4) * 10;
        fixed (int* p = numbers) { r += t.Total(p, numbers.Length); }
        r += t.Length("four") + t.Length(null);
        ((delegate*<string, void>)t.Raw)("pointer");
        delegate*<int[], ref int> f = &First;
        f(numbers) = 77;
        return r + numbers[0];
    }

    public static bool Missing(Table* t) => t->Add == null;

    static T Run<T>(delegate*<T, T, T> op, T a, T b) => op(a, b);
    static double Mul(double a, double b) => a * b;

    public static double Twice() => Run(&Mul, 2.5, 4) + Run<double>(&Mul, 1, 0.5);

    static int Count(char* p, int n) { if (p == null) return -5; int c = 0; for (int i = 0; i < n; i++) if (p[i] == 'a') c++; return c; }

    public static int Letters(string s)
    {
        fixed (char* p = s) return Count(p, s == null ? 0 : s.Length);
    }

    public static int Loop(string s, int start, int length)
    {
        int h = 17;
        fixed (char* first = s)
        {
            char* p = first + start;
            while (length > 0)
            {
                if (*p == 'x') break;
                h = h * 31 + *p;
                p++;
                length--;
            }
            if (h == 0) return 1;
        }
        return h ^ length;
    }

    public static int Two(string a, byte[] b)
    {
        int sum = 0;
        fixed (char* p = a)
        fixed (byte* q = b)
        {
            for (int i = 0; i < a.Length && i < b.Length; i++) sum += p[i] * q[i];
        }
        return sum;
    }

    public static int Guarded(string a)
    {
        try
        {
            fixed (char* p = a) { if (p == null) throw new ArgumentNullException("a"); return p[0]; }
        }
        catch (ArgumentNullException e) { return e.ParamName.Length; }
        finally { Console.WriteLine("done"); }
    }

    public static int OfSpan(ReadOnlySpan<char> s)
    {
        fixed (char* p = s) return p == null ? -1 : *p;
    }
}

public static class Program
{
    public static unsafe void Main()
    {
        Table t = Pointers.Make();
        Console.WriteLine(Pointers.Use(ref t, new[] { 1, 2, 3 }));
        Table empty = default;
        Console.WriteLine(Pointers.Missing(&t) + " " + Pointers.Missing(&empty));
        Console.WriteLine(Pointers.Twice());
        Console.WriteLine(Pointers.Letters("banana") + " " + Pointers.Letters("") + " " + Pointers.Letters(null));
        Console.WriteLine(Pointers.Loop("hello xy", 1, 7) + " " + Pointers.Loop("abc", 0, 3));
        Console.WriteLine(Pointers.Two("abc", new byte[] { 1, 2, 3, 4 }) + " " + Pointers.Two("abc", new byte[0]));
        Console.WriteLine(Pointers.Guarded("Z") + " " + Pointers.Guarded(null));
        Console.WriteLine(Pointers.OfSpan("Q") + " " + Pointers.OfSpan(default));
        Flagged f = new Flagged();
        f.Set(Wide.High | Wide.Top);
        Console.WriteLine(f.IsHigh + " " + f.InFact(Wide.Top) + " " + f.InFact(Wide.Low) + " " + f.Not(Wide.Low) + " " + f.flags);
        f.Clear();
        Console.WriteLine(f.IsHigh + " " + f.flags);
        foreach (var x in typeof(Table).GetFields()) Console.WriteLine(x.Name + " " + x.FieldType);
    }
}
