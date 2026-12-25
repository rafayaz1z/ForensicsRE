// LAB ONLY (rx-08): our own harmless program with exception filters, pointers, fixed, reference locals and local functions (C# 7.3).
using System;

struct Pair { public int a; public byte b; }

unsafe class Pointers
{
    public static int Sum(int* p, int n) { int s = 0; for (int i = 0; i < n; i++) s += p[i]; return s; }
    public static int Fixed(int[] a) { fixed (int* p = a) { return Sum(p, a.Length); } }
    public static int FixedAt(byte[] a, int at) { fixed (byte* p = &a[at]) { p[0] = 200; *(p + 1) = 7; return *p + p[1]; } }
    public static string Letters(string s) { char[] o = new char[s.Length]; fixed (char* p = s) { for (int i = 0; i < s.Length; i++) o[i] = (char)(p[i] + 1); } return new string(o); }
    public static int Stack(int n) { int* p = stackalloc int[n]; for (int i = 0; i < n; i++) p[i] = i * i; return Sum(p, n); }
    public static int Struct() { Pair x = new Pair(); Pair* p = &x; p->a = 5; p->b = 3; (*p).a += 2; return x.a * 10 + x.b; }
    public static long Walk(long* p, long* end) { long s = 0; while (p < end) { s = s * 3 + *p++; } return s; }
    public static long Walked() { long* p = stackalloc long[4]; for (int i = 0; i < 4; i++) *(p + i) = i + 1; return Walk(p, p + 4) + (p + 3 - p); }
    public static void Swap(int* a, int* b) { int t = *a; *a = *b; *b = t; }
}

class Filters
{
    static bool Look(Exception e) { Console.WriteLine("look " + e.Message); return e.Message.Length == 3; }
    public static string Simple(string m) { try { throw new InvalidOperationException(m); } catch (InvalidOperationException e) when (e.Message == "abc") { return "first"; } catch (Exception) { return "second"; } }
    public static string Called(string m, int k) { try { throw new Exception(m); } catch (Exception e) when (Look(e) && k > 2) { return "kept " + e.Message; } catch { return "other"; } }
    public static int Number(int k) { int tries = 0; try { tries++; throw new ArgumentException("x"); } catch (ArgumentException) when (k == 1 || k == 5) { return tries + 10; } catch (ArgumentException) when (k > 100) { return tries + 20; } catch (Exception) { return tries; } finally { Console.WriteLine("f" + k); } }
}

class Refs
{
    static int[] store = { 1, 2, 3, 4 };
    static ref int Find(int v) { for (int i = 0; i < store.Length; i++) if (store[i] == v) return ref store[i]; return ref store[0]; }
    public static int Local() { ref int x = ref Find(3); x += 40; ref int y = ref store[1]; y = x * 2; return store[2] + store[1]; }
    public static int Largest(int[] a) { ref int best = ref a[0]; for (int i = 1; i < a.Length; i++) if (a[i] > best) best = ref a[i]; best = 0; return a[0] + a[1] * 10 + a[2] * 100; }
    public static int Functions(int n) { int seen = 0; int Fact(int k) { seen++; return k < 2 ? 1 : k * Fact(k - 1); } int Twice(int k) => k * 2; return Twice(Fact(n)) + seen; }
}

class Program
{
    static unsafe void Main()
    {
        Console.WriteLine(Pointers.Fixed(new int[] { 1, 2, 3 })); Console.WriteLine(Pointers.FixedAt(new byte[] { 1, 2, 3 }, 1)); Console.WriteLine(Pointers.Letters("HAL"));
        Console.WriteLine(Pointers.Stack(5)); Console.WriteLine(Pointers.Struct()); Console.WriteLine(Pointers.Walked());
        int a = 1, b = 2; Pointers.Swap(&a, &b); Console.WriteLine(a * 10 + b);
        Console.WriteLine(Filters.Simple("abc") + Filters.Simple("abcd")); Console.WriteLine(Filters.Called("abc", 3) + Filters.Called("abc", 1) + Filters.Called("abcd", 3));
        Console.WriteLine(Filters.Number(1) + " " + Filters.Number(5) + " " + Filters.Number(101) + " " + Filters.Number(50));
        Console.WriteLine(Refs.Local()); Console.WriteLine(Refs.Largest(new int[] { 4, 9, 2 })); Console.WriteLine(Refs.Functions(5));
    }
}
