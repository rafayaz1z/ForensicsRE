// LAB ONLY (rx-08): our own harmless program with lambdas, iterators and async, for lab/dotnet_roundtrip2.py. It prints lines, nothing else.
using System;
using System.Collections.Generic;
using System.Threading.Tasks;

class Box { public int size; public string name; public Box(int s, string n) { size = s; name = n; } public override string ToString() { return name + ":" + size; } }

class Lambdas
{
    int offset = 10;
    static int Apply(Func<int, int> f, int x) { return f(x); }
    static void Each(int[] a, Action<int> act) { foreach (int x in a) act(x); }
    public static void Plain()
    {
        Console.WriteLine(Apply(x => x * 2, 21));
        Func<int, int, int> max = (a, b) => { if (a > b) return a; return b; };
        Console.WriteLine(max(3, 9) + max(8, 2));
        Func<string> nothing = () => "nothing";
        Console.WriteLine(nothing());
        Predicate<string> longer = delegate (string s) { return s.Length > 3; };
        Console.WriteLine(longer("four") + " " + longer("abc"));
    }
    public static void Captured(int start, string word)
    {
        int sum = start;
        Each(new int[] { 1, 2, 3 }, x => sum += x);
        Each(new int[] { 4, 5 }, x => { sum -= x; Console.WriteLine(word + sum); });
        Console.WriteLine(sum);
        List<Func<int>> list = new List<Func<int>>();
        for (int i = 0; i < 3; i++) { int copy = i * i; list.Add(() => copy + start); }
        foreach (Func<int> f in list) Console.Write(f() + " ");
        Console.WriteLine();
    }
    public void Own(int by)
    {
        Console.WriteLine(Apply(x => x + offset, 1));
        Console.WriteLine(Apply(x => x + offset * by, 1));
        Action inner = () => { Action deep = () => { offset += by; }; deep(); deep(); };
        inner();
        Console.WriteLine(offset);
    }
    public static Func<int, Func<int, int>> Curry() { return a => b => a * 100 + b; }
    public static int Sorted()
    {
        List<Box> boxes = new List<Box>();
        boxes.Add(new Box(3, "c")); boxes.Add(new Box(1, "a")); boxes.Add(new Box(2, "b"));
        boxes.Sort((x, y) => x.size - y.size);
        foreach (Box b in boxes) Console.Write(b + " ");
        Console.WriteLine();
        return boxes.Find(b => b.name == "b").size;
    }
}

class Iterators
{
    string tag = "t";
    public static IEnumerable<int> Count(int from, int to) { for (int i = from; i <= to; i++) yield return i; }
    public static IEnumerable<string> Words(bool more)
    {
        yield return "one";
        if (!more) yield break;
        yield return "two";
        yield return "three";
    }
    public IEnumerable<string> Tagged(int n) { int k = 0; while (k < n) { k++; if (k == 2) continue; yield return tag + k; } }
    public static IEnumerator<int> Raw() { yield return 7; yield return 8; }
    public static IEnumerable<int> Cleaned(int n)
    {
        Console.WriteLine("open");
        try { for (int i = 0; i < n; i++) { if (i == 3) yield break; yield return i * 10; } }
        finally { Console.WriteLine("closed"); }
        Console.WriteLine("after");
    }
    public static IEnumerable<int> Nested(int[] a, int[] b) { foreach (int x in a) foreach (int y in b) yield return x * y; }
    public static IEnumerable<int> OfList(List<int> items) { foreach (int x in items) if (x % 2 == 0) yield return x; }
    public static IEnumerable<T> Twice<T>(IEnumerable<T> source) { foreach (T x in source) { yield return x; yield return x; } }
    public static IEnumerable<int> Filtered(IEnumerable<int> s, Func<int, bool> test) { foreach (int x in s) if (test(x)) yield return x; }
}

class Asyncs
{
    int total;
    static async Task<int> Slow(int x) { await Task.Delay(1); return x * 2; }
    public static async Task Simple() { await Task.Delay(1); Console.WriteLine("waited"); }
    public static async Task<int> Sum(int n) { int s = 0; for (int i = 0; i < n; i++) s += await Slow(i); return s; }
    public static async Task<string> Branch(bool yes) { if (yes) { int v = await Slow(5); return "yes" + v; } await Task.Yield(); return "no"; }
    public async Task Add(int x) { total += x; int more = await Slow(x); total += more; Console.WriteLine("total " + total); }
    public static async Task<int> Caught(int x)
    {
        try { int v = await Slow(x); if (v > 10) throw new InvalidOperationException("big"); return v; }
        catch (InvalidOperationException e) { Console.WriteLine("caught " + e.Message); return -1; }
        finally { Console.WriteLine("finally " + x); }
    }
    public static async Task<int> Two() { return await Slow(await Slow(1)) + await Slow(3); }
    public static async Task<int> NoWait(int a) { return a + 1; }
    public static async Task WithLambda(int k) { Func<int, Task<int>> f = async x => { int r = await Slow(x); return r + k; }; Console.WriteLine(await f(4)); }
}

class Program
{
    static void Show<T>(IEnumerable<T> items) { foreach (T x in items) Console.Write(x + " "); Console.WriteLine(); }
    static void Main()
    {
        Lambdas.Plain(); Lambdas.Captured(100, "w"); new Lambdas().Own(5); Console.WriteLine(Lambdas.Curry()(3)(4)); Console.WriteLine(Lambdas.Sorted());
        Show(Iterators.Count(3, 6)); Show(Iterators.Words(true)); Show(Iterators.Words(false)); Show(new Iterators().Tagged(4));
        IEnumerator<int> raw = Iterators.Raw(); while (raw.MoveNext()) Console.Write(raw.Current + ","); Console.WriteLine();
        Show(Iterators.Cleaned(2)); Show(Iterators.Cleaned(5)); foreach (int x in Iterators.Cleaned(5)) { if (x == 10) break; Console.WriteLine(x); }
        Show(Iterators.Nested(new int[] { 1, 2 }, new int[] { 3, 4 })); Show(Iterators.OfList(new List<int>(Iterators.Count(1, 9))));
        Show(Iterators.Twice<string>(Iterators.Words(true))); Show(Iterators.Filtered(Iterators.Count(1, 20), x => x % 7 == 0));
        Asyncs.Simple().Wait(); Console.WriteLine(Asyncs.Sum(5).Result); Console.WriteLine(Asyncs.Branch(true).Result + Asyncs.Branch(false).Result);
        Asyncs a = new Asyncs(); a.Add(4).Wait(); a.Add(1).Wait(); Console.WriteLine(Asyncs.Caught(2).Result + Asyncs.Caught(9).Result);
        Console.WriteLine(Asyncs.Two().Result); Console.WriteLine(Asyncs.NoWait(1).Result); Asyncs.WithLambda(1000).Wait();
    }
}
