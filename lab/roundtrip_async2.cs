// LAB ONLY (reva-final-02): own harmless program for lab/dotnet_roundtrip3.py and tests/data/final02/.
// Async iterators with a cancellation token of the caller, await foreach inside try, yield inside await foreach; an indexer with a name
// of its own; events with add and remove of their own; constants of an enum of another program. It prints what it does; nothing here touches the computer.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;

public class Log : IDisposable, IAsyncDisposable
{
    public static List<string> Lines = new List<string>();
    readonly string name;
    public Log(string name) { this.name = name; Lines.Add("open " + name); }
    public void Dispose() { Lines.Add("close " + name); }
    public async ValueTask DisposeAsync() { await Task.Yield(); Lines.Add("async close " + name); }
}

public static class Streams
{
    public static async IAsyncEnumerable<int> Count(int n, [EnumeratorCancellation] CancellationToken token = default)
    {
        for (int i = 0; i < n; i++)
        {
            token.ThrowIfCancellationRequested();
            await Task.Yield();
            yield return i;
        }
    }

    public static async IAsyncEnumerable<string> Text(IAsyncEnumerable<int> source, [EnumeratorCancellation] CancellationToken token = default)
    {
        await foreach (int x in source.WithCancellation(token).ConfigureAwait(false))
        {
            if (x == 3) continue;
            yield return "t" + x;
        }
    }

    public static async IAsyncEnumerable<string> Guarded(int n, bool stop, [EnumeratorCancellation] CancellationToken token)
    {
        Log log = new Log("a");
        try
        {
            await foreach (int x in Count(n, token).ConfigureAwait(false))
            {
                if (stop && x == 2) yield break;
                yield return "g" + x;
            }
            yield return "last";
        }
        finally
        {
            log.Dispose();
        }
        Log.Lines.Add("behind");
    }

    public static async IAsyncEnumerable<int> Two(int n, [EnumeratorCancellation] CancellationToken token = default)
    {
        using (Log log = new Log("b"))
        {
            await using (Log other = new Log("c"))
            {
                await foreach (string s in Guarded(n, false, token))
                {
                    yield return s.Length;
                }
            }
        }
    }

    public static IAsyncEnumerable<T> Outer<T>(IAsyncEnumerable<T> source, int skip, CancellationToken token = default)
    {
        return Core(source, skip, token);

        static async IAsyncEnumerable<T> Core(IAsyncEnumerable<T> source, int skip, [EnumeratorCancellation] CancellationToken token)
        {
            using Log log = new Log("d");
            await foreach (T x in source.ConfigureAwait(false).WithCancellation(token))
            {
                if (skip-- > 0) continue;
                yield return x;
            }
        }
    }
}

public class Shelf
{
    readonly int[] rows = { 1, 2, 3 };
    [IndexerName("Row")]
    public int this[int i] { get { return rows[i]; } set { rows[i] = value; } }
    EventHandler kept;
    public event EventHandler Moved
    {
        add { Log.Lines.Add("add"); kept += value; }
        remove { Log.Lines.Add("remove"); kept -= value; }
    }
    public void Move() { kept?.Invoke(this, EventArgs.Empty); }
}

[AttributeUsage(AttributeTargets.Class | AttributeTargets.Struct, AllowMultiple = true)]
public class DayAttribute : Attribute
{
    public DayOfWeek Day;
    public DayAttribute(DayOfWeek day) { Day = day; }
    public BindingFlags Flags { get; set; }
}

[Day(DayOfWeek.Friday, Flags = BindingFlags.Public | BindingFlags.Static)]
[Day((DayOfWeek)9)]
public class Marked { }

public static class Program
{
    public static async Task Main()
    {
        await foreach (string s in Streams.Text(Streams.Count(5))) Console.WriteLine(s);
        await foreach (string s in Streams.Guarded(3, false, default)) Console.WriteLine(s);
        await foreach (string s in Streams.Guarded(5, true, default)) Console.WriteLine(s);
        await foreach (string s in Streams.Guarded(5, false, default)) { Console.WriteLine(s); break; }
        await foreach (int i in Streams.Two(2)) Console.WriteLine(i);
        await foreach (int i in Streams.Outer(Streams.Count(4), 2)) Console.WriteLine(i);
        CancellationTokenSource cancel = new CancellationTokenSource();
        try
        {
            await foreach (string s in Streams.Guarded(9, false, default).WithCancellation(cancel.Token))
            {
                Console.WriteLine(s);
                if (s == "g1") cancel.Cancel();
            }
        }
        catch (OperationCanceledException) { Console.WriteLine("canceled"); }
        using CancellationTokenSource other = new CancellationTokenSource();
        await foreach (int i in Streams.Two(2, other.Token).WithCancellation(new CancellationTokenSource().Token)) Console.WriteLine(i);
        Shelf shelf = new Shelf();
        shelf[1] = shelf[0] + 9;
        Console.WriteLine(shelf[1] + " " + string.Join(",", typeof(Shelf).GetProperties().Select(p => p.Name)));
        EventHandler h = (a, b) => Console.WriteLine("moved");
        shelf.Moved += h; shelf.Move(); shelf.Moved -= h; shelf.Move();
        foreach (DayAttribute d in typeof(Marked).GetCustomAttributes<DayAttribute>().OrderBy(d => (int)d.Day)) Console.WriteLine(d.Day + " " + d.Flags);
        foreach (string line in Log.Lines) Console.WriteLine(line);
    }
}
