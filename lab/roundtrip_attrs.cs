// LAB ONLY (rx-21): own harmless program with attributes, events and an async iterator, for lab/dotnet_roundtrip3.py.
// It prints what reflection sees of its own attributes, so a rebuilt copy that loses an attribute prints something else.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

public enum Kind { One, Two = 5, Big = 1000 }

[AttributeUsage(AttributeTargets.All, AllowMultiple = true)]
public class NoteAttribute : Attribute
{
    public string Text;
    public int Level { get; set; }
    public Kind Sort;
    public NoteAttribute(string text) { Text = text; }
    public NoteAttribute(string text, int level, Kind kind) { Text = text; Level = level; Sort = kind; }
    public NoteAttribute(Type type, bool flag, double size) { Text = type.Name + flag + size; }
    public NoteAttribute(int[] list) { Text = string.Join("-", list); }
    public override string ToString() { return Text + "/" + Level + "/" + Sort; }
}

[Note("class", Level = 3)]
[Note(typeof(string), true, 2.5)]
[Obsolete("old shop")]
public class Shop
{
    public event EventHandler Opened;
    private EventHandler closed;
    public event EventHandler Closed
    {
        add { closed += value; Console.WriteLine("added"); }
        remove { closed -= value; Console.WriteLine("removed"); }
    }
    [Note("field")] public int Count;
    [Note(new int[] { 1, 2, 3 })] public string Name = "corner";

    [Note("method", 2, Kind.Two, Sort = Kind.Big)]
    public void Open()
    {
        Count++;
        Opened?.Invoke(this, EventArgs.Empty);
        closed?.Invoke(this, EventArgs.Empty);
    }

    public static async IAsyncEnumerable<int> Squares(int n)
    {
        for (int i = 0; i < n; i++)
        {
            await Task.Yield();
            if (i == 3)
                continue;
            yield return i * i;
        }
    }

    public static async IAsyncEnumerable<string> Words(string text)
    {
        foreach (string word in text.Split(' '))
        {
            await Task.Delay(1);
            yield return word.ToUpper();
        }
        yield return "end";
    }
}

[StructLayout(LayoutKind.Explicit, Size = 16)]
public struct Pair
{
    [FieldOffset(0)] public int Whole;
    [FieldOffset(0)] public float Part;
    [FieldOffset(8)] public long Far;
}

[Serializable]
public class Native
{
    [NonSerialized] public int Skipped;

    [DllImport("libc", EntryPoint = "getpid", SetLastError = true)]
    public static extern int Pid();

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static int Slow(int x) { return x * 3; }

    [Note("prop")]
    public string Label { get; set; } = "label";
}

public static class Program
{
    static void Show(MemberInfo m)
    {
        foreach (string a in m.GetCustomAttributes(false).Select(a => a.GetType().Name + ":" + a).OrderBy(x => x))
            Console.WriteLine(m.Name + " " + a);
    }

    public static async Task Main()
    {
        Show(typeof(Shop));
        Console.WriteLine(typeof(Pair).StructLayoutAttribute.Value + " " + typeof(Pair).StructLayoutAttribute.Size + " " + Marshal.SizeOf<Pair>());
        foreach (FieldInfo f in typeof(Pair).GetFields().OrderBy(x => x.Name))
            Console.WriteLine(f.Name + " " + Marshal.OffsetOf<Pair>(f.Name));
        Console.WriteLine(typeof(Native).IsSerializable + " " + typeof(Native).GetField("Skipped").IsNotSerialized);
        Console.WriteLine(typeof(Native).GetMethod("Slow").MethodImplementationFlags + " " + typeof(Native).GetMethod("Pid").Attributes);
        Show(typeof(Native).GetProperty("Label"));
        Console.WriteLine(Native.Slow(14) + new Native().Label);
        foreach (MemberInfo m in typeof(Shop).GetMembers().OrderBy(x => x.Name))
            Show(m);
        Shop s = new Shop();
        s.Opened += (o, e) => Console.WriteLine("opened " + ((Shop)o).Count);
        EventHandler h = (o, e) => Console.WriteLine("closed");
        s.Closed += h;
        s.Open();
        s.Closed -= h;
        s.Open();
        Console.WriteLine(typeof(Shop).GetEvents().Length);
        await foreach (int x in Shop.Squares(6))
            Console.WriteLine(x);
        await foreach (string w in Shop.Words("a quiet shop"))
            Console.WriteLine(w);
    }
}
