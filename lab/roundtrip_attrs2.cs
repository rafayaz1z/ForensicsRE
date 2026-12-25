// LAB ONLY (rx-26): own harmless program for lab/dotnet_roundtrip3.py and tests/data/rx26/attrs2-opt.dll.
// Attributes of parameters, return values, the assembly and the module; MarshalAs; a fixed buffer; DeclSecurity;
// explicit interface properties, events and methods; an async iterator with yield inside try/finally.
// It prints what reflection sees of these, so a rebuilt copy that loses one prints something else. Nothing here touches the computer.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Permissions;
using System.Threading.Tasks;

[assembly: Mark("assembly")]
[module: Mark("module")]

[AttributeUsage(AttributeTargets.All, AllowMultiple = true)]
public class MarkAttribute : Attribute
{
    public string Text;
    public MarkAttribute(string text) { Text = text; }
    public override string ToString() { return Text; }
}

public unsafe struct Buffer
{
    public fixed int Values[4];
    public fixed byte Name[8];
    public int Count;
}

[StructLayout(LayoutKind.Sequential)]
public struct Packet
{
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 16)]
    public string Label;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 3, ArraySubType = UnmanagedType.U2)]
    public ushort[] Parts;
    [MarshalAs(UnmanagedType.Bool)]
    public bool Ready;
}

public interface IGrid
{
    int this[int x, int y] { get; set; }
}

public class Grid : IGrid
{
    private readonly int[] cells = new int[9];

    public string this[string key] => "key " + key;

    int IGrid.this[int x, int y]
    {
        get { return cells[x * 3 + y]; }
        set { cells[x * 3 + y] = value; }
    }
}

public interface IShape
{
    int Size { get; set; }
    event EventHandler Changed;
    string Name();
}

public class Box : IShape
{
    private int size;
    private EventHandler changed;

    int IShape.Size
    {
        get { return size; }
        set { size = value; }
    }

    event EventHandler IShape.Changed
    {
        add { changed += value; }
        remove { changed -= value; }
    }

    string IShape.Name()
    {
        return "box";
    }

    public void Touch()
    {
        changed?.Invoke(this, EventArgs.Empty);
    }
}

public static class Checks
{
    [return: MarshalAs(UnmanagedType.I1)]
    [return: Mark("returns")]
    public static bool Check([Mark("first")] int a, [In, Out] int[] list, [MarshalAs(UnmanagedType.LPWStr)] string text, [Optional] object extra)
    {
        return a > list.Length && text != null && extra == null;
    }

    [SecurityPermission(SecurityAction.Demand, Flags = SecurityPermissionFlag.UnmanagedCode)]
    public static int Secure()
    {
        return 7;
    }

    public static async IAsyncEnumerable<int> Count(int n)
    {
        try
        {
            for (int i = 0; i < n; i++)
            {
                await Task.Yield();
                yield return i * 2;
            }
        }
        finally
        {
            Console.WriteLine("count done");
        }
    }
}

public static class Program
{
    static string Show(IEnumerable<object> items)
    {
        return string.Join(",", items.Select(a => a is MarshalAsAttribute m ? "MarshalAs:" + m.Value + "/" + m.SizeConst + "/" + m.ArraySubType
            : a.GetType().Name + ":" + a).OrderBy(x => x));
    }

    public static async Task Main()
    {
        Console.WriteLine("assembly " + Show(typeof(Program).Assembly.GetCustomAttributes(typeof(MarkAttribute), false)));
        Console.WriteLine("module " + Show(typeof(Program).Module.GetCustomAttributes(typeof(MarkAttribute), false)));
        MethodInfo check = typeof(Checks).GetMethod("Check");
        Console.WriteLine("return " + Show(check.ReturnParameter.GetCustomAttributes(false)));
        foreach (ParameterInfo p in check.GetParameters())
            Console.WriteLine("param " + p.Name + " " + p.Attributes + " " + Show(p.GetCustomAttributes(false)));
        foreach (FieldInfo f in typeof(Packet).GetFields())
            Console.WriteLine("field " + f.Name + " " + Show(f.GetCustomAttributes(false)));
        Console.WriteLine("packet size " + Marshal.SizeOf<Packet>());
        FixedBufferAttribute fb = typeof(Buffer).GetField("Values").GetCustomAttribute<FixedBufferAttribute>();
        Console.WriteLine("fixed " + fb.ElementType.Name + " " + fb.Length + " " + Marshal.SizeOf<Buffer>());
        Buffer b = new Buffer();
        unsafe
        {
            b.Values[2] = 42;
            b.Name[0] = 7;
            Console.WriteLine("buffer " + b.Values[2] + " " + b.Name[0]);
        }
        IShape s = new Box();
        s.Size = 5;
        int seen = 0;
        s.Changed += (sender, e) => seen++;
        ((Box)s).Touch();
        Console.WriteLine("shape " + s.Size + " " + s.Name() + " " + seen);
        Console.WriteLine("box methods " + string.Join(",", typeof(Box).GetMethods(BindingFlags.Instance | BindingFlags.NonPublic).Select(m => m.Name).OrderBy(x => x)));
        IGrid g = new Grid();
        g[1, 2] = 9;
        Console.WriteLine("grid " + g[1, 2] + " " + new Grid()["a"]);
        Func<int, int> twice = [Mark("lambda")] [return: Mark("lambda returns")] ([Mark("lambda param")] int v) => v * 2 + seen;
        Console.WriteLine("lambda " + twice(4) + " " + Show(twice.Method.GetCustomAttributes(typeof(MarkAttribute), false))
            + " " + Show(twice.Method.ReturnParameter.GetCustomAttributes(typeof(MarkAttribute), false))
            + " " + Show(twice.Method.GetParameters()[0].GetCustomAttributes(typeof(MarkAttribute), false)));
        Console.WriteLine("local " + Local(3));
        [Mark("local")] static int Local([Mark("local param")] int w) => w + 1;
        Console.WriteLine("secure " + Checks.Secure());
        await foreach (int x in Checks.Count(3))
            Console.WriteLine("count " + x);
        Console.WriteLine("check " + Checks.Check(5, new int[2], "t", null));
    }
}
