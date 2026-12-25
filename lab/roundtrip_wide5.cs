// LAB ONLY (reva-final-02, G55): our own harmless program: numbers that become wider, with and without their sign.
using System;
[Flags] public enum Bits : ulong { None = 0, All32 = 0xFFFFFFFF, Up = 0x100000000 }
public static class Program
{
    static ulong FromInt(int x) => (ulong)(uint)x;
    static ulong Signed(int x) => (ulong)x;
    static long FromUint(uint x) => x;
    static long Back(uint x) => (int)x;
    static ulong Low(ulong x) => x & 0xFFFFFFFF;
    static Bits LowBits(Bits x) => x & Bits.All32;
    static long Mix(int a, uint b) => a + b;
    static double Real(uint x) => x;
    static double RealLong(ulong x) => x;
    static float RealInt(int x) => (float)(uint)x;
    static nuint Native(int x) => (nuint)(uint)x;
    static nint NativeSigned(int x) => x;
    static uint Shift(int x, int n) => (uint)x >> n;
    static ulong Join(int hi, int lo) => ((ulong)(uint)hi << 32) | (uint)lo;
    static ulong OfByte(sbyte x) => (ulong)(uint)x;
    static ulong Sum(int[] a) { ulong s = 0; foreach (int x in a) s += (uint)x; return s; }
    static bool Less(int a, int b) => (uint)a < (uint)b;
    static ulong Rem(int a, ulong b) => (uint)a % b;
    static uint Div(int a, int b) => (uint)a / (uint)b;
    static long Hex() => 0xFFFFFFFFL;
    static ulong Not(int x) => ~(ulong)(uint)x;
    static ulong Checked(int x) { try { return checked((ulong)x); } catch (OverflowException) { return 7; } }
    static byte Narrow(int x) => (byte)(uint)x;
    static uint Cut(int x) => (uint)(byte)x;
    static int Inside(int a, long b) { try { return checked(unchecked((short)b) + a); } catch (OverflowException) { return -3; } }      // only the last step is checked
    static int Unread(int a) { try { int v = 7 / a; return 1; } catch (DivideByZeroException) { return 2; } }
    static uint Two(bool b, int a, byte d) => b ? (uint)a : d;
    static bool Below(Bits x) => (long)x < 0;
    static bool Above(long a, long b) => (ulong)a >= (ulong)b;
    static bool Most(byte b) => 3500166455u >= b;
    static long Minus(uint x) => -(int)x;
    static uint ShiftOne(uint n) => (uint)(1 << (int)n);
    static uint Known(ulong x) { try { return checked((uint)unchecked((int)x)); } catch (OverflowException) { return 5; } }
    public static void Main()
    {
        foreach (int x in new[] { 0, 1, -1, int.MinValue, int.MaxValue, -77 })
        {
            Console.WriteLine($"{FromInt(x)} {Signed(x)} {FromUint((uint)x)} {Back((uint)x)} {Low((ulong)x)} {LowBits((Bits)x)} {Mix(x, (uint)x)}");
            Console.WriteLine($"{Real((uint)x)} {RealLong((ulong)x)} {RealInt(x)} {Native(x)} {NativeSigned(x)} {Shift(x, 3)} {Join(x, x)} {OfByte((sbyte)x)}");
            Console.WriteLine($"{Sum(new[] { x, x, 5 })} {Less(x, 5)} {Rem(x, 1000)} {Div(x, 7)} {Not(x)} {Checked(x)} {Narrow(x)}");
            Console.WriteLine($"{Cut(x)} {Inside(x, x)} {Unread(x)} {Two(x > 1, x, (byte)x)} {Below((Bits)x)} {Above(x, 5)} {Most((byte)x)} {Minus((uint)x)} {ShiftOne((uint)x)} {Known((ulong)x)}");
        }
        Console.WriteLine(Hex());
    }
}
