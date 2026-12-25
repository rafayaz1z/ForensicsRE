// LAB ONLY (G55, re-13): harmless functions with all common shapes of code. Compiled, read by our tool, rebuilt, compiled again;
// both programs must print the same lines (lab/dotnet_roundtrip.py).
using System;
using System.Collections.Generic;
public class Shape { public int Sides = 4; protected string name; static int made; public Shape(string n) { name = n; made++; } public virtual double Area(double a) { return a * a; } public string Name { get { return name; } set { name = value + "!"; } } public static int Made { get { return made; } } }
public class Round : Shape { public Round(string n) : base(n + "-round") { Sides = 0; } public override double Area(double r) { return r * r * 3.0; } }
public class Node { public int Value; public Node Next; }
public enum Level { None, Low, High = 7 }
public class Program {
 static string Rank(Level l, System.DayOfWeek d) { string r = ""; if (l != 0) r += "some"; if (l == 0 && d != 0) r += "day"; while (l != 0) { l = l - 1; r += "."; } return d == 0 ? r + "sunday" : r; }
 static int log = 0; static bool T(string s, bool v) { log = log * 2 + (v ? 1 : 0); Console.Write(s); return v; }
 public static int Gcd(int a, int b) { while (b != 0) { int t = a % b; a = b; b = t; } return a; }
 public static string Kind(int n) { if (n < 0) return "negative"; else if (n == 0) return "zero"; else if (n < 10 && n % 2 == 1) return "small odd"; return n > 1000 || n == 500 ? "big" : "plain"; }
 public static int Loops(int n) { int s = 0; for (int i = 0; i < n; i++) { if (i == 3) continue; if (i > 12) break; for (int j = i; j > 0; j--) { if (j % 5 == 4) break; s += j * i; } } do { s -= 7; n--; } while (n > 0); return s; }
 public static string Pick(int k) { string r = "x"; switch (k) { case 0: r = "a"; break; case 1: case 2: r += "bc"; break; case 3: return "ret"; case 5: r = r + k; break; default: r = "def"; break; } return r + k; }
 public static string Words(string s) { switch (s) { case "red": return "rot"; case "blue": return "blau"; } return s + "?"; }
 public static int Safe(string s) { int r = 1; try { r = int.Parse(s); if (r == 5) throw new InvalidOperationException("five"); } catch (FormatException) { r = -1; } catch (InvalidOperationException e) { r = e.Message.Length; } finally { log++; } return r; }
 public static uint Hash(string s) { uint h = 2166136261; foreach (char c in s) { h ^= c; h *= 16777619; h = (h << 5) | (h >> 27); } return h; }
 public static long Wide(long x) { long y = x * 3L - 10; y ^= 0x5555555555L; return y >> 3 & ~7L; }
 public static double Real(double x) { if (x >= 1.5) return -x; if (!(x < 0.5)) return x / 3; return Math.Sqrt(x) + (int)(x * 100) + (float)x; }
 public static int List(int n) { Node head = null; for (int i = 0; i < n; i++) head = new Node { Value = i * i, Next = head }; int s = 0; while (head != null) { s = s * 3 + head.Value; head = head.Next; } return s; }
 public static string Gen(int n) { var d = new Dictionary<string, int>(); var l = new List<int>(); for (int i = 0; i < n; i++) { l.Add(i * 7 % 5); d["k" + i % 3] = i; } int s = 0; foreach (int x in l) s += x; return s + ":" + d["k1"] + ":" + d.ContainsKey("zz") + l.Count; }
 public static int Arr(int n) { int[] a = new int[n]; for (int i = 0; i < a.Length; i++) a[i] = n - i; a[1] += 5; a[2]++; int[][] j = new int[2][]; j[0] = a; return j[0][1] * 100 + a[2] + (j[1] == null ? 1 : 0); }
 public static void Swap(ref int a, out int b) { b = a; a = a + 1; }
 public static bool Logic(int a, int b) { return (T("a", a > 1) && T("b", b > 1)) || (T("c", a == b) && !T("d", a < 0)); }
 public static string Chars(string s) { char[] c = s.ToCharArray(); for (int i = 0; i < c.Length; i++) { if (c[i] >= 'a' && c[i] <= 'z') c[i] = (char)(c[i] - 'a' + 'A'); else if (c[i] == ' ') c[i] = '_'; } return new string(c); }
 public static int Tern(int a, int b) { int m = a > b ? a : b; return (a < 0 ? -a : a) + m * (b == 0 ? 1 : 2); }
 public static object Cast(object o) { string s = o as string; if (s != null) return s.Length; if (o is int) return (int)o + 1; return "none"; }
 public static int Act(int n) { Func<int, int> f = Twice; return f(n) + f(2); }
 static int Twice(int x) { return x * 2; }
 public static int Endless(int n) { int i = 0; while (true) { i += 3; if (i > n) return i; if (i == 9) { i++; continue; } } }
 public static string Check(int a) { string r = ""; try { r += checked(a * 100000); r += checked((byte)(a / 10)); r += checked((uint)a + 1u); } catch (OverflowException) { r += "over"; } return r; }
 public static void Main(string[] args) {
  for (int i = -2; i < 14; i++) { Console.WriteLine(i + " " + Gcd(i * 6 + 100, 36) + Kind(i) + Loops(i) + Pick(i) + Tern(i, 5 - i) + " " + Wide(i) + " " + Endless(i) + " " + Act(i)); }
  Console.WriteLine(Kind(500) + Kind(2000) + Kind(400) + Loops(40) + Words("red") + Words("blue") + Words("pink"));
  Console.WriteLine(Safe("12") + " " + Safe("x") + " " + Safe("5") + " " + log + " " + Hash("ForensicsRE \u0627") + " " + List(6) + " " + Gen(11) + " " + Arr(5));
  Console.WriteLine(Check(5) + Check(30000) + Check(9000) + Check(-5));
  Console.WriteLine(Real(2) + " " + Real(1) + " " + Real(0.25) + " " + Real(double.NaN));
  int p = 4, q; Swap(ref p, out q); Console.WriteLine(p * 10 + q);
  for (int a = 0; a < 4; a++) for (int b = 0; b < 4; b++) Console.WriteLine(Logic(a, b) + " " + log);
  Console.WriteLine(Rank(Level.None, System.DayOfWeek.Sunday) + Rank(Level.High, System.DayOfWeek.Friday) + Rank(Level.None, System.DayOfWeek.Monday));
  Console.WriteLine(Chars("hello World {x}") + Cast("abc") + Cast(4) + Cast(2.5));
  Shape s = new Round("r"), t = new Shape("s"); s.Name = "new"; Console.WriteLine(s.Name + s.Area(2) + t.Area(3) + t.Name + s.Sides + t.Sides + Shape.Made);
 }
}
