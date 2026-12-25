// LAB ONLY (1b, re-14): harmless; compiled, rebuilt by our tool, compiled again: both must print the same (lab/java_roundtrip.py).
public class JavaRound {
    static int log; int count; boolean on; float part = 1.5f; String name;
    JavaRound(String n, int c) { name = n + "!"; count = c; }
    int add(int x) { count += x; on = !on; return on ? count : -count; }
    static boolean T(String s, boolean v) { log = log * 2 + (v ? 1 : 0); System.out.print(s); return v; }
    static int gcd(int a, int b) { while (b != 0) { int t = a % b; a = b; b = t; } return a; }
    static String kind(int n) { if (n < 0) return "negative"; else if (n == 0) return "zero"; else if (n < 10 && n % 2 == 1) return "small odd"; return n > 1000 || n == 500 ? "big" : "plain"; }
    static int loops(int n) { int s = 0; for (int i = 0; i < n; i++) { if (i == 3) continue; if (i > 12) break; for (int j = i; j > 0; j--) { if (j % 5 == 4) break; s += j * i; } } do { s -= 7; n--; } while (n > 0); return s; }
    static String pick(int k) { String r = "x"; switch (k) { case 0: r = "a"; break; case 1: case 2: r += "bc"; break; case 3: return "ret"; case 1000: r = r + k; break; default: r = "def"; break; } return r + k; }
    static int safe(String s) { int r = 1; try { r = Integer.parseInt(s); if (r == 5) throw new IllegalStateException("five"); } catch (NumberFormatException e) { r = -1; } catch (IllegalStateException e) { r = e.getMessage().length(); } return r; }
    static int hash(String s) { int h = -2128831035; for (int i = 0; i < s.length(); i++) { h ^= s.charAt(i); h *= 16777619; h = (h << 5) | (h >>> 27); } return h; }
    static long wide(long x) { long y = x * 3L - 10; y ^= 0x5555555555L; return y >> 3 & ~7L | (y > 5 ? 1 : 0); }
    static double real(double x) { if (x >= 1.5) return -x; if (!(x < 0.5)) return x / 3; return Math.sqrt(x) + (int) (x * 100) + (float) x; }
    static int arr(int n) { int[] a = new int[n]; for (int i = 0; i < a.length; i++) a[i] = n - i; a[1] += 5; a[2]++; int[][] j = new int[2][3]; j[0] = a; byte[] b = {1, -2, 3}; return j[0][1] * 100 + a[2] + (j[1] == null ? 1 : 0) + b[1]; }
    static boolean logic(int a, int b) { return (T("a", a > 1) && T("b", b > 1)) || (T("c", a == b) && !T("d", a < 0)); }
    static String chars(String s) { char[] c = s.toCharArray(); for (int i = 0; i < c.length; i++) { if (c[i] >= 'a' && c[i] <= 'z') c[i] = (char) (c[i] - 'a' + 'A'); else if (c[i] == ' ') c[i] = '_'; } return new String(c); }
    static Object cast(Object o) { if (o instanceof String) return ((String) o).length(); if (o instanceof Integer) return (Integer) o + 1; return "none"; }
    static int lam(int n) { java.util.function.IntUnaryOperator f = v -> v * n; java.util.function.IntBinaryOperator g = Math::max; return f.applyAsInt(4) + g.applyAsInt(n, 7); }
    static int endless(int n) { int i = 0; while (true) { i += 3; if (i > n) return i; if (i == 9) { i++; continue; } } }
    public static void main(String[] args) {
        for (int i = -2; i < 14; i++) System.out.println(i + " " + gcd(i * 6 + 100, 36) + kind(i) + loops(i) + pick(i) + wide(i) + " " + endless(i) + " " + lam(i));
        System.out.println(kind(500) + kind(2000) + loops(40) + pick(1000) + safe("12") + safe("x") + safe("5") + " " + hash("ForensicsRE \u0627") + " " + arr(5));
        System.out.println(real(2) + " " + real(1) + " " + real(0.25) + " " + real(Double.NaN));
        for (int a = 0; a < 4; a++) for (int b = 0; b < 4; b++) System.out.println(logic(a, b) + " " + log);
        JavaRound r = new JavaRound("n", 3); System.out.println(r.add(4) + " " + r.add(5) + r.name + r.part + chars("hello World {x}") + cast("abc") + cast(4) + cast(2.5));
    }
}
