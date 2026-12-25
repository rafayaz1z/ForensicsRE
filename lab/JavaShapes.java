// LAB ONLY (1b, re-14): harmless Java code with the common shapes, for the .class reader. javap is the answer key.
package lab.shapes;
import java.util.*;
import java.util.function.*;
public class JavaShapes extends ArrayList<String> implements Comparable<JavaShapes> {
    static final long BIG = 1234567890123L; static final double PI2 = 6.25; static final String WORD = "falcon-2026"; private int count; protected volatile boolean on; float f = 1.5f;
    enum Color { RED, GREEN, BLUE } interface Shape { double area(); } record Point(int x, int y) {} static abstract class Base { abstract int go(long a, double b, String[] c, int[][] d); }
    public JavaShapes(int n) { count = n; }
    public int compareTo(JavaShapes o) { return Integer.compare(count, o.count); }
    static int gcd(int a, int b) { while (b != 0) { int t = a % b; a = b; b = t; } return a; }
    static String pick(int k) { switch (k) { case 0: return "zero"; case 1: case 2: return "few"; case 1000: return "many"; default: return "x" + k; } }
    static int words(String s) { switch (s) { case "red": return 1; case "blue": return 2; } return 0; }
    static int safe(String s) { try { return Integer.parseInt(s); } catch (NumberFormatException e) { return -1; } finally { System.out.println("done \u0627"); } }
    static long wide(long x, float y, double z) { long r = x * 3 - 10; r ^= 0x55L; r >>>= 2; return r + (long) y + (int) z + (r > 5 ? 1 : 0); }
    static int arr(int n) { int[] a = new int[n]; byte[] b = {1, 2, 3}; String[] s = new String[2]; int[][] m = new int[3][4]; for (int i = 0; i < a.length; i++) a[i] += i * b[i % 3]; return a[0] + m[1][2] + s.length; }
    static Object lambda(int n) { Function<Integer, Integer> f = v -> v + n; Supplier<List<String>> s = ArrayList::new; return f.apply(3) + "" + s.get(); }
    synchronized void lock(Object o) { synchronized (o) { count++; } if (o instanceof String) on = !on; }
    static int big() { int v0 = 70000; for (int i = 0; i < 300; i += 200) v0 += i; return v0; }
    public static void main(String... args) throws Exception { System.out.println(gcd(84, 36) + pick(1) + words("red") + safe("7") + wide(9, 2f, 3.5) + arr(4) + lambda(2) + Color.GREEN + new Point(1, 2) + big()); }
}
