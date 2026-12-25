// LAB ONLY (1b, re-17): harmless; finally, synchronized and generics. Compiled, rebuilt by our tool, compiled again: both must print the same.
import java.util.*;
public class JavaRound2<T extends Comparable<T>> implements Comparable<JavaRound2<T>> {
    static StringBuilder log = new StringBuilder(); final List<T> items = new ArrayList<>(); T best; int count; private final Object lock = new Object();
    static void say(Object o) { log.append(o).append(' '); }
    static int plain(String s) { int r = 0; try { r = Integer.parseInt(s); } finally { say("f" + r); } return r; }
    static int early(int n) { try { if (n == 1) return 10; if (n == 2) throw new IllegalStateException("two"); say("body"); } finally { say("end" + n); } return n; }
    static int both(String s) { int r = 5; try { r = Integer.parseInt(s); if (r > 100) return r; } catch (NumberFormatException e) { r = -1; say("nfe"); } finally { r += 1000; say(r); } return r; }
    static int three(String s) { try { return s.length() / Integer.parseInt(s); } catch (NumberFormatException e) { return -1; } catch (ArithmeticException e) { say("div"); throw e; } finally { say("3"); } }
    static int looped(int n) { int s = 0; for (int i = 0; i < n; i++) { try { if (i == 2) continue; if (i == 5) break; s += i; } finally { s += 100; } } return s; }
    static int deep(int n) { int s = 0; try { try { if (n > 3) throw new RuntimeException("x"); s = 1; } finally { s += 10; say("in"); } s += 100; } catch (RuntimeException e) { s += 5000; } finally { if (s > 50) say("big"); else say("small"); } return s; }
    static int choice(int n) { try { say(n); } finally { for (int i = 0; i < n; i++) { if (i == 3) break; say(i * i); } } return n * 2; }
    int locked(int n) { synchronized (lock) { count += n; if (count > 10) return -count; count++; } return count; }
    static int twice(Object a, int n) { int r = n; synchronized (a) { synchronized (JavaRound2.class) { r *= 3; } r++; } return r; }
    int guarded(String s) { synchronized (this) { try { count += Integer.parseInt(s); } catch (NumberFormatException e) { count = 0; } finally { count++; } } return count; }
    JavaRound2<T> add(T item) { items.add(item); if (best == null || item.compareTo(best) > 0) best = item; return this; }
    T best() { return best; }
    static <K, V extends Number> Map<K, List<V>> group(Map<K, List<V>> into, K key, V value) { List<V> l = into.get(key); if (l == null) { l = new ArrayList<>(); into.put(key, l); } l.add(value); return into; }
    static <E> E first(List<? extends E> l, E other) { for (E e : l) return e; return other; }
    static long total(Collection<? extends Number> c) { long s = 0; for (Number n : c) s += n.longValue(); return s; }
    public int compareTo(JavaRound2<T> o) { return Integer.compare(items.size(), o.items.size()); }
    static void attempt(int what, String s) { try { say(what == 0 ? plain(s) : what == 1 ? early(Integer.parseInt(s)) : what == 2 ? both(s) : three(s)); } catch (RuntimeException e) { say(e.getMessage()); } }
    public static void main(String[] args) {
        for (int w = 0; w < 4; w++) for (String s : new String[] {"1", "2", "0", "x", "500"}) attempt(w, s);
        for (int i = 0; i < 8; i++) { say(looped(i)); say(deep(i)); say(choice(i)); say(twice("k", i)); }
        JavaRound2<String> a = new JavaRound2<>(), b = new JavaRound2<>(); a.add("pear").add("zebra").add("apple"); b.add("one");
        say(a.best()); say(a.best().length()); say(a.compareTo(b)); say(a.locked(4)); say(a.locked(7)); say(a.guarded("12")); say(a.guarded("q"));
        Map<String, List<Integer>> m = new TreeMap<>(); group(m, "a", 1); group(m, "b", 2); say(group(m, "a", 3)); say(first(m.get("a"), 9)); say(first(new ArrayList<Integer>(), 9)); say(total(m.get("a")));
        System.out.println(log);
    }
}
