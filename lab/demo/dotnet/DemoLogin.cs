// Harmless sample for the Code Viewer demo (scenario 5). It is compiled and read, never run.
// Planted on purpose: a password kept as plain text inside the program, and one Windows function declared by name.
using System;
using System.Runtime.InteropServices;

namespace Demo
{
    public static class Login
    {
        [DllImport("kernel32.dll")]
        static extern uint GetTickCount();

        public static bool CheckPassword(string password)
        {
            return password == "falcon-2026";
        }

        public static int Sum(int[] marks)
        {
            int total = 0;
            foreach (int m in marks) total += m;
            return total;
        }

        public static string Describe(int kind)
        {
            switch (kind)
            {
                case 0: return "guest";
                case 1: return "student";
                case 2: return "teacher";
                case 3: return "admin";
                default: return "unknown – اردو";
            }
        }

        static int Main(string[] args)
        {
            try
            {
                Console.WriteLine(CheckPassword(args[0]) ? "Welcome" : "Wrong password");
                return (int)(GetTickCount() % 2);
            }
            catch (IndexOutOfRangeException)
            {
                Console.WriteLine("Usage: login PASSWORD");
                return 2;
            }
        }
    }

    public interface IShape { double Area(); }

    public class Box<T>
    {
        T value;
        public Box(T v) { value = v; }
        public T Get() { return value; }

        public class Inner
        {
            public double Half(double x) { return x / 2.5; }
            public long Big() { return 1234567890123L; }
        }
    }
}
