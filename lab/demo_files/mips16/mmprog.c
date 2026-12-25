/* rx-16: own microMIPS test program (clang --target=mips-linux-gnu -mmicromips), never run. */
int table[8] = {1, 2, 3, 4, 5, 6, 7, 8};

static int weigh(int x) { return x * 3 + table[x & 7]; }

int count(const char *p) {
    int n = 0;
    while (*p++)
        n++;
    return n;
}

int __start(int a, int b) {
    int s = 0;
    for (int i = 0; i < a; i++) {
        s += weigh(i) * b;
        if (s > 1000)
            s -= a;
        else if (s < -50)
            s ^= 0x5a5a;
    }
    return s + count("microMIPS") + (s >> 3) + ((unsigned)s % 7);
}
