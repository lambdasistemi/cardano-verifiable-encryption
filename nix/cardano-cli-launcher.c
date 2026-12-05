/* Starts the pinned cardano-cli that sits beside this program, through the loader and the
 * libraries that sit beside it too, so that the tool runs in a root that holds nothing else.
 * Layout, relative to this program: cardano-cli-files/cardano-cli and cardano-cli-files/lib/.
 *
 * It uses no C library, so that it carries no path of any library with it: it asks the system for
 * its own place, builds three paths from it and starts the loader. The only absolute path it names is
 * /proc/self/exe, where the system tells a program its own place; when that is not there (a root
 * without /proc) it uses the path it was started by. */

static long call3(long number, long a, long b, long c) {
    long result;
    __asm__ volatile("syscall"
                     : "=a"(result)
                     : "a"(number), "D"(a), "S"(b), "d"(c)
                     : "rcx", "r11", "memory");
    return result;
}

#define SYS_write 1
#define SYS_readlink 89
#define SYS_execve 59
#define SYS_exit 60
#define PATH_MAX 4096

static unsigned long length_of(const char *text) {
    unsigned long length = 0;
    while (text[length]) length++;
    return length;
}

static void say(const char *a, const char *b) {
    call3(SYS_write, 2, (long)"cardano-cli: ", 13);
    call3(SYS_write, 2, (long)a, (long)length_of(a));
    if (b) call3(SYS_write, 2, (long)b, (long)length_of(b));
    call3(SYS_write, 2, (long)"\n", 1);
}

static int append(char *to, unsigned long *used, const char *text) {
    unsigned long length = length_of(text);
    if (*used + length + 1 > PATH_MAX) return 0;
    for (unsigned long at = 0; at <= length; at++) to[*used + at] = text[at];
    *used += length;
    return 1;
}

static int path_for(char *to, const char *place, const char *rest) {
    unsigned long used = 0;
    to[0] = 0;
    return append(to, &used, place) && append(to, &used, rest);
}

static int start(long *stack) {
    long count = stack[0];
    char **arguments = (char **)(stack + 1);
    char **environment = arguments + count + 1;
    static char self[PATH_MAX], loader[PATH_MAX], library[PATH_MAX], tool[PATH_MAX];
    long length = call3(SYS_readlink, (long)"/proc/self/exe", (long)self, PATH_MAX - 1);
    if (length > 0) {
        self[length] = 0;
    } else {
        unsigned long used = 0;
        const char *started = arguments[0];
        int slash = 0;
        for (const char *at = started; *at; at++) if (*at == '/') slash = 1;
        if (!slash) {
            say("cannot find its own place from ", started);
            return 127;
        }
        self[0] = 0;
        if (!append(self, &used, started)) {
            say("the path it was started by is too long", 0);
            return 127;
        }
    }
    long last = -1;
    for (long at = 0; self[at]; at++) if (self[at] == '/') last = at;
    if (last < 0) {
        say("its own place is not a path: ", self);
        return 127;
    }
    self[last] = 0;
    if (!path_for(loader, self, "/cardano-cli-files/lib/ld-linux-x86-64.so.2")
        || !path_for(library, self, "/cardano-cli-files/lib")
        || !path_for(tool, self, "/cardano-cli-files/cardano-cli")) {
        say("the place of the archive is too long", 0);
        return 127;
    }
    char *words[4096];
    long used = 0;
    words[used++] = loader;
    words[used++] = "--library-path";
    words[used++] = library;
    words[used++] = "--argv0";
    words[used++] = "cardano-cli";
    words[used++] = tool;
    for (long at = 1; at < count && used < 4095; at++) words[used++] = arguments[at];
    words[used] = 0;
    call3(SYS_execve, (long)loader, (long)words, (long)environment);
    say("cannot start ", loader);
    return 127;
}

__attribute__((used)) static void entry(long *stack) {
    call3(SYS_exit, start(stack), 0, 0);
    for (;;) {}
}

__asm__(".globl _start\n"
        "_start:\n"
        "  xor %ebp, %ebp\n"
        "  mov %rsp, %rdi\n"
        "  and $-16, %rsp\n"
        "  call entry\n");
