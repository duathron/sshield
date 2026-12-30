/* A stand-in for `ssh` for the pass-through tests (test_passthrough.py). Plain C, so that nothing but the kernel and
 * the C library has touched the process before it looks: a Python or Rust program would already have changed SIGPIPE.
 *
 * It writes what it was started with to the file `$STUB_DIR/<its pid>.report`, one fact per line, bytes as hex:
 *   pid, ppid, argv0, arg (each), env (each), cwd, fd (each open descriptor: number, close-on-exec, file type),
 *   blocked (signals in the mask), ignored (signals that are ignored).
 * Every call also adds a line to `$STUB_DIR/calls`: `G <pid>` when `-G` is an argument, else `N <pid>`.
 *
 * The call ends with status `$STUB_EXIT` (default 0) after it has written its report; `-G` is no special case.
 * `STUB_LOSE_EMPTY=1` makes it a faulty witness that leaves empty arguments out of its report (the null control).
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern char **environ;

static void hex(FILE *f, const char *key, const char *s) {
    fprintf(f, "%s ", key);
    for (; *s; s++) {
        fprintf(f, "%02x", (unsigned char)*s);
    }
    fputc('\n', f);
}

static int env_int(const char *name, int fallback) {
    const char *v = getenv(name);
    return v ? atoi(v) : fallback;
}

int main(int argc, char **argv) {
    const char *dir = getenv("STUB_DIR");
    char path[4096];
    int is_g = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-G") == 0) {
            is_g = 1;
        }
    }
    if (!dir) {
        return 99;
    }
    snprintf(path, sizeof path, "%s/calls", dir);
    FILE *calls = fopen(path, "a");
    if (calls) {
        fprintf(calls, "%s %d\n", is_g ? "G" : "N", (int)getpid());
        fclose(calls);
    }
    snprintf(path, sizeof path, "%s/%d.report", dir, (int)getpid());
    FILE *f = fopen(path, "w");
    if (!f) {
        return 98;
    }
    int lose_empty = env_int("STUB_LOSE_EMPTY", 0);
    fprintf(f, "pid %d\nppid %d\n", (int)getpid(), (int)getppid());
    hex(f, "argv0", argv[0]);
    for (int i = 1; i < argc; i++) {
        if (lose_empty && argv[i][0] == 0) {
            continue;
        }
        hex(f, "arg", argv[i]);
    }
    for (char **e = environ; *e; e++) {
        hex(f, "env", *e);
    }
    char cwd[4096];
    if (getcwd(cwd, sizeof cwd)) {
        hex(f, "cwd", cwd);
    }
    for (int fd = 0; fd < 256; fd++) {
        int flags = fcntl(fd, F_GETFD);
        if (flags < 0) {
            continue;
        }
        struct stat st;
        int kind = fstat(fd, &st) == 0 ? (int)(st.st_mode & S_IFMT) : -1;
        fprintf(f, "fd %d %d %o\n", fd, flags & FD_CLOEXEC ? 1 : 0, kind);
    }
    sigset_t mask;
    sigemptyset(&mask);
    sigprocmask(SIG_BLOCK, NULL, &mask);
    fputs("blocked", f);
    for (int sig = 1; sig < 32; sig++) {
        if (sigismember(&mask, sig) == 1) {
            fprintf(f, " %d", sig);
        }
    }
    fputs("\nignored", f);
    for (int sig = 1; sig < 32; sig++) {
        struct sigaction old;
        if (sigaction(sig, NULL, &old) == 0 && old.sa_handler == SIG_IGN) {
            fprintf(f, " %d", sig);
        }
    }
    fputc('\n', f);
    fclose(f);
    return env_int("STUB_EXIT", 0);
}
