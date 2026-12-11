/*
 * fake_syscalls: run a program and fake selected system-call results.
 *
 * The program and all its children run under ptrace. A seccomp filter
 * stops them only at the system calls handled here, so everything else
 * runs at full speed. Faked: user and group ids, and for paths listed in
 * a rules file the path itself (redirect) and owner, group and mode.
 *
 * Linux on x86-64 only. See README.md.
 */
#define _GNU_SOURCE

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

#define PROGNAME "fake_syscalls"
#define EXIT_TOOL_ERROR 125     /* our own failure, as env(1) and timeout(1) */
#define EXIT_CANNOT_EXEC 127
#define RED_ZONE 128            /* x86-64 ABI: bytes below rsp a leaf may use */
#define PERMISSION_BITS 07777u

/* ---------------------------------------------------------------- log */

static int verbose;

static void logmsg(int level, const char *fmt, ...)
{
    va_list ap;

    if (verbose < level)
        return;
    fprintf(stderr, PROGNAME ": ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

static void die(const char *fmt, ...)
{
    va_list ap;

    fprintf(stderr, PROGNAME ": ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(EXIT_TOOL_ERROR);
}

/* -------------------------------------------------------------- rules */

typedef struct {
    char path[PATH_MAX];        /* absolute path or directory prefix */
    char redirect[PATH_MAX];    /* replaces the prefix; "" = no redirect */
    bool has_mode, has_uid, has_gid;
    mode_t mode;
    uid_t uid;
    gid_t gid;
} Rule;

typedef struct {
    bool has_uid, has_gid;
    uid_t uid;
    gid_t gid;
    Rule *rules;
    size_t rule_count;
} Options;

/* Parse an unsigned number; "-" means "leave the real value". */
static bool parse_number(const char *text, int base, unsigned long max,
                         unsigned long *value, bool *present)
{
    char *end;

    if (strcmp(text, "-") == 0) {
        *present = false;
        return true;
    }
    errno = 0;
    *value = strtoul(text, &end, base);
    *present = true;
    return errno == 0 && end != text && *end == '\0' && *value <= max
        && text[0] != '-';
}

/*
 * Split one line into at most max_fields fields. Fields are separated by
 * blanks; a field in double quotes may contain blanks. '#' starts a
 * comment. Returns the number of fields, or -1 on a syntax error.
 */
static int split_fields(char *line, char **fields, int max_fields)
{
    int count = 0;
    char *p = line;

    for (;;) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            p++;
        if (*p == '\0' || *p == '#')
            return count;
        if (count == max_fields)
            return -1;
        if (*p == '"') {
            fields[count++] = ++p;
            while (*p != '"' && *p != '\0')
                p++;
            if (*p != '"')
                return -1;                      /* quote not closed */
        } else {
            fields[count++] = p;
            while (*p != ' ' && *p != '\t' && *p != '\r' && *p != '\n'
                   && *p != '\0')
                p++;
            if (*p == '\0')
                return count;
        }
        *p++ = '\0';
    }
}

/* Lines: <path> <mode|-> <uid|-> <gid|-> [<redirect>] */
static void load_rules(const char *filename, Options *opt)
{
    char line[2 * PATH_MAX + 128];
    char *field[5];
    unsigned long value;
    int line_number = 0;
    FILE *fp = fopen(filename, "r");

    if (fp == NULL)
        die("cannot open rules file %s: %s", filename, strerror(errno));

    while (fgets(line, sizeof line, fp) != NULL) {
        Rule rule = { 0 };
        int n = split_fields(line, field, 5);

        line_number++;
        if (n == 0)
            continue;
        if (n < 4)
            die("%s:%d: expected <path> <mode> <uid> <gid> [<redirect>]",
                filename, line_number);
        if (field[0][0] != '/' || (n == 5 && field[4][0] != '/'))
            die("%s:%d: paths must be absolute", filename, line_number);
        if (strlen(field[0]) >= PATH_MAX
            || (n == 5 && strlen(field[4]) >= PATH_MAX))
            die("%s:%d: path too long", filename, line_number);

        strcpy(rule.path, field[0]);
        if (n == 5)
            strcpy(rule.redirect, field[4]);
        if (!parse_number(field[1], 8, PERMISSION_BITS, &value, &rule.has_mode))
            die("%s:%d: bad mode '%s'", filename, line_number, field[1]);
        rule.mode = (mode_t) value;
        if (!parse_number(field[2], 10, UINT32_MAX - 1, &value, &rule.has_uid))
            die("%s:%d: bad uid '%s'", filename, line_number, field[2]);
        rule.uid = (uid_t) value;
        if (!parse_number(field[3], 10, UINT32_MAX - 1, &value, &rule.has_gid))
            die("%s:%d: bad gid '%s'", filename, line_number, field[3]);
        rule.gid = (gid_t) value;

        opt->rules = realloc(opt->rules, (opt->rule_count + 1) * sizeof(Rule));
        if (opt->rules == NULL)
            die("out of memory");
        opt->rules[opt->rule_count++] = rule;
        logmsg(1, "rule: %s -> '%s'", rule.path, rule.redirect);
    }
    fclose(fp);
}

/*
 * A rule matches a path that is equal to the rule path or lies below it
 * (whole path components only: /etc/foo does not match /etc/foobar).
 * Returns the unmatched rest of the path, or NULL.
 */
static const char *match_rule(const Rule *rule, const char *path)
{
    size_t n = strlen(rule->path);

    if (strncmp(path, rule->path, n) != 0)
        return NULL;
    if (path[n] == '\0' || path[n] == '/' || (n > 0 && rule->path[n - 1] == '/'))
        return path + n;
    return NULL;
}

static const Rule *find_rule(const Options *opt, const char *path,
                             const char **rest)
{
    for (size_t i = 0; i < opt->rule_count; i++) {
        *rest = match_rule(&opt->rules[i], path);
        if (*rest != NULL)
            return &opt->rules[i];
    }
    return NULL;
}

/* ----------------------------------------------- memory of the tracee */

/*
 * Memory is read and written in aligned machine words with ptrace, so a
 * word never crosses a page boundary, and the kernel grows the stack for
 * us when we write below the stack pointer.
 */
#define WORD sizeof(long)

static bool peek_word(pid_t pid, uintptr_t addr, long *word)
{
    errno = 0;
    *word = ptrace(PTRACE_PEEKDATA, pid, (void *) addr, NULL);
    return errno == 0;
}

static bool read_mem(pid_t pid, uintptr_t addr, void *buf, size_t len)
{
    unsigned char *out = buf;

    while (len > 0) {
        uintptr_t base = addr & ~(WORD - 1);
        size_t offset = addr - base;
        size_t chunk = WORD - offset < len ? WORD - offset : len;
        long word;

        if (!peek_word(pid, base, &word))
            return false;
        memcpy(out, (unsigned char *) &word + offset, chunk);
        out += chunk;
        addr += chunk;
        len -= chunk;
    }
    return true;
}

static bool write_mem(pid_t pid, uintptr_t addr, const void *buf, size_t len)
{
    const unsigned char *in = buf;

    while (len > 0) {
        uintptr_t base = addr & ~(WORD - 1);
        size_t offset = addr - base;
        size_t chunk = WORD - offset < len ? WORD - offset : len;
        long word = 0;

        if (chunk != WORD && !peek_word(pid, base, &word))
            return false;
        memcpy((unsigned char *) &word + offset, in, chunk);
        if (ptrace(PTRACE_POKEDATA, pid, (void *) base, (void *) word) == -1)
            return false;
        in += chunk;
        addr += chunk;
        len -= chunk;
    }
    return true;
}

/* Read a NUL-terminated string of at most size-1 characters. */
static bool read_string(pid_t pid, uintptr_t addr, char *buf, size_t size)
{
    size_t used = 0;

    while (used < size) {
        uintptr_t base = addr & ~(WORD - 1);
        size_t offset = addr - base;
        long word;

        if (!peek_word(pid, base, &word))
            return false;
        for (; offset < WORD && used < size; offset++, addr++) {
            buf[used] = ((char *) &word)[offset];
            if (buf[used++] == '\0')
                return true;
        }
    }
    return false;                               /* longer than the buffer */
}

/* -------------------------------------------------- traced tasks */

typedef struct {
    pid_t pid;                  /* 0 = free slot */
    bool attached;              /* its first stop has been seen */
    bool in_call;               /* stopped at entry, exit stop is pending */
    long nr;                    /* system call in progress */
    const Rule *rule;           /* rule matched at entry, or NULL */
    bool path_redirected;
    unsigned long long original_path;   /* register value to restore */
} Task;

static Task *tasks;
static size_t task_capacity;

static Task *task_get(pid_t pid)
{
    Task *free_slot = NULL;

    for (size_t i = 0; i < task_capacity; i++) {
        if (tasks[i].pid == pid)
            return &tasks[i];
        if (tasks[i].pid == 0 && free_slot == NULL)
            free_slot = &tasks[i];
    }
    if (free_slot == NULL) {
        size_t old = task_capacity;

        task_capacity = old ? 2 * old : 16;
        tasks = realloc(tasks, task_capacity * sizeof(Task));
        if (tasks == NULL)
            die("out of memory");
        memset(tasks + old, 0, (task_capacity - old) * sizeof(Task));
        free_slot = &tasks[old];
    }
    memset(free_slot, 0, sizeof(Task));
    free_slot->pid = pid;
    return free_slot;
}

static void task_forget(pid_t pid)
{
    for (size_t i = 0; i < task_capacity; i++)
        if (tasks[i].pid == pid)
            tasks[i].pid = 0;
}

/* ------------------------------------------------- system calls */

/* Register that holds the path argument, or NULL if the call has none. */
static unsigned long long *path_register(long nr, struct user_regs_struct *regs)
{
    switch (nr) {
    case SYS_open: case SYS_stat: case SYS_lstat:
        return &regs->rdi;
    case SYS_openat: case SYS_newfstatat: case SYS_statx:
        return &regs->rsi;
    default:
        return NULL;
    }
}

/* Entry: look the path up and, if the rule says so, swap it. */
static bool on_entry(Task *task, struct user_regs_struct *regs,
                     const Options *opt)
{
    char path[PATH_MAX], target[PATH_MAX];
    const char *rest;
    unsigned long long *path_reg = path_register(task->nr, regs);
    uintptr_t scratch;

    task->rule = NULL;
    task->path_redirected = false;
    if (path_reg == NULL || opt->rule_count == 0)
        return false;
    if (!read_string(task->pid, *path_reg, path, sizeof path))
        return false;                   /* bad pointer: the kernel reports it */

    task->rule = find_rule(opt, path, &rest);
    if (task->rule == NULL || task->rule->redirect[0] == '\0')
        return false;
    if (strlen(task->rule->redirect) + strlen(rest) >= sizeof target) {
        logmsg(0, "pid %d: redirected path too long, left alone: %s",
               task->pid, path);
        return false;
    }
    strcpy(target, task->rule->redirect);
    strcat(target, rest);

    /* The new path goes below the stack pointer, past the red zone. */
    scratch = (regs->rsp - RED_ZONE - PATH_MAX) & ~(uintptr_t) 15;
    if (!write_mem(task->pid, scratch, target, strlen(target) + 1)) {
        logmsg(0, "pid %d: cannot write redirected path: %s",
               task->pid, strerror(errno));
        return false;
    }
    logmsg(2, "pid %d: syscall %ld: %s -> %s", task->pid, task->nr, path, target);
    task->original_path = *path_reg;
    task->path_redirected = true;
    *path_reg = scratch;
    return true;
}

static void store_id(pid_t pid, unsigned long long addr, unsigned int id)
{
    if (addr != 0 && !write_mem(pid, addr, &id, sizeof id))
        logmsg(0, "pid %d: cannot write id: %s", pid, strerror(errno));
}

static void patch_stat(Task *task, uintptr_t addr)
{
    struct stat st;
    const Rule *rule = task->rule;

    if (!read_mem(task->pid, addr, &st, sizeof st))
        return;
    if (rule->has_uid)
        st.st_uid = rule->uid;
    if (rule->has_gid)
        st.st_gid = rule->gid;
    if (rule->has_mode)
        st.st_mode = (st.st_mode & ~PERMISSION_BITS) | rule->mode;
    write_mem(task->pid, addr, &st, sizeof st);
}

static void patch_statx(Task *task, uintptr_t addr)
{
    struct statx stx;
    const Rule *rule = task->rule;

    if (!read_mem(task->pid, addr, &stx, sizeof stx))
        return;
    if (rule->has_uid)
        stx.stx_uid = rule->uid;
    if (rule->has_gid)
        stx.stx_gid = rule->gid;
    if (rule->has_mode)
        stx.stx_mode = (uint16_t) ((stx.stx_mode & ~PERMISSION_BITS) | rule->mode);
    write_mem(task->pid, addr, &stx, sizeof stx);
}

/* Exit: rewrite the result. Returns true if the registers changed. */
static bool on_exit_stop(Task *task, struct user_regs_struct *regs,
                         const Options *opt)
{
    bool changed = false;
    bool succeeded = (long long) regs->rax == 0;
    pid_t pid = task->pid;

    switch (task->nr) {
    case SYS_getuid: case SYS_geteuid:
        regs->rax = opt->uid;
        changed = true;
        break;
    case SYS_getgid: case SYS_getegid:
        regs->rax = opt->gid;
        changed = true;
        break;
    case SYS_getresuid:
        if (succeeded) {
            store_id(pid, regs->rdi, opt->uid);
            store_id(pid, regs->rsi, opt->uid);
            store_id(pid, regs->rdx, opt->uid);
        }
        break;
    case SYS_getresgid:
        if (succeeded) {
            store_id(pid, regs->rdi, opt->gid);
            store_id(pid, regs->rsi, opt->gid);
            store_id(pid, regs->rdx, opt->gid);
        }
        break;
    case SYS_setuid: case SYS_setreuid: case SYS_setresuid:
    case SYS_setgid: case SYS_setregid: case SYS_setresgid:
        /* The real call may fail with EPERM; the program sees success. */
        regs->rax = 0;
        changed = true;
        break;
    case SYS_stat: case SYS_lstat:
        if (succeeded && task->rule != NULL)
            patch_stat(task, regs->rsi);
        break;
    case SYS_newfstatat:
        if (succeeded && task->rule != NULL)
            patch_stat(task, regs->rdx);
        break;
    case SYS_statx:
        if (succeeded && task->rule != NULL)
            patch_statx(task, regs->r8);
        break;
    default:
        break;
    }

    if (task->path_redirected) {
        /* Give the program back the pointer it passed in. */
        *path_register(task->nr, regs) = task->original_path;
        changed = true;
    }
    return changed;
}

/* ------------------------------------------------ seccomp filter */

static const int uid_calls[] = {
    SYS_getuid, SYS_geteuid, SYS_getresuid,
    SYS_setuid, SYS_setreuid, SYS_setresuid,
};
static const int gid_calls[] = {
    SYS_getgid, SYS_getegid, SYS_getresgid,
    SYS_setgid, SYS_setregid, SYS_setresgid,
};
static const int path_calls[] = {
    SYS_open, SYS_openat, SYS_stat, SYS_lstat, SYS_newfstatat, SYS_statx,
};
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define MAX_TRACED (COUNT(uid_calls) + COUNT(gid_calls) + COUNT(path_calls))

/*
 * Stop the tracee (SECCOMP_RET_TRACE) at the calls we fake and let every
 * other call through untouched. Other ABIs than x86-64 (32-bit int 0x80,
 * x32) are not faked. Called in the child before exec.
 */
static void install_filter(const Options *opt)
{
    int traced[MAX_TRACED];
    size_t n = 0, k = 0;
    struct sock_filter code[MAX_TRACED + 6];
    struct sock_fprog prog = { .filter = code };

    if (opt->has_uid)
        for (size_t i = 0; i < COUNT(uid_calls); i++)
            traced[n++] = uid_calls[i];
    if (opt->has_gid)
        for (size_t i = 0; i < COUNT(gid_calls); i++)
            traced[n++] = gid_calls[i];
    if (opt->rule_count > 0)
        for (size_t i = 0; i < COUNT(path_calls); i++)
            traced[n++] = path_calls[i];

    code[k++] = (struct sock_filter) BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
        offsetof(struct seccomp_data, arch));
    code[k++] = (struct sock_filter) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
        AUDIT_ARCH_X86_64, 1, 0);
    code[k++] = (struct sock_filter) BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    code[k++] = (struct sock_filter) BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
        offsetof(struct seccomp_data, nr));
    for (size_t i = 0; i < n; i++)      /* on a match jump to the TRACE line */
        code[k++] = (struct sock_filter) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
            (unsigned int) traced[i], (unsigned char) (n - i), 0);
    code[k++] = (struct sock_filter) BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    code[k++] = (struct sock_filter) BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE);
    prog.len = (unsigned short) k;

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1
        || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == -1) {
        fprintf(stderr, PROGNAME ": cannot install seccomp filter: %s\n",
                strerror(errno));
        _exit(EXIT_TOOL_ERROR);
    }
}

/* ------------------------------------------------------- tracer */

static pid_t start_program(char **argv, const Options *opt)
{
    pid_t pid = fork();
    int status;

    if (pid == -1)
        die("fork: %s", strerror(errno));
    if (pid == 0) {
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1) {
            fprintf(stderr, PROGNAME ": PTRACE_TRACEME: %s\n", strerror(errno));
            _exit(EXIT_TOOL_ERROR);
        }
        raise(SIGSTOP);                 /* wait until the tracer is ready */
        install_filter(opt);
        execvp(argv[0], argv);
        fprintf(stderr, PROGNAME ": cannot run %s: %s\n", argv[0],
                strerror(errno));
        _exit(EXIT_CANNOT_EXEC);
    }

    if (waitpid(pid, &status, 0) == -1 || !WIFSTOPPED(status))
        die("the program did not start");
    if (ptrace(PTRACE_SETOPTIONS, pid, NULL,
               PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACESECCOMP
               | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE
               | PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL) == -1)
        die("PTRACE_SETOPTIONS: %s", strerror(errno));
    task_get(pid)->attached = true;
    if (ptrace(PTRACE_CONT, pid, NULL, NULL) == -1)
        die("PTRACE_CONT: %s", strerror(errno));
    return pid;
}

/*
 * Handle one stop of a task. Returns the signal to deliver when the task
 * is restarted (0 = none).
 */
static int handle_stop(Task *task, int status, const Options *opt)
{
    int sig = WSTOPSIG(status);
    int event = status >> 16;
    struct user_regs_struct regs;
    siginfo_t info;

    if (event == PTRACE_EVENT_SECCOMP) {
        /* Entry of a call we fake; the exit stop follows. */
        if (ptrace(PTRACE_GETREGS, task->pid, NULL, &regs) == -1)
            return 0;
        task->nr = (long) regs.orig_rax;
        task->in_call = true;
        if (on_entry(task, &regs, opt))
            ptrace(PTRACE_SETREGS, task->pid, NULL, &regs);
        return 0;
    }
    if (event != 0)                     /* fork, vfork, clone, exec */
        return 0;

    if (sig == (SIGTRAP | 0x80)) {      /* system-call stop */
        if (!task->in_call)
            return 0;
        task->in_call = false;
        if (ptrace(PTRACE_GETREGS, task->pid, NULL, &regs) == -1)
            return 0;
        if (on_exit_stop(task, &regs, opt))
            ptrace(PTRACE_SETREGS, task->pid, NULL, &regs);
        return 0;
    }

    if (!task->attached && sig == SIGSTOP)
        return 0;                       /* first stop of a new child */

    /* A group stop has no siginfo; an ordinary signal is passed on. */
    if (ptrace(PTRACE_GETSIGINFO, task->pid, NULL, &info) == -1
        && errno == EINVAL)
        return 0;
    return sig;
}

static int trace(pid_t main_pid, const Options *opt)
{
    for (;;) {
        int status;
        pid_t pid = waitpid(-1, &status, __WALL);
        Task *task;
        int sig;

        if (pid == -1) {
            if (errno == EINTR)
                continue;
            die("waitpid: %s", strerror(errno));
        }
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            task_forget(pid);
            if (pid != main_pid)
                continue;
            /* The main program is done; PTRACE_O_EXITKILL ends the rest. */
            if (WIFEXITED(status))
                return WEXITSTATUS(status);
            return 128 + WTERMSIG(status);
        }
        if (!WIFSTOPPED(status))
            continue;

        task = task_get(pid);
        sig = handle_stop(task, status, opt);
        task->attached = true;
        /* ESRCH: the task was killed while stopped; waitpid reports it. */
        if (ptrace(task->in_call ? PTRACE_SYSCALL : PTRACE_CONT, pid, NULL,
                   (void *) (long) sig) == -1 && errno != ESRCH)
            die("cannot restart pid %d: %s", pid, strerror(errno));
    }
}

/* --------------------------------------------------------- main */

static void usage(FILE *out)
{
    fprintf(out,
        "Usage: " PROGNAME " [-u uid] [-g gid] [-f rules] [-v] program [args]\n"
        "\n"
        "  -u uid    the program sees this user id\n"
        "  -g gid    the program sees this group id\n"
        "  -f rules  file with path rules, one per line:\n"
        "              <path> <mode|-> <uid|-> <gid|-> [<redirect>]\n"
        "  -v        log to stderr; twice: log every redirect\n"
        "\n"
        "Exit status: that of the program; 125 if " PROGNAME " itself\n"
        "failed, 127 if the program could not be run.\n");
}

int main(int argc, char **argv)
{
    Options opt = { 0 };
    unsigned long value;
    bool present;
    int c;

    while ((c = getopt(argc, argv, "+u:g:f:vh")) != -1) {
        switch (c) {
        case 'u':
            if (!parse_number(optarg, 10, UINT32_MAX - 1, &value, &present)
                || !present)
                die("bad uid '%s'", optarg);
            opt.uid = (uid_t) value;
            opt.has_uid = true;
            break;
        case 'g':
            if (!parse_number(optarg, 10, UINT32_MAX - 1, &value, &present)
                || !present)
                die("bad gid '%s'", optarg);
            opt.gid = (gid_t) value;
            opt.has_gid = true;
            break;
        case 'f':
            load_rules(optarg, &opt);
            break;
        case 'v':
            verbose++;
            break;
        case 'h':
            usage(stdout);
            return 0;
        default:
            usage(stderr);
            return EXIT_TOOL_ERROR;
        }
    }
    if (optind >= argc) {
        usage(stderr);
        return EXIT_TOOL_ERROR;
    }

    c = trace(start_program(argv + optind, &opt), &opt);
    free(opt.rules);
    free(tasks);
    return c;
}
