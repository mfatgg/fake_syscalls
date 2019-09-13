#define _POSIX_C_SOURCE 200112L
#define _GNU_SOURCE

/* C standard library */
#include <string.h>
#include <errno.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <assert.h>
#include <stdbool.h>

/* POSIX */
#include <signal.h>
#include <unistd.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <sys/stat.h>

/* Linux */
#include <syscall.h>
#include <sys/ptrace.h>
#include <sys/reg.h>
#include <linux/limits.h>



#define PROGNAME "fake_syscalls"

#define LOG_LEVEL_ERROR 0
#define LOG_LEVEL_WARNING 1
#define LOG_LEVEL_INFO 2
#define LOG_LEVEL_DEBUG 3
#define LOG_LEVEL_DEBUG_LOW 4
int verbose = LOG_LEVEL_WARNING;

#define FATAL(...) \
    do { \
        fprintf(stderr, PROGNAME ": FATAL: " __VA_ARGS__); \
        fprintf(stderr, "  errno=%d", errno); \
        fputc('\n', stderr); \
        exit(EXIT_FAILURE); \
    } while (0)

#define LOG_LEVEL(level, level_name, ...) \
    do { \
        if (verbose >= level) { \
            fprintf(stderr, PROGNAME ": " level_name ": " __VA_ARGS__); \
         } \
    } while (0)

#define WARNING(...) LOG_LEVEL(LOG_LEVEL_WARNING, "WARNING", __VA_ARGS__)
#define INFO(...) LOG_LEVEL(LOG_LEVEL_INFO, "INFO", __VA_ARGS__)
#define DEBUG(...) LOG_LEVEL(LOG_LEVEL_DEBUG, "DEBUG", __VA_ARGS__)
#define DEBUG_LOW(...)  LOG_LEVEL(LOG_LEVEL_DEBUG_LOW, "DEBUG_LOW", __VA_ARGS__)

#define STATE_INFO(state_str, pid, sig) \
    INFO("%s  pid=%d  signal=%d('%s')\n", state_str, pid, sig, strsignal(sig));


typedef struct {
    char path[PATH_MAX];
    mode_t mode;
    uid_t uid;
    gid_t gid;
    char redirect[PATH_MAX];
} FakeStat;
static const FakeStat empty_fake_stat;

typedef struct LinkedList {
    FakeStat data;
    struct LinkedList *next;
} LinkedList;

typedef LinkedList *node;

node create_node() {
    node temp;
    temp = (node)malloc(sizeof(FakeStat));
    temp->next = NULL;
    return temp;
}

node add_node(node head, FakeStat value) {
    node temp, p;
    temp = create_node();
    temp->data = value;
    if(head == NULL) {
        head = temp;
    }
    else {
        p  = head;
        while(p->next != NULL) {
            p = p->next;
        }
        p->next = temp;
    }
    return head;
}


void print_help(void)
{
    printf("Usage:\n");
    printf("  fake_syscalls [-u fake_uid ]\n");
    printf("                [-g fake_gid]\n");
    printf("                [-f file_manipulation_list.txt]\n");
    printf("                <program_to_run> [program_options]\n");
    return;
}

#define LINE_MAX (2*PATH_MAX + 100)
#define FIELD_FILEPATH 0
#define FIELD_FILEMODE 1
#define FIELD_FILEUID 2
#define FIELD_FILEGID 3
#define FIELD_FILEREDIRECT 4
node parse_file_manipulation(const char *filename, node head)
{
    FILE *fp;
    char str[LINE_MAX];
    char param[PATH_MAX];
    int i, field_nr, idx;
    bool field_start_found, field_end_found, field_char_found;
    bool quote_active, next_line, success;
    FakeStat fake_stat;

    fp = fopen(filename, "r");
    if (fp == NULL) {
        printf("Could not open file %s\n", filename);
        return NULL;
    }
    while (fgets(str, LINE_MAX, fp) != NULL) {
        field_nr = 0;
        field_start_found = false;
        field_end_found = false;
        field_char_found = false;
        next_line = false;
        quote_active = false;
        idx = 0;
        success = false;
        fake_stat = empty_fake_stat;
        for (i = 0; i < sizeof(str); i++) {
            switch(str[i]) {
                case '\0': case '#': case '\n': case '\r':
                    field_end_found = true;
                    next_line = 1;
                    break;
                case '"':
                    quote_active = ~quote_active;
                    break;
                case ' ': case '\t':
                    if (!quote_active)
                        field_end_found = true;
                    else
                        field_char_found = true;
                    break;
                default:
                    field_char_found = true;
                    break;
            }
            if (field_char_found) {
                field_start_found = true;
                field_end_found = false;
                param[idx++] = str[i];
                field_char_found = false;
            }
            if (field_start_found && field_end_found) {
                /* printf("end of line: field=%d  idx=%d\n", field, idx); */
                param[idx] = 0;  /* mark end of string */
                switch (field_nr) {
                    case FIELD_FILEPATH:
                        strncpy(fake_stat.path, param, PATH_MAX);
                        success = true;
                        break;
                    case FIELD_FILEMODE:
                        fake_stat.mode = strtol(param, NULL, 8);
                        break;
                    case FIELD_FILEUID:
                        fake_stat.uid = strtol(param, NULL, 10);
                        break;
                    case FIELD_FILEGID:
                        fake_stat.gid = strtol(param, NULL, 10);
                        break;
                    case FIELD_FILEREDIRECT:
                        strncpy(fake_stat.redirect, param, PATH_MAX);
                        break;
                    default:
                        break;
                }
                field_nr++;
                idx = 0;
                field_start_found = false;
                field_end_found = false;
            }
            if (next_line)
                break;
        }
        if (success) {
            /* add filled struct to linked list */
            head = add_node(head, fake_stat);
        }
    }
    fclose(fp);
    return head;
}

static void read_path(pid_t child, char *path, long register_for_path)
{
    char *child_addr;
    int i;

    child_addr = (char *) register_for_path;

    errno = 0;
    do {
        long val;
        char *p;

        val = ptrace(PTRACE_PEEKTEXT, child, child_addr, NULL);
        if (errno)
            FATAL("read_path: PTRACE_PEEKTEXT error: %s", strerror(errno));
        child_addr += sizeof (long);

        p = (char *) &val;
        for (i = 0; i < sizeof (long); ++i, ++path) {
            *path = *p++;
            if (*path == '\0') break;
        }
    } while (i == sizeof (long));

}

long redirect_path(pid_t child, const char *path, long stack_register)
{
    char *stack_addr, *path_addr;

    stack_addr = (char *) stack_register;
    /* Move further of red zone and make sure we have space for the file name */
    stack_addr -= 128 + PATH_MAX;
    path_addr = stack_addr;

    /* Write new path in lower part of the stack */
    do {
        int i;
        char val[sizeof (long)];

        for (i = 0; i < sizeof (long); ++i, ++path) {
            val[i] = *path;
            if (*path == '\0') break;
        }

        if (ptrace(PTRACE_POKETEXT, child, stack_addr, *(long *) val) == -1)
            FATAL("redirect_path: PTRACE_POKETEXT error: %s", strerror(errno));
        stack_addr += sizeof (long);
    } while (*path);

    /* Change argument to open */
    return (long) path_addr;
}

bool subpath_replace(const char *path, const char *redirect_from, const char *redirect_to, char *dst)
{
    bool redirected = false;
    while(*path != '\0' && *redirect_from != '\0' && *path == *redirect_from) {
        path++;
        redirect_from++;
    }
    if (*redirect_from == '\0') {
        /* redirect_from completely found at start of path */
        /* final redirected path is constructed by redirect_to string + rest of path string */
        strcpy(dst, redirect_to);
        strcat(dst, path);
        redirected = true;
    }
    return redirected;
}


typedef struct {
    bool has_uid;
    bool has_gid;
    bool has_stat;
    int uid;
    int gid;
    char stat_paramfile[PATH_MAX];
    node stat_list;
    bool stat_match_found;
    node stat_match;

} FakeOptions;

static void
handle_syscall(pid_t pid, long syscall, bool entering, struct user_regs_struct *regs, FakeOptions *fake_options)
{
    DEBUG_LOW("handle_syscall: pid=%d  entering=%d  syscall=%ld\n", pid, entering, syscall);
    char path_replaced[PATH_MAX];

    if (entering) {

        fake_options->stat_match_found = false;
        switch (syscall) {
            case SYS_open:
                if (fake_options->has_stat) {
                    char path[PATH_MAX];
                    read_path(pid, path, regs->rdi);
                    DEBUG("syscall open: search path=%s\n", path);

                    node p;
                    p = fake_options->stat_list;
                    while(p != NULL) {
                        if (subpath_replace(path, p->data.path, p->data.redirect, path_replaced)) {
                            /* found path match -> enable file open fake */
                            regs->rdi = redirect_path(pid, path_replaced, regs->rsp);
                            DEBUG("syscall open: redirect=%s\n", path_replaced);
                            break;
                        }
                        p = p->next;
                    }
                }
                break;
            case SYS_openat:
                if (fake_options->has_stat) {
                    char path[PATH_MAX];
                    read_path(pid, path, regs->rsi);
                    DEBUG("syscall openat: search path=%s\n", path);

                    node p;
                    p = fake_options->stat_list;
                    while(p != NULL) {
                        if (subpath_replace(path, p->data.path, p->data.redirect, path_replaced)) {
                            /* found path match -> enable file openat fake */
                            regs->rsi = redirect_path(pid, path_replaced, regs->rsp);
                            DEBUG("syscall openat: redirect=%s\n", path_replaced);
                            break;
                        }
                        p = p->next;
                    }
                }
                break;
            case SYS_stat: case SYS_lstat:
                /* syscall stat / lstat */
                if (fake_options->has_stat) {
                    char path[PATH_MAX];
                    read_path(pid, path, regs->rdi);
                    DEBUG("syscall lstat/stat: search path=%s\n", path);

                    node p;
                    p = fake_options->stat_list;
                    while(p != NULL) {
                        if (subpath_replace(path, p->data.path, p->data.redirect, path_replaced)) {
                            /* found path match -> enable file stat fake */
                            regs->rdi = redirect_path(pid, path_replaced, regs->rsp);
                            DEBUG("syscall lstat/stat: redirect path=%s\n", path_replaced);
                            fake_options->stat_match_found = true;
                            fake_options->stat_match = p;
                            break;
                        }
                        p = p->next;
                    }
                }
                break;
            default:
                break;
        }

    } else {

        int fake_syscall_result = 0;
        struct stat user_stat;
        long dummy = 0;
        int i;
        long* src;
        long* dst;
        long user_data;
        switch (syscall) {
            case SYS_getuid: case SYS_geteuid:
                /* syscall getuid / geteuid */
                if (fake_options->has_uid) {
                    /* fake user id */
                    DEBUG("syscall getuid/geteuid: uid=%d\n", fake_options->uid);
                    regs->rax = fake_options->uid;
                }
                break;
            case SYS_setuid: case SYS_setresuid:
                /* syscall setuid */
                if (fake_options->has_uid) {
                    /* fake user id change success */
                    DEBUG("syscall setuid/setresuid: pid=%d  set_uid=%lld\n",
                        pid, regs->rdi);
                    /* fake syscall is always successful */
                    regs->rax = 0;
                }
                break;
            case SYS_getgid: case SYS_getegid:
                /* syscall getgid / getegid */
                if (fake_options->has_gid) {
                    /* fake group id */
                    DEBUG("syscall getgid/getegid: gid=%d\n", fake_options->gid);
                    regs->rax = fake_options->gid;
                }
                break;
            case SYS_setgid: case SYS_setresgid:
                /* syscall setuid */
                if (fake_options->has_gid) {
                    /* fake user id change success */
                    DEBUG("syscall setgid/setresgid: pid=%d  set_gid=%lld\n",
                        pid, regs->rdi);
                    /* fake syscall is always successful */
                    regs->rax = 0;
                }
                break;
            case SYS_stat: case SYS_lstat:
                /* syscall stat / lstat */
                if (fake_options->has_stat && fake_options->stat_match_found) {
                    /* get address for child structure from SI register */
                    long *child_addr = (long *) regs->rsi;
                    /* copy tracee stat struct to local */
                    src = child_addr;
                    dst = (long *)&user_stat;
                    errno = 0;
                    for (i = 0; i < sizeof(user_stat); i+=4, src++, dst++) {
                        *dst = ptrace(PTRACE_PEEKDATA, pid, src, 0);
                        if (errno)
                            FATAL("SYSCALL: PTRACE_PEEKDATA:  pid=%d  %s", pid, strerror(errno));
                    }

                    /* fake_stat local stat struct */
                    /* fake user id */
                    user_stat.st_uid = fake_options->stat_match->data.uid;
                    /* fake group id */
                    user_stat.st_gid = fake_options->stat_match->data.gid;
                    /* fake file mode */
                    user_stat.st_mode &= ~(S_IRWXU | S_IRWXG | S_IRWXO);
                    user_stat.st_mode |= fake_options->stat_match->data.mode;

                    /* copy local stat struct to tracee */
                    src = (long *)&user_stat;
                    dst = child_addr;
                    for (i = 0; i < sizeof(user_stat); i+=4, src++, dst++) {
                        if (ptrace(PTRACE_POKEDATA, pid, dst, *src) == -1)
                            FATAL("SYSCALL: PTRACE_POKEDATA:  pid=%d  %s", pid, strerror(errno));
                    }
                }
                break;
            default:
                break;
        }
    }
}


int
main(int argc, char **argv)
{
    int opt;
    FakeOptions fake_options = { 0 };

    // put ':' in the starting of the
    // string so that program can
    // distinguish between '?' and ':'
    while((opt = getopt(argc, argv, "+vu:g:f:")) != -1) {
        switch(opt) {
            case 'v':
                printf("option: %c\n", opt);
                verbose += 1;
                break;
            case 'u':
                fake_options.uid = strtol(optarg, NULL, 10);
                fake_options.has_uid = true;
                printf("user id: %d\n", fake_options.uid);
                break;
            case 'g':
                fake_options.gid = strtol(optarg, NULL, 10);
                fake_options.has_gid = true;
                printf("group id: %d\n", fake_options.gid);
                break;
            case 'f':
                strncpy(fake_options.stat_paramfile, optarg, PATH_MAX);
                fake_options.has_stat = true;
                printf("filename for file manipulation: %s\n", fake_options.stat_paramfile);
                fake_options.stat_list = parse_file_manipulation(fake_options.stat_paramfile, fake_options.stat_list);
                /* if verbose print parsed manipulation config */
                if (verbose) {
                    node p;
                    p = fake_options.stat_list;
                    while(p != NULL) {
                        printf("manipulation: path=%s uid=%d gid=%d mode=%o redirect=%s\n",
                            p->data.path, p->data.uid, p->data.gid, p->data.mode, p->data.redirect);
                        p = p->next;
                    }
                }
                break;
            case ':':
                printf("option needs a value\n");
                break;
            case '?':
                printf("unknown option: %c\n", optopt);
                break;
        }
    }

    // optind is for the extra arguments
    // which are not parsed
    if (argc-optind < 1) {
        print_help();
        FATAL("too few arguments: %d", argc-optind);
    }

    int index;
    for (index = optind; index < argc; index++)
        printf ("Non-option argument idx=%d  %s\n", index, argv[index]);

    pid_t main_pid = fork();
    switch (main_pid) {
        case -1: /* error */
            FATAL("%s", strerror(errno));
        case 0:  /* child */
            ptrace(PTRACE_TRACEME, 0, 0, 0);
            execvp(argv[optind], argv + optind);
            FATAL("Child: %s", strerror(errno));
    }

    /* parent */
    int status;
    struct user_regs_struct regs;

    pid_t main_pid2 = waitpid(main_pid, &status, 0); // sync with PTRACE_TRACEME
    assert(main_pid == main_pid2);
    assert(WIFSTOPPED(status));
    ptrace(PTRACE_SETOPTIONS, main_pid, 0,
        PTRACE_O_TRACESYSGOOD |
        PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK |
        //PTRACE_O_TRACEEXEC | PTRACE_O_TRACEEXIT);
        PTRACE_O_EXITKILL);
    ptrace(PTRACE_GETREGS, main_pid, NULL, &regs);
    assert(regs.orig_rax == SYS_execve);
    ptrace(PTRACE_SYSCALL, main_pid, NULL, NULL);
    DEBUG("main_pid=%d\n", main_pid);

    unsigned int event, sig;
    pid_t pid;
    bool finished = false;
    unsigned int restart_sig;
    siginfo_t siginfo;
    long previous_syscall = -1;
    while (!finished) {

        if ((pid = waitpid(-1, &status, __WALL)) == -1)
            FATAL("WAITPID: %s", strerror(errno));

        event = (unsigned int) status >> 16;
        sig = WSTOPSIG(status);
        restart_sig = 0;

        if (WIFSIGNALED(status)) {
            STATE_INFO("SIGNALED:", pid, sig);
            continue;
        }

        if (WIFEXITED(status)) {
            STATE_INFO("EXITED:", pid, sig);
            if (pid == main_pid)
                finished = true;
            continue;
        }

		switch(event) {
            case 0:
                if (sig == SIGSTOP) {
                    STATE_INFO("SIGSTOP:", pid, sig);

                } else if (sig == (0x80 | SIGTRAP)) {
                    /* Syscall-stop */
                    //DEBUG("STOP: syscall:  pid=%d\n", pid);

                    if (ptrace(PTRACE_GETREGS, pid, 0, &regs) == -1)
                        FATAL("STOP: syscall: PTRACE_GETREGS:  pid=%d  %s", pid, strerror(errno));
                    long syscall = regs.orig_rax;

                    bool entering = (syscall != previous_syscall) ? true : !entering;
                    handle_syscall(pid, syscall, entering, &regs, &fake_options);

                    if (ptrace(PTRACE_SETREGS, pid, 0, &regs) == -1)
                        FATAL("STOP: syscall: PTRACE_SETREGS:  pid=%d  %s", pid, strerror(errno));

                    previous_syscall = syscall;

                } else {
                    int stopped = ptrace(PTRACE_GETSIGINFO, pid, 0, &siginfo);
                    if (stopped) {
                        STATE_INFO("STOP: group:", pid, sig);
                    } else {
                        STATE_INFO("STOP: signal-delivery:", pid, sig);
                    }
                    /* FIXME: ignore sporadic uncategorized SIGTRAP signals for now */
                    if (sig != SIGTRAP)
                        restart_sig = sig;
                }
                break;

            case PTRACE_EVENT_STOP:
                switch (sig) {
                    case SIGSTOP:
                    case SIGTSTP:
                    case SIGTTIN:
                    case SIGTTOU:
                        STATE_INFO("STOP: group(event_stop):", pid, sig);
                        break;
                }
                break;

            case PTRACE_EVENT_EXEC:
                STATE_INFO("STOP: event_exec:", pid, sig);
                break;

            case PTRACE_EVENT_EXIT:
                STATE_INFO("STOP: event_exit:", pid, sig);
                break;

            case PTRACE_EVENT_FORK:
            case PTRACE_EVENT_VFORK:
            case PTRACE_EVENT_CLONE:
                STATE_INFO("STOP: event_clone/fork:", pid, sig);
                break;

            default:
                STATE_INFO("STOP: unknown:", pid, sig);
                break;

        }

        /* Restart tracing, it wasn't the state we wanted. */
        if (ptrace(PTRACE_SYSCALL, pid, 0L, restart_sig) == -1) {
            FATAL("PTRACE_SYSCALL:  %s", strerror(errno));
        }

    }
}
