#define _POSIX_C_SOURCE 200112L

/* C standard library */
#include <string.h>
#include <errno.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <assert.h>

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


int verbose = 0;

#define FATAL(...) \
    do { \
        if (errno == 0) { \
            exit(EXIT_SUCCESS); \
        } else { \
            fprintf(stderr, "fake_syscalls: FATAL: " __VA_ARGS__); \
            fprintf(stderr, "  errno=%d", errno); \
            fputc('\n', stderr); \
            exit(EXIT_FAILURE); \
        } \
    } while (0)

#define DEBUG(...) \
    do { \
        if (verbose) { \
            fprintf(stderr, "fake_syscalls: DEBUG: " __VA_ARGS__); \
         } \
    } while (0)

#define INFO(...) \
    do { \
        fprintf(stderr, "fake_syscalls: INFO: " __VA_ARGS__); \
    } while (0)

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
    int field_start_found, field_end_found, field_char_found;
    int quote_active, next_line, success;
    FakeStat fake_stat;

    fp = fopen(filename, "r");
    if (fp == NULL) {
        printf("Could not open file %s\n", filename);
        return NULL;
    }
    while (fgets(str, LINE_MAX, fp) != NULL) {
        field_nr = 0;
        field_start_found = 0;
        field_end_found = 0;
        field_char_found = 0;
        next_line = 0;
        quote_active = 0;
        idx = 0;
        success = 0;
        fake_stat = empty_fake_stat;
        for (i = 0; i < sizeof(str); i++) {
            switch(str[i]) {
                case 0: case '#': case '\n': case '\r':
                    field_end_found = 1;
                    next_line = 1;
                    break;
                case '"':
                    quote_active = ~quote_active;
                    break;
                case ' ': case '\t':
                    if (!quote_active)
                        field_end_found = 1;
                    else
                        field_char_found = 1;
                    break;
                default:
                    field_char_found = 1;
                    break;
            }
            if (field_char_found) {
                field_start_found = 1;
                field_end_found = 0;
                param[idx++] = str[i];
                field_char_found = 0;
            }
            if (field_start_found && field_end_found) {
                /* printf("end of line: field=%d  idx=%d\n", field, idx); */
                param[idx] = 0;  /* mark end of string */
                switch (field_nr) {
                    case FIELD_FILEPATH:
                        strncpy(fake_stat.path, param, PATH_MAX);
                        success = 1;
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
                field_start_found = 0;
                field_end_found = 0;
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

    do {
        long val;
        char *p;

        val = ptrace(PTRACE_PEEKTEXT, child, child_addr, NULL);
        if (val == -1) {
            FATAL("PTRACE_PEEKTEXT error: %s", strerror(errno));
        }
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

    /* Write new file in lower part of the stack */
    do {
        int i;
        char val[sizeof (long)];

        for (i = 0; i < sizeof (long); ++i, ++path) {
            val[i] = *path;
            if (*path == '\0') break;
        }

        ptrace(PTRACE_POKETEXT, child, stack_addr, *(long *) val);
        stack_addr += sizeof (long);
    } while (*path);

    /* Change argument to open */
    return (long) path_addr;
}


typedef struct {
    int has_uid;
    int has_gid;
    int has_stat;
    int uid;
    int gid;
    char stat_paramfile[PATH_MAX];
    node stat_list;
    int stat_match_found;
    node stat_match;

} FakeOptions;

static void
handle_syscall(pid_t pid, long syscall, int entering, struct user_regs_struct *regs, FakeOptions *fake_options)
{
    DEBUG("handle_syscall: pid=%d  entering=%d  syscall=%ld\n", pid, entering, syscall);

    if (entering) {

        fake_options->stat_match_found = 0;
        switch (syscall) {
            case SYS_open:
                if (fake_options->has_stat) {
                    char path[PATH_MAX];
                    read_path(pid, path, regs->rdi);
                    fprintf(stderr, "syscall open: search path=%s\n", path);

                    node p;
                    p = fake_options->stat_list;
                    while(p != NULL) {
                        if (strcmp(path, p->data.path) == 0) {
                            /* found path match -> enable file open fake */
                            regs->rdi = redirect_path(pid, p->data.redirect, regs->rsp);
                            fprintf(stderr, "syscall open: redirect=%s\n", p->data.redirect);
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
                    fprintf(stderr, "syscall openat: search path=%s\n", path);

                    node p;
                    p = fake_options->stat_list;
                    while(p != NULL) {
                        if (strcmp(path, p->data.path) == 0) {
                            /* found path match -> enable file openat fake */
                            regs->rsi = redirect_path(pid, p->data.redirect, regs->rsp);
                            fprintf(stderr, "syscall openat: redirect=%s\n", p->data.redirect);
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
                    fprintf(stderr, "syscall lstat/stat: search path=%s\n", path);

                    node p;
                    p = fake_options->stat_list;
                    while(p != NULL) {
                        if (strcmp(path, p->data.path) == 0) {
                            /* found path match -> enable file stat fake */
                            regs->rdi = redirect_path(pid, p->data.redirect, regs->rsp);
                            fprintf(stderr, "syscall lstat/stat: found path=%s\n", p->data.path);
                            fake_options->stat_match_found = 1;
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
                    fprintf(stderr, "syscall getuid/geteuid: uid=%d\n", fake_options->uid);
                    regs->rax = fake_options->uid;
                }
                break;
            case SYS_setuid: case SYS_setresuid:
                /* syscall setuid */
                if (fake_options->has_uid) {
                    /* fake user id change success */
                    fprintf(stderr, "syscall setuid/setresuid: pid=%d  set_uid=%lld\n",
                        pid, regs->rdi);
                    /* fake syscall is always successful */
                    regs->rax = 0;
                }
                break;
            case SYS_getgid: case SYS_getegid:
                /* syscall getgid / getegid */
                if (fake_options->has_gid) {
                    /* fake group id */
                    fprintf(stderr, "syscall getgid/getegid: gid=%d\n", fake_options->gid);
                    regs->rax = fake_options->gid;
                }
                break;
            case SYS_setgid: case SYS_setresgid:
                /* syscall setuid */
                if (fake_options->has_gid) {
                    /* fake user id change success */
                    fprintf(stderr, "syscall setgid/setresgid: pid=%d  set_gid=%lld\n",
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
                    for (i = 0; i < sizeof(user_stat); i+=4, src++, dst++)
                        *dst = ptrace(PTRACE_PEEKDATA, pid, src, 0);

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
                    for (i = 0; i < sizeof(user_stat); i+=4, src++, dst++)
                        ptrace(PTRACE_POKEDATA, pid, dst, *src);
                }
                break;
            default:
                break;
        }
    }
}

static void
set_sighandler(int signo, void (*sighandler)(int), struct sigaction *oldact)
{
	const struct sigaction sa = { .sa_handler = sighandler };
	sigaction(signo, &sa, oldact);
}


int
main(int argc, char **argv)
{
    int opt;
    FakeOptions fake_options = { 0 };

    int orig_argc = argc;
    int index;
    for (index = 0; index < argc; index++)
        printf ("Orig argument idx=%d  %s\n", index, argv[index]);

    // put ':' in the starting of the
    // string so that program can
    // distinguish between '?' and ':'
    while((opt = getopt(argc, argv, ":vu:g:f:")) != -1) {
        switch(opt) {
            case 'v':
                printf("option: %c\n", opt);
                verbose = 1;
                break;
            case 'u':
                fake_options.uid = strtol(optarg, NULL, 10);
                fake_options.has_uid = 1;
                printf("user id: %d\n", fake_options.uid);
                break;
            case 'g':
                fake_options.gid = strtol(optarg, NULL, 10);
                fake_options.has_gid = 1;
                printf("group id: %d\n", fake_options.gid);
                break;
            case 'f':
                strncpy(fake_options.stat_paramfile, optarg, PATH_MAX);
                fake_options.has_stat = 1;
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
            /*case ':':
                printf("option needs a value\n");
                break;*/
            /*case '?':
                printf("unknown option: %c\n", optopt);
                break;*/
        }
    }

    // optind is for the extra arguments
    // which are not parsed
    if (argc-optind < 1) {
        print_help();
        FATAL("too few arguments: %d", argc-optind);
    }

    //int index;
    for (index = optind; index < orig_argc; index++)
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

    pid_t inside_syscall[128] = { 0 };
    unsigned int event, sig;
    pid_t pid;
    int finished = 0;
    unsigned int restart_sig;
    siginfo_t siginfo;
    pid_t previous_pid = -1;
    long previous_syscall = -1;
    while (!finished) {

        if ((pid = waitpid(-1, &status, __WALL)) == -1)
            FATAL("waitpid: %s", strerror(errno));

        event = (unsigned int) status >> 16;
        sig = WSTOPSIG(status);
        restart_sig = 0;

        if (WIFSIGNALED(status)) {
            INFO("SIGNALED: pid=%d  signal=%d\n", pid, sig);
            continue;
        }

        if (WIFEXITED(status)) {
            INFO("EXITED: pid=%d  signal=%d\n", pid, sig);
            continue;
        }

		switch(event) {
            case 0:
                if (sig == SIGSTOP) {
                    INFO("SIGSTOP: pid=%d  signal=%d\n", pid, sig);

                } else if (sig == (0x80 | SIGTRAP)) {
                    /* Syscall-stop */
                    DEBUG("STOP: syscall:  pid=%d\n", pid);

                    if (ptrace(PTRACE_GETREGS, pid, 0, &regs) == -1)
                        FATAL("handle_syscall: PTRACE_GETREGS:  pid=%d  %s", pid, strerror(errno));
                    long syscall = regs.orig_rax;

                    int entering = (syscall != previous_syscall) || (previous_pid != pid);
                    handle_syscall(pid, syscall, entering, &regs, &fake_options);

                    if (ptrace(PTRACE_SETREGS, pid, 0, &regs) == -1)
                        FATAL("handle_syscall: PTRACE_SETREGS:  pid=%d  %s", pid, strerror(errno));

                    previous_pid = pid;
                    previous_syscall = syscall;

                    /* unsigned i;
                    sig = 0;
                    for (i = 0; i < 128 && inside_syscall[i] && inside_syscall[i] != pid; i++)
                    assert(i < 128 - 2);
                    if (inside_syscall[i] == pid) {
                        // Exit syscall
                        handle_syscall(pid, 0, &fake_options);
                        inside_syscall[i] = 0;
                    } else {
                        // Enter syscall
                        handle_syscall(pid, 1, &fake_options);
                        inside_syscall[i] = pid;
                        inside_syscall[i + 1] = 0;
                    } */

                } else {
                    int stopped = ptrace(PTRACE_GETSIGINFO, pid, 0, &siginfo);
                    if (stopped) {
                        INFO("STOP: group:  pid=%d  signal=%d\n", pid, sig);
                    } else {
                        INFO("STOP: signal-delivery:  pid=%d  signal=%d\n", pid, sig);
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
                        INFO("STOP: group(event_stop):  pid=%d  signal=%d\n", pid, sig);
                        break;
                    default:
                        break;
                }
                break;

            case PTRACE_EVENT_EXEC:
                INFO("STOP: event_exec:  pid=%d  signal=%d\n", pid, sig);
                break;

            case PTRACE_EVENT_EXIT:
                INFO("STOP: event_exit:  pid=%d  signal=%d\n", pid, sig);
                break;

            default:
                INFO("STOP: unknown:  pid=%d  signal=%d\n", pid, sig);
                break;

        }

        /* Restart tracing, it wasn't the state we wanted. */
        if (ptrace(PTRACE_SYSCALL, pid, 0L, restart_sig) < 0) {
            /*if (errno == ESRCH) {
                continue;
            }*/
            FATAL("syscall: PTRACE_SYSCALL:  %s", strerror(errno));
        }

    }
}
