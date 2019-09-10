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
        fprintf(stderr, "fake_syscalls: DEBUG: " __VA_ARGS__); \
    } while (0)

void print_help(void)
{
    printf("Usage:\n");
    printf("  minimal_strace <program_to_run> [program_options]\n");
    return;
}

int handle_syscall(pid_t pid)
{
    /* Gather system call arguments */
    long syscall = ptrace(PTRACE_PEEKUSER, pid, sizeof(long)*ORIG_RAX, 0);
    if (syscall == -1)
        FATAL("handle_syscall: pid=%d  %s", pid, strerror(errno));

    DEBUG("handle_syscall: pid=%d  syscall=%ld\n", pid, syscall);
}

int
main(int argc, char **argv)
{
    int opt;

    int orig_argc = argc;
    int index;
    for (index = 0; index < argc; index++)
        printf ("Orig argument idx=%d  %s\n", index, argv[index]);

    if (argc < 2) {
        print_help();
        FATAL("too few arguments: %d", argc-1);
    }

    //int index;
    for (index = 1; index < orig_argc; index++)
        printf ("Non-option argument idx=%d  %s\n", index, argv[index]);

    pid_t main_pid = fork();
    switch (main_pid) {
        case -1: /* error */
            FATAL("%s", strerror(errno));
        case 0:  /* child */
            ptrace(PTRACE_TRACEME, 0, 0, 0);
            execvp(argv[1], argv + 1);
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
        PTRACE_O_EXITKILL);
    ptrace(PTRACE_GETREGS, main_pid, NULL, &regs);
    assert(regs.orig_rax == SYS_execve);
    ptrace(PTRACE_SYSCALL, main_pid, NULL, NULL);
    DEBUG("main_pid=%d", main_pid);

    pid_t orphans[128] = { 0 };
    pid_t inside_syscall[128] = { 0 };
    int event, sig;
    pid_t pid;
    int finished = 0;
    siginfo_t sig_data;
    while (!finished) {

        if ((pid = waitpid(-1, &status, __WALL)) == -1)
            FATAL("waitpid: %s", strerror(errno));

        event = status >> 16;
        sig = WSTOPSIG(status);

        if (WIFSTOPPED(status) && sig == (SIGTRAP | 0x80))
        {
            unsigned i;
            handle_syscall(pid);
            if (ptrace(PTRACE_SYSCALL, pid, NULL, NULL) == -1)
                FATAL("syscall: PTRACE_SYSCALL:  %s", strerror(errno));
        }
        else if (WIFEXITED(status))
        {
            DEBUG("%d exited normally\n", pid);
            if (pid == main_pid)
                DEBUG("Main process exit (pid=%d) -> all finished!\n", pid);
                finished = 1;
        }
        else if (WIFSTOPPED(status) && sig == SIGSTOP)
        {
            unsigned i;
            DEBUG("%d SIGSTOP\n", pid);
        }
        else if (sig == SIGTRAP &&
                (event == PTRACE_EVENT_FORK ||
                 event == PTRACE_EVENT_VFORK ||
                 event == PTRACE_EVENT_CLONE))
        {
            struct user_regs_struct regs;
            pid_t new_pid;
            if (ptrace(PTRACE_GETEVENTMSG, pid, 0, &new_pid) == -1)
                FATAL("event *fork: PTRACE_GETEVENTMSG:  %s", strerror(errno));

            /*if ((waitpid(new_pid, &status, __WALL)) == -1)
                FATAL("event *fork: waitpid:  %s", strerror(errno));
            assert(WIFSTOPPED(status)); */

            DEBUG("%d forked into %d\n", pid, new_pid);

            /* if (ptrace(PTRACE_SYSCALL, new_pid, NULL, NULL) == -1)
                FATAL("event *fork: PTRACE_SYSCALL new_pid:  %s", strerror(errno));
            if (ptrace(PTRACE_SYSCALL, pid, NULL, NULL) == -1)
                FATAL("event *fork: PTRACE_SYSCALL pid:  %s", strerror(errno)); */
        }
        else if (WIFSTOPPED(status))
        {
            DEBUG("%d signal %d\n", pid, sig);
            /* if (ptrace(PTRACE_SYSCALL, pid, NULL, sig) == -1)
                FATAL("signal injection: PTRACE_SYSCALL sig=%d:  %s", sig, strerror(errno)); */
        }
        else if (WIFSIGNALED(status))
        {
            DEBUG("%d got terminated by signal %d\n", pid,
                WTERMSIG(status));
        }
        else
        {
            DEBUG("%d stopped due to %d\n", pid, status);
            DEBUG("%d ifstopped: %d\n", pid, WIFSTOPPED(status));
            DEBUG("%d ifsignalled: %d\n", pid, WIFSIGNALED(status));
            DEBUG("%d term sig: %d\n", pid, WTERMSIG(status));
            DEBUG("%d stopping sig: %d\n", pid, sig);
            break;
        }

    }
}
