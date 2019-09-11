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
    ptrace(PTRACE_GETREGS, main_pid, 0L, &regs);
    assert(regs.orig_rax == SYS_execve);
    ptrace(PTRACE_SYSCALL, main_pid, 0L, 0L);
    DEBUG("main_pid=%d", main_pid);

    int event, sig;
    pid_t pid;
    int finished = 0;
    siginfo_t sig_data;
    int signal_to_deliver;
    while (!finished) {

        if ((pid = waitpid(-1, &status, __WALL)) == -1)
            FATAL("waitpid: %s", strerror(errno));

        event = status >> 16;
        sig = WSTOPSIG(status);
        signal_to_deliver = 0L;

        DEBUG("waitpid:  pid=%d  event=%d  sig=%d\n", pid, event, sig & 0x7f);

        if (WIFEXITED(status)) {
			continue;
		}

		if (WIFSTOPPED(status) && sig) {
            if (sig == (0x80 | SIGTRAP)) {
                /* Syscall-stop */
                DEBUG("STOP: syscall\n");
			    handle_syscall(pid);
            }
            else if ((sig == SIGTRAP) && event) {
                /* PTRACE_event stop */
                DEBUG("STOP: ptrace-event:  event=%d\n", event);
            }
            else {
                /* Signal-delivery-stop */
                signal_to_deliver = sig;
                DEBUG("STOP: signal-delivery:  signal=%d\n", signal_to_deliver);
                switch(signal_to_deliver) {
                    case SIGCHLD: case SIGSTOP: case SIGTRAP:
                        signal_to_deliver = 0L;
                        break;
                }
            }
        }

        /* Restart tracing, it wasn't the state we wanted. */
        if (ptrace(PTRACE_SYSCALL, pid, 0L, signal_to_deliver) < 0) {
            /*if (errno == ESRCH) {
                continue;
            }*/
            FATAL("syscall: PTRACE_SYSCALL:  %s", strerror(errno));
        }

    }
}
