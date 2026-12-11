/*
 * minimal_strace: print every system call of a program and its children.
 *
 * The smallest useful ptrace loop: stop at each system-call entry and
 * exit, ask the kernel which of the two it is, print it. One line per
 * call on stderr:
 *
 *     [pid] nr(arg0, arg1, arg2, arg3, arg4, arg5) = result
 *
 * Calls are shown by number (see `ausyscall --dump` or
 * /usr/include/asm/unistd_64.h for the names). Linux 5.3 or newer.
 */
#define _GNU_SOURCE

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/ptrace.h>
#include <sys/wait.h>

#define PROGNAME "minimal_strace"
#define EXIT_TOOL_ERROR 125
#define EXIT_CANNOT_EXEC 127

static void die(const char *what)
{
    fprintf(stderr, PROGNAME ": %s: %s\n", what, strerror(errno));
    exit(EXIT_TOOL_ERROR);
}

static pid_t start_program(char **argv)
{
    pid_t pid = fork();
    int status;

    if (pid == -1)
        die("fork");
    if (pid == 0) {
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1)
            _exit(EXIT_TOOL_ERROR);
        raise(SIGSTOP);                 /* wait until the tracer is ready */
        execvp(argv[0], argv);
        fprintf(stderr, PROGNAME ": cannot run %s: %s\n", argv[0],
                strerror(errno));
        _exit(EXIT_CANNOT_EXEC);
    }
    if (waitpid(pid, &status, 0) == -1 || !WIFSTOPPED(status))
        die("waitpid");
    if (ptrace(PTRACE_SETOPTIONS, pid, NULL,
               PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK
               | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE
               | PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL) == -1)
        die("PTRACE_SETOPTIONS");
    if (ptrace(PTRACE_SYSCALL, pid, NULL, NULL) == -1)
        die("PTRACE_SYSCALL");
    return pid;
}

static void print_syscall_stop(pid_t pid)
{
    struct __ptrace_syscall_info info;

    if (ptrace(PTRACE_GET_SYSCALL_INFO, pid, (void *) sizeof info, &info) == -1)
        return;
    if (info.op == PTRACE_SYSCALL_INFO_ENTRY) {
        fprintf(stderr, "[%d] %llu(", pid, (unsigned long long) info.entry.nr);
        for (int i = 0; i < 6; i++)
            fprintf(stderr, "%s0x%llx", i ? ", " : "",
                    (unsigned long long) info.entry.args[i]);
        fprintf(stderr, ")\n");
    } else if (info.op == PTRACE_SYSCALL_INFO_EXIT) {
        fprintf(stderr, "[%d]  = %lld\n", pid, (long long) info.exit.rval);
    }
}

int main(int argc, char **argv)
{
    pid_t main_pid;

    if (argc < 2) {
        fprintf(stderr, "Usage: " PROGNAME " program [args]\n");
        return EXIT_TOOL_ERROR;
    }
    main_pid = start_program(argv + 1);

    for (;;) {
        int status, sig, deliver = 0;
        siginfo_t siginfo;
        pid_t pid = waitpid(-1, &status, __WALL);

        if (pid == -1) {
            if (errno == EINTR)
                continue;
            die("waitpid");
        }
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            if (pid != main_pid)
                continue;
            return WIFEXITED(status) ? WEXITSTATUS(status)
                                     : 128 + WTERMSIG(status);
        }
        if (!WIFSTOPPED(status))
            continue;

        sig = WSTOPSIG(status);
        if (sig == (SIGTRAP | 0x80)) {
            print_syscall_stop(pid);
        } else if (status >> 16 != 0) {
            /* fork, vfork, clone or exec event: nothing to print */
        } else if (sig == SIGSTOP
                   && ptrace(PTRACE_GETSIGINFO, pid, NULL, &siginfo) == 0
                   && siginfo.si_pid == 0) {
            /* first stop of a new child: queued by the kernel, no sender */
        } else if (ptrace(PTRACE_GETSIGINFO, pid, NULL, &siginfo) == 0) {
            deliver = sig;              /* ordinary signal: pass it on */
        }
        if (ptrace(PTRACE_SYSCALL, pid, NULL, (void *) (long) deliver) == -1
            && errno != ESRCH)
            die("PTRACE_SYSCALL");
    }
}
