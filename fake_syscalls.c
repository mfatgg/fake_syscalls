#define _POSIX_C_SOURCE 200112L

/* C standard library */
#include <errno.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* POSIX */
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
        } else if (errno == ESRCH) { \
            exit(EXIT_FAILURE); \
        } else { \
            fprintf(stderr, "fake_syscalls: " __VA_ARGS__); \
            fprintf(stderr, "  errno=%d", errno); \
            fputc('\n', stderr); \
            exit(EXIT_FAILURE); \
        } \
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

static void read_path(pid_t child, char *path, int register_nr_for_path)
{
    char *child_addr;
    int i;

    child_addr = (char *) ptrace(PTRACE_PEEKUSER, child, sizeof(long)*register_nr_for_path, 0);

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

static void redirect_path(pid_t child, const char *path, int register_nr_for_path)
{
    char *stack_addr, *path_addr;

    stack_addr = (char *) ptrace(PTRACE_PEEKUSER, child, sizeof(long)*RSP, 0);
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
    ptrace(PTRACE_POKEUSER, child, sizeof(long)*register_nr_for_path, path_addr);
}


int
main(int argc, char **argv)
{
    int opt;

    int has_verbose = 0, has_fake_uid = 0, has_fake_gid = 0, has_fake_stat = 0;
    int fake_uid, fake_gid;
    char fake_stat_paramfile[PATH_MAX];
    node fake_stat_list = NULL;
    int fake_stat_match_found = 0;
    node fake_stat_match = NULL;

    // put ':' in the starting of the
    // string so that program can
    // distinguish between '?' and ':'
    while((opt = getopt(argc, argv, ":vu:g:f:x")) != -1) {
        switch(opt) {
            case 'v':
                printf("option: %c\n", opt);
                has_verbose = 1;
                break;
            case 'u':
                fake_uid = atoi(optarg);
                has_fake_uid = 1;
                printf("user id: %d\n", fake_uid);
                break;
            case 'g':
                fake_gid = atoi(optarg);
                has_fake_gid = 1;
                printf("group id: %d\n", fake_gid);
                break;
            case 'f':
                strncpy(fake_stat_paramfile, optarg, PATH_MAX);
                has_fake_stat = 1;
                printf("filename for file manipulation: %s\n", fake_stat_paramfile);
                fake_stat_list = parse_file_manipulation(fake_stat_paramfile, fake_stat_list);
                /* if verbose print parsed manipulation config */
                if (has_verbose) {
                    node p;
                    p = fake_stat_list;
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


    pid_t pid = fork();
    switch (pid) {
        case -1: /* error */
            FATAL("%s", strerror(errno));
        case 0:  /* child */
            ptrace(PTRACE_TRACEME, 0, 0, 0);
            execvp(argv[optind], argv + optind);
            FATAL("%s", strerror(errno));
    }

    /* parent */
    waitpid(pid, 0, 0); // sync with PTRACE_TRACEME
    ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_EXITKILL);

    for (;;) {
        /* Enter next system call */
        if (ptrace(PTRACE_SYSCALL, pid, 0, 0) == -1)
            FATAL("%s", strerror(errno));
        if (waitpid(pid, 0, 0) == -1)
            FATAL("%s", strerror(errno));

        /* Gather system call arguments */
        long syscall = ptrace(PTRACE_PEEKUSER, pid, sizeof(long)*ORIG_RAX, 0);
        if (syscall == -1)
            FATAL("%s", strerror(errno));

        fake_stat_match_found = 0;
        switch (syscall) {
            case SYS_open:
                if (has_fake_stat) {
                    char path[PATH_MAX];
                    read_path(pid, path, RDI);
                    fprintf(stderr, "syscall open: search path=%s\n", path);

                    node p;
                    p = fake_stat_list;
                    while(p != NULL) {
                        if (strcmp(path, p->data.path) == 0) {
                            /* found path match -> enable file open fake */
                            redirect_path(pid, p->data.redirect, RDI);
                            fprintf(stderr, "syscall open: redirect=%s\n", p->data.redirect);
                            break;
                        }
                        p = p->next;
                    }
                }
                break;
            case SYS_openat:
                if (has_fake_stat) {
                    char path[PATH_MAX];
                    read_path(pid, path, RSI);
                    fprintf(stderr, "syscall openat: search path=%s\n", path);

                    node p;
                    p = fake_stat_list;
                    while(p != NULL) {
                        if (strcmp(path, p->data.path) == 0) {
                            /* found path match -> enable file openat fake */
                            redirect_path(pid, p->data.redirect, RSI);
                            fprintf(stderr, "syscall openat: redirect=%s\n", p->data.redirect);
                            break;
                        }
                        p = p->next;
                    }
                }
                break;
            case SYS_stat: case SYS_lstat:
                /* syscall stat / lstat */
                if (has_fake_stat) {
                    char path[PATH_MAX];
                    read_path(pid, path, RDI);
                    fprintf(stderr, "syscall lstat/stat: search path=%s\n", path);

                    node p;
                    p = fake_stat_list;
                    while(p != NULL) {
                        if (strcmp(path, p->data.path) == 0) {
                            /* found path match -> enable file stat fake */
                            fprintf(stderr, "syscall lstat/stat: found path=%s\n", p->data.path);
                            fake_stat_match_found = 1;
                            fake_stat_match = p;
                            break;
                        }
                        p = p->next;
                    }
                }
                break;
            default:
                break;
        }

        /* Run system call and stop on exit */
        if (ptrace(PTRACE_SYSCALL, pid, 0, 0) == -1)
            FATAL("%s", strerror(errno));
        if (waitpid(pid, 0, 0) == -1)
            FATAL("%s", strerror(errno));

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
                if (has_fake_uid) {
                    /* fake user id */
                    if (ptrace(PTRACE_POKEUSER, pid, sizeof(long)*RAX, fake_uid) == -1)
                        FATAL("%s", strerror(errno));
                }
                break;
            case SYS_getgid: case SYS_getegid:
                /* syscall getgid / getegid */
                if (has_fake_gid) {
                    /* fake group id */
                    if (ptrace(PTRACE_POKEUSER, pid, sizeof(long)*RAX, fake_gid) == -1)
                        FATAL("%s", strerror(errno));
                }
                break;
            case SYS_stat: case SYS_lstat:
                /* syscall stat / lstat */
                if (has_fake_stat && fake_stat_match_found) {
                    /* get address for child structure from SI register */
                    long *child_addr = (long *)ptrace(PTRACE_PEEKUSER, pid, sizeof(long)*RSI, 0);
                    /* copy tracee stat struct to local */
                    src = child_addr;
                    dst = (long *)&user_stat;
                    for (i = 0; i < sizeof(user_stat); i+=4, src++, dst++)
                        *dst = ptrace(PTRACE_PEEKDATA, pid, src, 0);

                    /* fake_stat local stat struct */
                    /* fake user id */
                    user_stat.st_uid = fake_stat_match->data.uid;
                    /* fake group id */
                    user_stat.st_gid = fake_stat_match->data.gid;
                    /* fake file mode */
                    user_stat.st_mode &= ~(S_IRWXU | S_IRWXG | S_IRWXO);
                    user_stat.st_mode |= fake_stat_match->data.mode;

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
