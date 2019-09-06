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

#define FATAL(...) \
    do { \
        fprintf(stderr, "strace: " __VA_ARGS__); \
        fputc('\n', stderr); \
        exit(EXIT_FAILURE); \
    } while (0)

#define MAXFILENAME 256
typedef struct {
    char name[MAXFILENAME];
    mode_t mode;
    uid_t uid;
    gid_t gid;
    char redirect[MAXFILENAME];
} FakeStat;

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
    printf("add_node:  head=%lu\n", (long int)head);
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

#define MAXLINE 1000
#define FIELD_FILENAME 0
#define FIELD_FILEMODE 1
#define FIELD_FILEUID 2
#define FIELD_FILEGID 3
#define FIELD_FILEREDIRECT 4
node parse_file_manipulation(const char *filename, node head)
{
    FILE *fp;
    char str[MAXLINE];
    char param[MAXFILENAME];
    int i, field, idx;
    int end_of_field, next_line, success;
    char previous_char;
    FakeStat fake_stat;

    fp = fopen(filename, "r");
    if (fp == NULL) {
        printf("Could not open file %s\n", filename);
        return NULL;
    }
    while (fgets(str, MAXLINE, fp) != NULL) {
        field = 0;
        previous_char = 0;
        end_of_field = 0;
        next_line = 0;
        idx = 0;
        success = 0;
        fake_stat.name[0] = 0;
        fake_stat.mode = 0;
        fake_stat.uid = 0;
        fake_stat.gid = 0;
        fake_stat.redirect[0] = 0;
        for (i = 0; i < sizeof(str); i++) {
            switch(str[i]) {
                case 0: case '#': case '\n': case '\r':
                    end_of_field = 1;
                    next_line = 1;
                    break;
                case ' ': case '\t':
                    if (i && (previous_char != ' ') && (previous_char != '\t'))
                        end_of_field = 1;
                    break;
                default:
                    param[idx++] = str[i];
                    break;
            }
            if (end_of_field && idx) {
                /* printf("end of line: field=%d  idx=%d\n", field, idx); */
                param[idx] = 0;  /* mark end of string */
                switch (field) {
                    case FIELD_FILENAME:
                        strncpy(fake_stat.name, param, MAXFILENAME);
                        printf("FIELD_FILENAME:  param=%s\n", param);
                        success = 1;
                        break;
                    case FIELD_FILEMODE:
                        printf("FIELD_FILEMODE:  param=%s\n", param);
                        fake_stat.mode = strtol(param, NULL, 8);
                        break;
                    case FIELD_FILEUID:
                        fake_stat.uid = atoi(param);
                        break;
                    case FIELD_FILEGID:
                        fake_stat.gid = atoi(param);
                        break;
                    case FIELD_FILEREDIRECT:
                        strncpy(fake_stat.redirect, param, MAXFILENAME);
                        break;
                    default:
                        break;
                }
                field++;
                idx=0;
            }
            previous_char = str[i];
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



int
main(int argc, char **argv)
{
    int opt;

    int has_fake_uid, has_fake_gid, has_fake_stat = 0;
    int fake_uid, fake_gid;
    char fake_stat_paramfile[MAXFILENAME];
    node fake_stat_list = NULL;

    // put ':' in the starting of the
    // string so that program can
    // distinguish between '?' and ':'
    while((opt = getopt(argc, argv, ":vu:g:f:x")) != -1) {
        switch(opt) {
            case 'v':
                printf("option: %c\n", opt);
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
                strncpy(fake_stat_paramfile, optarg, MAXFILENAME);
                has_fake_stat = 1;
                printf("filename for file manipulation: %s\n", fake_stat_paramfile);
                fake_stat_list = parse_file_manipulation(fake_stat_paramfile, fake_stat_list);
                printf("main:  head=%lu\n", (long int)fake_stat_list);

                node p;
                p = fake_stat_list;
                while(p != NULL) {
                    printf("manipulation: filename=%s uid=%d gid=%d mode=%o\n",
                           p->data.name, p->data.uid, p->data.gid, p->data.mode);
                    p = p->next;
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
        struct user_regs_struct regs;
        if (ptrace(PTRACE_GETREGS, pid, 0, &regs) == -1)
            FATAL("%s", strerror(errno));
        long syscall = regs.orig_rax;

        /* Print a representation of the system call */
        /*fprintf(stderr, "%ld(%ld, %ld, %ld, %ld, %ld, %ld)",
                syscall,
                (long)regs.rdi, (long)regs.rsi, (long)regs.rdx,
                (long)regs.r10, (long)regs.r8,  (long)regs.r9); */

        /* Run system call and stop on exit */
        if (ptrace(PTRACE_SYSCALL, pid, 0, 0) == -1)
            FATAL("%s", strerror(errno));
        if (waitpid(pid, 0, 0) == -1)
            FATAL("%s", strerror(errno));

        /* Get system call result */
        if (ptrace(PTRACE_GETREGS, pid, 0, &regs) == -1) {
            /* fputs(" = ?\n", stderr); */
            if (errno == ESRCH)
                exit(regs.rdi); // system call was _exit(2) or similar
            FATAL("%s", strerror(errno));
        }

        int is_syscall_intercept = 0;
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
                    regs.rax = fake_uid;  /* fake user id = root */
                    is_syscall_intercept = 1;
                }
                break;
            case SYS_getgid: case SYS_getegid:
                /* syscall getgid / getegid */
                if (has_fake_gid) {
                    regs.rax = fake_gid;  /* fake group id = root */
                    is_syscall_intercept = 1;
                }
                break;
            case SYS_stat: case SYS_lstat:
                /* syscall stat / lstat */
                if (has_fake_stat) {
                    /* copy tracee stat struct to local */
                    src = (long *)regs.rsi;
                    dst = (long *)&user_stat;
                    for (i = 0; i < sizeof(user_stat); i+=4, src++, dst++)
                        *dst = ptrace(PTRACE_PEEKDATA, pid, src, 0);

                    /* fake_stat local stat struct */
                    /* fake user id = root */
                    user_stat.st_uid = 0;
                    /* fake group id = root */
                    user_stat.st_gid = 0;
                    /* fake file mode = disable read+write+execute */
                    user_stat.st_mode &= ~(S_IRWXU | S_IRWXG | S_IRWXO);

                    /* copy local stat struct to tracee */
                    src = (long *)&user_stat;
                    dst = (long *)regs.rsi;
                    for (i = 0; i < sizeof(user_stat); i+=4, src++, dst++)
                        ptrace(PTRACE_POKEDATA, pid, dst, *src);

                    is_syscall_intercept = 1;
                }
                break;
            default:
                break;
        }

        /* Get system call result */
        if (is_syscall_intercept && (ptrace(PTRACE_SETREGS, pid, 0, &regs) == -1)) {
            /* fputs(" = ?\n", stderr); */
            if (errno == ESRCH)
                exit(regs.rdi); // system call was _exit(2) or similar
            FATAL("%s", strerror(errno));
        }

        /* Print system call result */
        /* fprintf(stderr, " = %ld\n", (long)regs.rax); */
    }
}
