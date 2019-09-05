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
} FileManipulation;

typedef struct LinkedList {
    FileManipulation data;
    struct LinkedList *next;
} LinkedList;

typedef LinkedList *node;

node create_node() {
    node temp;
    temp = (node)malloc(sizeof(FileManipulation));
    temp->next = NULL;
    return temp;
}

node add_node(node head, FileManipulation value) {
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
    printf("add_node:  head=%lu", (long int)head);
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
int parse_file_manipulation(const char *filename, node head)
{
    FILE *fp;
    char str[MAXLINE];
    char param[MAXFILENAME];
    int i, field, idx;
    int end_of_field, next_line, success;
    char previous_char;
    FileManipulation manipulate;

    fp = fopen(filename, "r");
    if (fp == NULL) {
        printf("Could not open file %s\n", filename);
        return 1;
    }
    while (fgets(str, MAXLINE, fp) != NULL) {
        field = 0;
        previous_char = 0;
        end_of_field = 0;
        next_line = 0;
        idx = 0;
        success = 0;
        manipulate.name[0] = 0;
        manipulate.mode = 0;
        manipulate.uid = 0;
        manipulate.gid = 0;
        manipulate.redirect[0] = 0;
        for (i = 0; i < sizeof(str); i++) {
            switch(str[i]) {
                case 0: case '#':
                    end_of_field = 1;
                    next_line = 1;
                    break;
                case ' ': case '\t':
                    if (i && (previous_char != ' ') && (previous_char != '\t'))
                        end_of_field = 1;
                        field++;
                    break;
                default:
                    param[idx++] = str[i];
                    break;
            }
            if (end_of_field && idx) {
                printf("end of line: field=%d  idx=%d\n", field, idx);
                param[idx] = 0;  /* mark end of string */
                success = 1;
                switch (field) {
                    case FIELD_FILENAME:
                        strncpy(manipulate.name, param, MAXFILENAME);
                        break;
                    case FIELD_FILEMODE:
                        manipulate.mode = atoi(param);
                        break;
                    case FIELD_FILEUID:
                        manipulate.uid = atoi(param);
                        break;
                    case FIELD_FILEGID:
                        manipulate.gid = atoi(param);
                        break;
                    case FIELD_FILEREDIRECT:
                        strncpy(manipulate.redirect, param, MAXFILENAME);
                        break;
                    default:
                        break;
                }
            }
            previous_char = str[i];
            if (next_line)
                break;
        }
        if (success) {
            /* add filled struct to linked list */
            head = add_node(head, manipulate);
        }
    }
    fclose(fp);
    return 0;
}



int
main(int argc, char **argv)
{
    int opt;

    int has_uid, has_gid, has_file_manipulation = 0;
    int uid, gid;
    char filename_file_manipulation[MAXFILENAME];
    node file_manipulation = NULL;

    // put ':' in the starting of the
    // string so that program can
    // distinguish between '?' and ':'
    while((opt = getopt(argc, argv, ":vu:g:f:x")) != -1) {
        switch(opt) {
            case 'v':
                printf("option: %c\n", opt);
                break;
            case 'u':
                uid = atoi(optarg);
                has_uid = 1;
                printf("user id: %d\n", uid);
                break;
            case 'g':
                gid = atoi(optarg);
                has_gid = 1;
                printf("group id: %d\n", gid);
                break;
            case 'f':
                strncpy(filename_file_manipulation, optarg, MAXFILENAME);
                has_file_manipulation = 1;
                printf("filename for file manipulation: %s\n", filename_file_manipulation);
                parse_file_manipulation(filename_file_manipulation, file_manipulation);

                node p;
                p = file_manipulation;
                while(p != NULL) {
                    printf("manipulation: filename=%s\n", p->data.name);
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
                if (has_uid) {
                    regs.rax = uid;  /* fake user id = root */
                    is_syscall_intercept = 1;
                }
                break;
            case SYS_getgid: case SYS_getegid:
                /* syscall getgid / getegid */
                if (has_gid) {
                    regs.rax = gid;  /* fake group id = root */
                    is_syscall_intercept = 1;
                }
                break;
            case SYS_stat: case SYS_lstat:
                /* syscall stat / lstat */
                if (has_file_manipulation) {
                    /* copy tracee stat struct to local */
                    src = (long *)regs.rsi;
                    dst = (long *)&user_stat;
                    for (i = 0; i < sizeof(user_stat); i+=4, src++, dst++)
                        *dst = ptrace(PTRACE_PEEKDATA, pid, src, 0);

                    /* manipulate local stat struct */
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
