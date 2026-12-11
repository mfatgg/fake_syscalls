/* Test helper: calls the old stat system call directly (today's glibc uses
 * newfstatat, coreutils uses statx) and prints "uid gid mode". */
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    struct stat st;
    long canary_before = 0x1122334455667788L;
    struct stat *p = &st;
    long canary_after = 0x1122334455667788L;

    if (argc < 2 || syscall(SYS_stat, argv[1], p) != 0) {
        perror("stat");
        return 1;
    }
    printf("%u %u %o\n", st.st_uid, st.st_gid, st.st_mode & 07777);
    return (canary_before == canary_after) ? 0 : 3;
}
