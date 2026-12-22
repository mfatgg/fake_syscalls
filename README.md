# fake_syscalls

Run a program and let it see a different user id, group id, file owner,
file mode or file path than the real one, without root and without
changing the program. Made for tests: "what does my installer do when it
runs as root?", "what if this config file belonged to someone else?",
"read this file instead of /etc/myapp.conf".

Linux on x86-64. One C file, no dependencies beyond libc.

    $ id -u
    1000
    $ fake_syscalls -u 0 -g 0 id -u
    0

The repo also holds `minimal_strace`, a 125-line system-call tracer that
shows the bare ptrace loop (see below).

## Build and test

    make            # builds fake_syscalls and minimal_strace
    make test       # 29 tests, about 4 seconds

The tests build both tools themselves with warnings as errors, and
`fake_syscalls` once more with AddressSanitizer and UBSan. They need gcc,
python3 (standard library only) and permission to ptrace one's own
children (the default on most systems; in Docker add
`--cap-add=SYS_PTRACE`). Linux 5.3 or newer, glibc 2.31 or newer.

## Usage

    fake_syscalls [-u uid] [-g gid] [-f rules] [-v] program [args]

| Option | Effect |
|---|---|
| `-u uid` | `getuid`, `geteuid` and `getresuid` report this id; `setuid`, `setreuid`, `setresuid` report success |
| `-g gid` | the same for the group id calls |
| `-f rules` | apply the path rules in this file (may be given more than once) |
| `-v` | log the rules read to stderr; `-v -v` also logs every redirect |

Options end at the program name, so the program's own options are left
alone. The tool writes nothing to stdout, and nothing to stderr unless
asked with `-v` or something fails.

Exit status: that of the program; 128 + signal number if a signal killed
it; 125 if `fake_syscalls` itself failed; 127 if the program could not be
run.

### Rules file

One rule per line; `#` starts a comment; a field in double quotes may
contain blanks.

    <path> <mode|-> <uid|-> <gid|-> [<redirect>]

    # /etc/myapp.conf is read from a test fixture and looks root-owned
    /etc/myapp.conf      0600  0  0  /home/me/fixtures/myapp.conf
    # everything below /opt/data comes from another directory
    /opt/data            -     -  -  /tmp/testdata
    # this file only looks read-only and owned by uid 77
    "/home/me/my file"   0400  77 -

- `path` and `redirect` must be absolute. A rule matches the path itself
  and everything below it, by whole path components (`/etc/foo` does not
  match `/etc/foobar`). The first matching rule wins.
- `mode` is octal and replaces the permission bits; `uid` and `gid` are
  decimal; `-` leaves the real value.
- With a `redirect`, the matching start of the path is replaced by it in
  `open`, `openat`, `stat`, `lstat`, `newfstatat` and `statx`.
- Mode, uid and gid are patched into the result of the four stat calls.

## How it works

1. The child process asks to be traced (`PTRACE_TRACEME`), installs a
   seccomp filter and then executes the program. The filter returns
   `SECCOMP_RET_TRACE` for the handful of system calls that are faked and
   lets every other call through. Filter and tracing are inherited by all
   children and threads.
2. At such a call the kernel stops the task before the call runs
   (`PTRACE_EVENT_SECCOMP`). For a path call the tool reads the path from
   the task's memory; if a rule redirects it, the new path is written
   below the task's stack pointer (past the 128-byte red zone) and the
   argument register is pointed at it.
3. The task continues to the end of the call (`PTRACE_SYSCALL`). There
   the tool replaces the return value (ids), patches the `stat` or
   `statx` structure in the task's memory, and puts the original path
   pointer back into the register.
4. State (which call, which rule, which pointer to restore) is kept per
   task, so threads and processes do not disturb each other.

Because only the faked calls stop, the cost is small. Measured on one
laptop (kernel 6.18, 200,000 `getppid` calls plus 20,000 `getuid` calls
in Python): 0.15 s without the tool, 0.46 s with it, 4.06 s with the 2019
version that stopped at every call. Compiling this tool with gcc: 0.16 s
without, 0.20 s with.

## Limits

- **Not a security boundary.** The program can find out that it is
  traced, and a program that wants to get around the fakes can. It is a
  test helper.
- x86-64 system calls only. 32-bit programs (int 0x80) and the x32 ABI
  run, but nothing is faked for them.
- Path rules match the path as the program passes it. Relative paths
  and paths through symlinks or `..` are not resolved, and a
  directory file descriptor in `openat` is ignored.
- Calls by file descriptor are not faked: `fstat` on an opened file
  shows the real owner and mode. Not handled either: `openat2`,
  `access`, `chown`, `chmod`, `execve`, `readlink`, io_uring.
- The faked ids are fixed. After a "successful" `setuid(5)` the program
  still sees the id given with `-u`. Supplementary groups, `/proc` and
  file-permission checks by the kernel are unchanged: faking uid 0 does
  not let the program open files it could not open before.
- The seccomp filter requires `no_new_privs`, so setuid programs such as
  `sudo` do not gain privileges under the tool.
- A program that is already traced (a debugger, `strace`) cannot be run
  under the tool, and the other way round.
- When the main program ends, children still running are killed.
- Job-control stops (`SIGSTOP`, Ctrl-Z) of traced programs are not
  honoured: the program keeps running.

Tools that do more: fakeroot (LD_PRELOAD, keeps a database of faked
ownership), fakeroot-ng and PRoot (ptrace), user namespaces
(`unshare -r`). This tool is smaller, needs no preloading (so it also
works for static binaries) and adds path redirects.

## minimal_strace

    minimal_strace program [args]

Prints every system call of the program and its children to stderr, by
number, with six raw arguments and the result:

    [4242] 257(0xffffff9c, 0x7f..., 0x80000, 0x0, 0x0, 0x0)
    [4242]  = 3

It stops at every call entry and exit with `PTRACE_SYSCALL` and asks the
kernel which of the two it is (`PTRACE_GET_SYSCALL_INFO`). It is the
starting point `fake_syscalls` grew from and is kept as the shortest
readable example of following forks, threads, signals and exit codes
correctly. For real work use strace.

## History

- September 2019: first version (ids, path redirect, old `stat` calls),
  stopping at every system call.
- December 2026: rewritten. Seccomp filter instead of stopping at every
  call; per-task state (threads were handled wrongly before); `statx`,
  `newfstatat`, `getresuid`/`getresgid`; original registers restored;
  exit status passed on; strict rules-file parser; memory errors fixed;
  tests added.

## Author

János Naumann, [asknau.com](https://asknau.com/en/work/).

## Licence

MIT, see [LICENSE](LICENSE).
