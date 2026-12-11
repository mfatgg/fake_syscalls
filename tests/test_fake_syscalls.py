"""Behaviour tests for fake_syscalls and minimal_strace.

Run from the repo root:

    make test          (or: python3 -m unittest discover -s tests -v)

Both tools are built here into a temporary directory, with warnings as
errors, and fake_syscalls a second time with AddressSanitizer and UBSan.
Needs gcc, python3 and permission to ptrace one's own children.
"""
import os
import shutil
import signal
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TIMEOUT = 30
STRICT = ("-std=gnu11", "-O2", "-Wall", "-Wextra", "-Wconversion", "-Werror")
STAT_CODE = ("import os, sys; s = os.stat(sys.argv[1]); "
             "print(s.st_uid, s.st_gid, oct(s.st_mode & 0o7777))")


def build(out_dir: Path, name: str, source: Path, *flags: str) -> Path:
    target = out_dir / name
    subprocess.run(["gcc", "-g", *flags, "-o", str(target), str(source)],
                   check=True, capture_output=True, text=True)
    return target


class ToolTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="fake_syscalls_test_"))
        src = ROOT / "fake_syscalls.c"
        cls.tool = build(cls.tmp, "fake_syscalls", src, *STRICT)
        cls.tool_asan = build(cls.tmp, "fake_syscalls_asan", src,
                              "-fsanitize=address,undefined",
                              "-fno-omit-frame-pointer")
        cls.strace = build(cls.tmp, "minimal_strace",
                           ROOT / "minimal_strace.c", *STRICT)
        cls.raw_stat = build(cls.tmp, "raw_stat", ROOT / "tests" / "raw_stat.c")
        cls.real = cls.tmp / "real.txt"
        cls.real.write_text("hello\n")
        cls.real.chmod(0o644)
        cls.virtual = cls.tmp / "virtual"

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_tool(self, *args, tool=None):
        return subprocess.run([str(tool or self.tool), *map(str, args)],
                              capture_output=True, text=True, timeout=TIMEOUT)

    def rules(self, *lines: str) -> Path:
        path = self.tmp / f"rules_{self._testMethodName}.txt"
        path.write_text("\n".join(lines) + "\n")
        return path

    def redirect_rule(self) -> Path:
        return self.rules(f"{self.virtual} 0600 0 0 {self.real}")


class UserAndGroupIdTest(ToolTestCase):
    def test_uid_and_gid_are_faked(self):
        result = self.run_tool(
            "-u", 1234, "-g", 55, "python3", "-c",
            "import os; print(os.getuid(), os.geteuid(), os.getgid(), os.getegid())")
        self.assertEqual(result.stdout, "1234 1234 55 55\n")

    def test_getresuid_and_getresgid_are_faked(self):
        result = self.run_tool(
            "-u", 1234, "-g", 55, "python3", "-c",
            "import os; print(os.getresuid(), os.getresgid())")
        self.assertEqual(result.stdout, "(1234, 1234, 1234) (55, 55, 55)\n")

    def test_only_the_requested_id_is_faked(self):
        result = self.run_tool("-u", 0, "python3", "-c",
                               "import os; print(os.getuid(), os.getgid())")
        self.assertEqual(result.stdout, f"0 {os.getgid()}\n")

    def test_setuid_and_setgid_report_success(self):
        result = self.run_tool(
            "-u", 0, "-g", 0, "python3", "-c",
            "import os; os.setgid(12); os.setuid(34); os.setresuid(1, 2, 3); "
            "print('ok')")
        self.assertEqual(result.stdout, "ok\n", result.stderr)

    def test_forked_children_are_faked(self):
        result = self.run_tool("-u", 0, "sh", "-c", "(id -u) | cat")
        self.assertEqual(result.stdout, "0\n")

    def test_program_after_exec_and_subprocess_is_faked(self):
        code = ("import subprocess; "
                "print(subprocess.run(['id', '-u'], capture_output=True, "
                "text=True).stdout.strip())")
        result = self.run_tool("-u", 7, "sh", "-c", 'exec python3 -c "$0"', code)
        self.assertEqual(result.stdout, "7\n", result.stderr)

    def test_threads_all_see_the_fake_uid(self):
        """2019 defect: one entering/leaving flag for all traced tasks."""
        code = ("import os, threading\n"
                "seen = []\n"
                "def work():\n"
                "    for _ in range(200): seen.append(os.getuid())\n"
                "ts = [threading.Thread(target=work) for _ in range(8)]\n"
                "[t.start() for t in ts]; [t.join() for t in ts]\n"
                "print(sorted(set(seen)))\n")
        result = self.run_tool("-u", 7, "python3", "-c", code)
        self.assertEqual(result.stdout, "[7]\n")

    def test_many_short_lived_children(self):
        result = self.run_tool(
            "-u", 9, "sh", "-c",
            "i=0; while [ $i -lt 150 ]; do id -u; i=$((i+1)); done | sort -u")
        self.assertEqual(result.stdout, "9\n", result.stderr)


class PathRuleTest(ToolTestCase):
    def test_open_is_redirected(self):
        result = self.run_tool("-f", self.redirect_rule(), "cat", self.virtual)
        self.assertEqual(result.stdout, "hello\n")

    def test_statx_is_faked(self):
        """2019 defect: coreutils stat uses statx, which was not handled."""
        result = self.run_tool("-f", self.redirect_rule(), "stat", "-c",
                               "%u %g %a", self.virtual)
        self.assertEqual(result.stdout, "0 0 600\n", result.stderr)

    def test_newfstatat_is_faked(self):
        """2019 defect: glibc's stat() uses newfstatat, not handled."""
        result = self.run_tool("-f", self.redirect_rule(), "python3", "-c",
                               STAT_CODE, self.virtual)
        self.assertEqual(result.stdout, "0 0 0o600\n", result.stderr)

    def test_old_stat_call_is_faked(self):
        """raw_stat returns 3 if memory next to its stat buffer changed."""
        result = self.run_tool("-f", self.redirect_rule(), self.raw_stat,
                               self.virtual)
        self.assertEqual(result.stdout, "0 0 600\n")
        self.assertEqual(result.returncode, 0)

    def test_attributes_without_redirect(self):
        rules = self.rules(f"{self.real} 0400 77 88")
        result = self.run_tool("-f", rules, "python3", "-c", STAT_CODE,
                               self.real)
        self.assertEqual(result.stdout, "77 88 0o400\n", result.stderr)

    def test_dash_keeps_the_real_value(self):
        rules = self.rules(f"{self.real} - 77 -")
        result = self.run_tool("-f", rules, "python3", "-c", STAT_CODE,
                               self.real)
        self.assertEqual(result.stdout, f"77 {os.getgid()} 0o644\n",
                         result.stderr)

    def test_rule_covers_paths_below_a_directory(self):
        (self.tmp / "realdir").mkdir(exist_ok=True)
        (self.tmp / "realdir" / "inner.txt").write_text("inner\n")
        rules = self.rules(f"{self.tmp}/virtdir - - - {self.tmp}/realdir")
        result = self.run_tool("-f", rules, "cat",
                               self.tmp / "virtdir" / "inner.txt")
        self.assertEqual(result.stdout, "inner\n", result.stderr)

    def test_rule_matches_whole_path_components_only(self):
        (self.tmp / "virtual_other").write_text("other\n")
        result = self.run_tool("-f", self.redirect_rule(), "cat",
                               self.tmp / "virtual_other")
        self.assertEqual(result.stdout, "other\n")

    def test_program_gets_its_own_path_pointer_back(self):
        """The redirect must not leak into the program's registers."""
        result = self.run_tool("-f", self.redirect_rule(), "python3", "-c",
                               "import sys; p = sys.argv[1]; open(p).read(); "
                               "open(p).read(); print(p)", self.virtual)
        self.assertEqual(result.stdout, f"{self.virtual}\n", result.stderr)

    def test_quoted_path_with_spaces(self):
        """2019 defect: the quote toggle never switched off again."""
        spaced = self.tmp / "with space"
        rules = self.rules("# a comment", "",
                           f'"{spaced}" 0600 0 0 {self.real}  # trailing')
        result = self.run_tool("-f", rules, "cat", spaced)
        self.assertEqual(result.stdout, "hello\n", result.stderr)

    def test_bad_rules_file_is_reported(self):
        for line in ("/only/a/path", "relative 0600 0 0", "/p 0999 0 0",
                     "/p 0600 x 0", '"/unclosed 0600 0 0'):
            with self.subTest(line=line):
                result = self.run_tool("-f", self.rules(line), "true")
                self.assertEqual(result.returncode, 125)
                self.assertIn(":1:", result.stderr)


class ExitStatusAndOutputTest(ToolTestCase):
    def test_exit_code_of_the_program_is_passed_on(self):
        """2019 defect: the tool returned 0 whatever the program did."""
        result = self.run_tool("-u", 0, "sh", "-c", "exit 42")
        self.assertEqual(result.returncode, 42)

    def test_death_by_signal_is_reported_like_a_shell_does(self):
        result = self.run_tool("-u", 0, "sh", "-c", "kill -TERM $$")
        self.assertEqual(result.returncode, 128 + signal.SIGTERM)

    def test_signals_reach_the_program(self):
        result = self.run_tool(
            "-u", 0, "sh", "-c", "trap 'echo caught; exit 5' USR1; kill -USR1 $$")
        self.assertEqual((result.stdout, result.returncode), ("caught\n", 5))

    def test_stdout_and_stderr_carry_only_the_program_output(self):
        """2019 defect: the tool echoed its options to stdout."""
        result = self.run_tool("-u", 0, "-f", self.redirect_rule(),
                               "echo", "only this")
        self.assertEqual((result.stdout, result.stderr), ("only this\n", ""))

    def test_missing_program_gives_127(self):
        result = self.run_tool("-u", 0, "/no/such/program")
        self.assertEqual(result.returncode, 127)
        self.assertIn("cannot run", result.stderr)

    def test_usage_errors_give_125(self):
        for args in ((), ("-u", "abc", "true"), ("-u", "-1", "true"),
                     ("-f", "/no/such/rules", "true")):
            with self.subTest(args=args):
                self.assertEqual(self.run_tool(*args).returncode, 125)

    def test_tool_options_stop_at_the_program_name(self):
        result = self.run_tool("-u", 0, "sh", "-c", "echo $0 $1", "-u", "-v")
        self.assertEqual(result.stdout, "-u -v\n")


class SanitizerTest(ToolTestCase):
    def test_no_sanitizer_findings(self):
        """2019 defects: list node too small; stat copy overran its buffer."""
        cases = (
            ("-u", 1, "-g", 2, "-f", self.redirect_rule(), self.raw_stat,
             self.virtual),
            ("-f", self.redirect_rule(), "stat", self.virtual),
            ("-u", 1, "sh", "-c", "(id -u) | cat; id -g"),
        )
        for args in cases:
            with self.subTest(args=args):
                result = self.run_tool(*args, tool=self.tool_asan)
                self.assertNotIn("AddressSanitizer", result.stderr)
                self.assertNotIn("runtime error", result.stderr)


class MinimalStraceTest(ToolTestCase):
    def test_prints_calls_of_program_and_children(self):
        result = self.run_tool("sh", "-c", "(true); exit 7", tool=self.strace)
        self.assertEqual(result.returncode, 7)
        self.assertEqual(result.stdout, "")
        lines = result.stderr.splitlines()
        pids = {line.split("]")[0] for line in lines}
        self.assertGreaterEqual(len(pids), 2, "child calls are missing")
        # exit_group (231) with status 7 is the last call of the shell
        self.assertTrue(any("] 231(0x7," in line for line in lines))

    def test_program_output_is_untouched(self):
        result = self.run_tool("sh", "-c", "echo a | cat", tool=self.strace)
        self.assertEqual(result.stdout, "a\n")


if __name__ == "__main__":
    unittest.main()
