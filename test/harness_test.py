#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The cases of test/harness_build.py: which sets it builds, what a copy holds, and what a failure is.

    python test/harness_test.py
"""
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "test"))
sys.path.insert(0, os.path.join(ROOT, "test", "fuzz"))
sys.path.insert(0, os.path.join(ROOT, "tools", "dev_env"))
import guards  # noqa: E402
import harness  # noqa: E402
import harness_build as hb  # noqa: E402
import mutate  # noqa: E402
import sonar  # noqa: E402


def write(root, name, text):
    path = os.path.join(root, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(text)


def read(root, name):
    with open(os.path.join(root, name), encoding="utf-8", newline="") as handle:
        return handle.read()


def read_bytes(*parts):
    with open(os.path.join(*parts), "rb") as handle:
        return handle.read()


class Runner(unittest.TestCase):
    def generated(self, run):
        """The files of a suite after a generator that is @p run. Its runner had the text "old"."""
        # The generator takes paths below the root, and a new checkout has no build directory yet.
        os.makedirs(os.path.join(ROOT, "build"), exist_ok=True)
        with tempfile.TemporaryDirectory(dir=os.path.join(ROOT, "build")) as suite:
            write(suite, "test_a.c", "void test_one(void)\n{\n}\n")
            write(suite, "unity_runner.c", "old")
            write(suite, "unity.rb", "")
            with mock.patch.object(harness, "find_ruby", return_value="ruby"), \
                    mock.patch.object(harness, "guard_runner"), \
                    mock.patch.object(harness.subprocess, "run", lambda command, **_: run(suite, command)):
                try:
                    harness.generate_runner(suite, os.path.join(suite, "unity.rb"))
                except KeyboardInterrupt:
                    pass
            return sorted(os.listdir(suite)), read(suite, "unity_runner.c")

    def test_a_runner_is_whole_at_each_time(self):
        seen = []

        def run(suite, command):
            write(ROOT, command[-1], "ne")
            seen.append(read(suite, "unity_runner.c"))
            write(ROOT, command[-1], "new")

        self.assertEqual(self.generated(run), (["test_a.c", "unity.rb", "unity_runner.c"], "new"))
        self.assertEqual(seen, ["old"])

    def test_a_generator_that_stops_leaves_the_runner(self):
        def run(_, command):
            write(ROOT, command[-1], "ne")
            raise KeyboardInterrupt

        self.assertEqual(self.generated(run), (["test_a.c", "unity.rb", "unity_runner.c"], "old"))


class Trace(unittest.TestCase):
    def measured(self, codes):
        """The commands of cmd_trace and the environment of each one, where they end with the codes in @p codes."""
        seen = []

        def run(command, cwd=None, env=None, check=None):
            seen.append((command, env))
            return mock.Mock(returncode=codes[len(seen) - 1] if len(seen) <= len(codes) else 0)

        with tempfile.TemporaryDirectory() as root:
            write(root, "tools/dev_env/tracematrix.txt", "\n[unreached]\n\n[absent]\n\n[insensitive]\n")
            args = mock.Mock(what="all", root=root, only=None, review=None)
            with mock.patch.multiple(hb, copied=mock.Mock(return_value=root), libraries=mock.Mock(return_value=[]),
                                     fetched=mock.Mock(side_effect=lambda tree, more: more),
                                     build_one=mock.Mock(), report=mock.Mock(return_value=True),
                                     register_back=mock.Mock()), \
                    mock.patch.object(hb.subprocess, "run", run):
                status = hb.cmd_trace(args)
            return status, seen, os.path.join(os.path.abspath(root), "acvp")

    def test_each_measurement_has_the_folder_of_the_vectors(self):
        status, seen, cache = self.measured([])
        self.assertEqual(status, 0)
        self.assertEqual([env["IDEMIP_ACVP_CACHE"] for _, env in seen], [cache] * 4)

    def test_a_measurement_that_fails_ends_the_run(self):
        for codes in ([1], [0, 1]):
            status, seen, _ = self.measured(codes)
            self.assertEqual(status, 1)
            self.assertEqual(len(seen), len(codes))


class Fetched(unittest.TestCase):
    """Builds that share a tree take one copy of embedded_types."""

    def test_a_copy_that_is_there_needs_no_fetch(self):
        more = ["A=ON", "FETCHCONTENT_SOURCE_DIR_EMBEDDED_TYPES=/x"]
        with mock.patch.object(hb, "logged") as logged:
            self.assertEqual(hb.fetched("/tree", more), more)
        logged.assert_not_called()

    def test_one_configure_fetches_for_each_build(self):
        with tempfile.TemporaryDirectory() as work, mock.patch.object(hb, "logged", return_value=0) as logged:
            out = hb.fetched(work, ["A=ON"])
        self.assertEqual(logged.call_count, 1)
        self.assertIn("-DA=ON", logged.call_args.args[0])
        self.assertTrue(out[1].startswith("FETCHCONTENT_SOURCE_DIR_EMBEDDED_TYPES=") and out[1].endswith("/deps/embedded_types"))

    def test_a_fetch_that_fails_is_told(self):
        with tempfile.TemporaryDirectory() as work, mock.patch.object(hb, "logged", return_value=1):
            self.assertRaises(hb.Refused, hb.fetched, work, [])


class Sets(unittest.TestCase):
    def test_each_set_of_the_workflow_is_a_set_here(self):
        with open(os.path.join(ROOT, ".github", "workflows", "capabilities.yml"), encoding="utf-8") as handle:
            tags = re.findall(r"\{ tag: ([a-z0-9-]+)", handle.read())
        self.assertIn("eth-only", tags)
        self.assertLessEqual(set(tags), set(hb.build_sets()))

    def test_each_target_has_a_job(self):
        with open(os.path.join(ROOT, ".github", "workflows", "capabilities.yml"), encoding="utf-8") as handle:
            jobs = re.findall(r"\{ target: ([a-z0-9]+), package: gcc-([a-z0-9-]+) \}", handle.read())
        self.assertEqual(jobs, [(name, compiler) for name, compiler, _, _ in hb.TARGETS])
        self.assertIn("CMAKE_CROSSCOMPILING_EMULATOR=qemu-s390x", hb.build_sets()["target-s390x"])

    def test_the_set_with_no_ipv6_turns_it_off(self):
        self.assertIn("IDEMIP_ENABLE_IPV6=OFF", hb.build_sets()["ip4-only"])
        self.assertIn("IDEMIP_ENABLE_IPV4=ON", hb.build_sets()["ip4-only"])

    def test_the_set_with_no_feature_is_the_one_of_the_workflow(self):
        with open(os.path.join(ROOT, ".github", "workflows", "capabilities.yml"), encoding="utf-8") as handle:
            job = handle.read().split("name: features off")[1].split("name: each feature off alone")[0]
        listed = set(re.findall(r"-D(IDEMIP_ENABLE_\w+=OFF)", job))
        ours = set(hb.build_sets()["features-off"])
        self.assertEqual(listed - ours, set())
        self.assertNotIn("IDEMIP_ENABLE_IPV4=OFF", ours)

    def test_the_set_with_the_most_suites_begins_first(self):
        with tempfile.TemporaryDirectory() as work:
            trees = {}
            for name, count in (("small", 1), ("new", None), ("large", 3), ("middle", 2)):
                trees[name] = os.path.join(work, name)
                if count is not None:
                    text = "".join("add_test([=[test_%d]=] \"test_%d\")\n" % (one, one) for one in range(count))
                    write(trees[name], "build/all/test/CTestTestfile.cmake", text)
            self.assertEqual(hb.largest_first(list(trees), trees), ["new", "large", "middle", "small"])

    def test_each_set_makes_its_own_copy_ahead_of_its_build(self):
        steps = []

        def built(name, _defines, tree, _jobs, _suites):
            steps.append(("build", tree))
            return hb.Result(name, True, "test", [], 0.0)

        with tempfile.TemporaryDirectory() as work:
            a = mock.Mock(list=False, set=["eth-only", "ip4-bare"], define=None, suite=None, root=work, parallel=1, is_copied=False)
            with mock.patch.object(hb, "mirror", side_effect=lambda _source, to: steps.append(("copy", to))), \
                 mock.patch.object(hb, "libraries", return_value=[]), mock.patch.object(hb, "build_one", side_effect=built):
                self.assertEqual(hb.cmd_build(a), 0)
            one, two = (os.path.join(os.path.abspath(work), name) for name in ("eth-only", "ip4-bare"))
        self.assertEqual(steps, [("copy", os.path.join(os.path.abspath(work), "source")),
                                 ("copy", one), ("build", one), ("copy", two), ("build", two)])


class Copy(unittest.TestCase):
    def test_a_copy_has_the_tree_and_no_build(self):
        with tempfile.TemporaryDirectory() as work:
            source, target = os.path.join(work, "a"), os.path.join(work, "b")
            write(source, "src/one.c", "int one;\n")
            write(source, "build/log", "x")
            write(source, "build-old/log", "x")
            write(source, ".git/HEAD", "x")
            write(source, "test/unit/test_a/unity_runner.c", "x")
            write(target, "src/gone.c", "x")
            write(target, "build/all/kept", "x")
            write(target, "test/unit/test_a/unity_runner.c", "of the build")
            hb.mirror(source, target)
            self.assertEqual(read(target, "src/one.c"), "int one;\n")
            self.assertFalse(os.path.exists(os.path.join(target, "src", "gone.c")))
            self.assertFalse(os.path.exists(os.path.join(target, "build", "log")))
            self.assertFalse(os.path.exists(os.path.join(target, "build-old")))
            self.assertFalse(os.path.exists(os.path.join(target, ".git")))
            self.assertEqual(read(target, "build/all/kept"), "x")
            self.assertEqual(read(target, "test/unit/test_a/unity_runner.c"), "of the build")

    def test_a_file_that_did_not_change_keeps_its_time_and_a_changed_one_does_not(self):
        with tempfile.TemporaryDirectory() as work:
            source, target = os.path.join(work, "a"), os.path.join(work, "b")
            write(source, "same.c", "same")
            write(source, "other.c", "old!")
            hb.mirror(source, target)
            for name in ("same.c", "other.c"):
                os.utime(os.path.join(target, name), (1000, 1000))
            write(source, "other.c", "new!")
            os.utime(os.path.join(source, "other.c"), (500, 500))
            hb.mirror(source, target)
            self.assertEqual(os.stat(os.path.join(target, "same.c")).st_mtime, 1000)
            self.assertGreater(os.stat(os.path.join(target, "other.c")).st_mtime, 1000)
            self.assertEqual(read(target, "other.c"), "new!")

    def test_a_runner_that_the_build_changed_goes_back(self):
        with tempfile.TemporaryDirectory() as work:
            source, target = os.path.join(work, "a"), os.path.join(work, "b")
            write(source, "test/unit/test_a/unity_runner.c", "old")
            write(source, "test/unit/test_b/unity_runner.c", "same")
            write(target, "test/unit/test_a/unity_runner.c", "new")
            write(target, "test/unit/test_b/unity_runner.c", "same")
            self.assertEqual(hb.runners_back(target, source), ["test/unit/test_a/unity_runner.c"])
            self.assertEqual(read(source, "test/unit/test_a/unity_runner.c"), "new")

    def test_a_runner_goes_with_its_suite(self):
        with tempfile.TemporaryDirectory() as work:
            source, target = os.path.join(work, "a"), os.path.join(work, "b")
            write(source, "test/unit/test_a/test_a.c", "x")
            for suite in ("test_a", "test_gone"):
                write(target, "test/unit/%s/unity_runner.c" % suite, "of the build")
            os.makedirs(os.path.join(source, "test/unit/test_gone"))  # git leaves no empty folder, but a copy can
            hb.mirror(source, target)
            self.assertTrue(os.path.exists(os.path.join(target, "test/unit/test_a/unity_runner.c")))
            self.assertFalse(os.path.exists(os.path.join(target, "test/unit/test_gone/unity_runner.c")))
            self.assertEqual(hb.runners_back(target, source), ["test/unit/test_a/unity_runner.c"])

    def test_a_copy_into_its_own_source_is_refused(self):
        with tempfile.TemporaryDirectory() as work:
            write(work, "src/one.c", "x")
            with self.assertRaises(hb.Refused):
                hb.mirror(work, os.path.join(work, "src", "copy"))
            hb.mirror(work, os.path.join(work, "build", "copy"))


class Results(unittest.TestCase):
    def one(self, codes):
        """The result of a set whose programs end with @p codes, and the commands that ran."""
        done = [mock.Mock(returncode=code) for code in codes]
        with tempfile.TemporaryDirectory() as work, mock.patch("subprocess.run", side_effect=done) as run:
            return hb.build_one("all", ["A=ON"], work, 2, []), [one.args[0] for one in run.call_args_list]

    def test_a_set_passes_where_each_step_passes(self):
        result, commands = self.one([0, 0, 0])
        self.assertTrue(result.passed)
        self.assertEqual([one[0] for one in commands], ["cmake", "cmake", "ctest"])
        self.assertIn("-DA=ON", commands[0])

    def test_a_set_with_no_test_step_runs_no_suite(self):
        done = [mock.Mock(returncode=0)] * 2
        with tempfile.TemporaryDirectory() as work, mock.patch("subprocess.run", side_effect=done) as run:
            self.assertTrue(hb.build_one("mutate", [], work, 2, None).passed)
        self.assertEqual([one.args[0][0] for one in run.call_args_list], ["cmake", "cmake"])

    def test_a_step_that_fails_ends_the_set_and_has_its_name(self):
        for codes, step in (([1], "configure"), ([0, 1], "build"), ([0, 0, 8], "test")):
            result, commands = self.one(codes)
            self.assertFalse(result.passed)
            self.assertEqual(result.step, step)
            self.assertEqual(len(commands), len(codes))

    def test_a_suite_that_is_named_is_the_one_that_is_built_and_run(self):
        done = [mock.Mock(returncode=0)] * 3
        with tempfile.TemporaryDirectory() as work, mock.patch("subprocess.run", side_effect=done) as run:
            hb.build_one("all", [], work, 2, ["test_tick"])
        commands = [one.args[0] for one in run.call_args_list]
        self.assertIn("test_tick", commands[1])
        self.assertIn("^(test_tick)$", commands[2])
        self.assertIn("--no-tests=error", commands[2])

    def test_the_lines_of_a_log_that_say_why(self):
        text = "one\na.c:1: error: bad\ntwo\ntest.c:9:test_x:FAIL: no\n99% tests passed, 1 tests failed out of 9\n"
        self.assertEqual(hb.reasons(text), ["a.c:1: error: bad", "test.c:9:test_x:FAIL: no",
                                            "99% tests passed, 1 tests failed out of 9"])


class Coverage(unittest.TestCase):
    REPORT = """<coverage version="1"><file path="src/a.c">
<lineToCover lineNumber="1" covered="true"/>
<lineToCover lineNumber="2" covered="false"/>
<lineToCover lineNumber="3" covered="true" branchesToCover="4" coveredBranches="3"/>
<lineToCover lineNumber="4" covered="true" branchesToCover="2" coveredBranches="2"/>
</file></coverage>"""

    def test_a_line_and_a_branch_that_no_case_takes_are_named(self):
        with tempfile.TemporaryDirectory() as work:
            write(work, "src/a.c", "l1\nl2\nl3\nl4\n")
            write(work, "coverage.xml", self.REPORT)
            self.assertEqual(hb.uncovered(os.path.join(work, "coverage.xml"), work),
                             ["src/a.c:2 line | l2", "src/a.c:3 3/4 | l3"])


class Fuzz(unittest.TestCase):
    def test_the_mutated_inputs_are_the_same_in_each_run_and_hold_each_group(self):
        with tempfile.TemporaryDirectory() as work:
            kept = []
            for name in ("one", "two"):
                self.assertEqual(mutate.write(os.path.join(work, name), 100), 200)
                kept.append({one: read_bytes(work, name, one) for one in os.listdir(os.path.join(work, name))})
            self.assertEqual(kept[0], kept[1])
            self.assertEqual({one[0] for one in kept[0]}, {"t", "u", "i", "l"})
            self.assertGreater(len(set(kept[0].values())), 190)
            self.assertEqual(mutate.write(os.path.join(work, "few"), 1, 40), 40)
            self.assertEqual(mutate.write(os.path.join(work, "other"), 1, 40, 1), 40)
            texts = []
            for name in ("few", "other"):
                with open(os.path.join(work, name, "t00000.bin"), "rb") as handle:
                    texts.append(handle.read())
            self.assertNotEqual(texts[0], texts[1])

    def test_the_cxx_library_that_clang_does_not_find_comes_from_the_other_compiler(self):
        name, path = "libstdc++.so", "/usr/lib/gcc/x/13/libstdc++.so"
        for clang, other, wanted in ((path, None, []), (name, path, ["CMAKE_EXE_LINKER_FLAGS=-L/usr/lib/gcc/x/13"]), (name, name, [])):
            done = [mock.Mock(stdout=one + "\n") for one in (clang, other) if one]
            with mock.patch("subprocess.run", side_effect=done), mock.patch("shutil.which", return_value="g++"):
                self.assertEqual(hb.cxx_library(), wanted)

    def ran(self, codes):
        """The exit code of the command whose programs end with @p codes, and the programs."""
        done = [mock.Mock(returncode=code) for code in codes]
        with tempfile.TemporaryDirectory() as work, mock.patch("subprocess.run", side_effect=done) as run, \
                mock.patch.object(hb, "copied", return_value=work), mock.patch.object(hb, "libraries", return_value=[]), \
                mock.patch.object(hb, "cxx_library", return_value=[]), \
                mock.patch.object(hb, "report", side_effect=lambda one: one.passed):
            status = hb.cmd_fuzz(mock.Mock(seconds=7))
            return status, [one.args[0] for one in run.call_args_list]

    def test_the_fuzz_run_replays_each_input_before_it_searches(self):
        status, commands = self.ran([0] * 9)
        self.assertEqual(status, 0)
        for at, name in ((5, "fuzz_dispatch"), (6, "fuzz_message")):
            self.assertIn("-runs=0", commands[at])
            self.assertIn("-max_total_time=7", commands[at + 2])
            self.assertEqual([os.path.basename(commands[one][0]) for one in (at, at + 2)], [name] * 2)

    def test_an_input_that_breaks_a_rule_ends_the_run_and_fails_it(self):
        for good in (5, 6, 7, 8):
            status, commands = self.ran([0] * good + [77])
            self.assertEqual((status, len(commands)), (1, good + 1))


class Sonar(unittest.TestCase):
    def test_a_root_in_the_tree_is_refused_outside_the_build_folder(self):
        # In Linux, a name with the letter of a drive is a folder of the current one.
        drive = [] if os.name == "nt" else ["C:/Program Files/Git/home/me/harness"]
        for name in ["harness", "."] + drive:
            with self.assertRaises(hb.Refused):
                hb.root_of(os.path.join(ROOT, name))
        for name in (os.path.join(ROOT, "build", "harness"), os.path.join(tempfile.gettempdir(), "harness")):
            self.assertEqual(hb.root_of(name), name)

    def test_a_tracked_name_with_a_letter_of_a_drive_or_a_space_is_found(self):
        good = ["src/a_b.c", "docs/learn/RFC/rfc1.txt", ".github/workflows/ci.yml", "a+b-c.md"]
        bad = ["C\uf03a/Program Files/x.c", "a b.c", "C:/x.c"]
        self.assertEqual(guards.strange_names(good + bad), bad)

    def test_the_rows_of_each_page_are_read(self):
        answers = [{"issues": [1] * 500, "paging": {"total": 501}}, {"issues": [2], "paging": {"total": 501}}]
        with mock.patch.object(sonar, "get", side_effect=answers) as get:
            self.assertEqual(len(list(sonar.pages("issues/search", "issues"))), 501)
        self.assertEqual([one.kwargs["p"] for one in get.call_args_list], [1, 2])

    def state(self, gate, issues):
        answers = {"qualitygates/project_status": {"projectStatus": {"status": gate}},
                   "measures/component": {"component": {"measures": []}},
                   "issues/search": {"issues": issues, "paging": {"total": len(issues)}},
                   "hotspots/search": {"hotspots": [], "paging": {"total": 0}}}
        with mock.patch.object(sonar, "get", side_effect=lambda path, **_: answers[path]):
            return sonar.state("key")

    def test_an_open_issue_or_a_bad_gate_is_not_clean(self):
        issue = {"rule": "c:S1", "component": "key:src/a.c", "line": 3, "message": "bad"}
        self.assertTrue(self.state("OK", [])[1])
        self.assertFalse(self.state("ERROR", [])[1])
        lines, clean = self.state("OK", [issue])
        self.assertFalse(clean)
        self.assertIn("  c:S1 src/a.c:3 bad", lines)

    def test_the_project_is_the_one_of_the_scan(self):
        self.assertRegex(sonar.project(), r"^\w+$")


class Layout(unittest.TestCase):
    def test_a_hunk_of_layout_alone_goes_back_and_a_change_stays(self):
        old = "int a;   // x\nkeep\nint b;\n"
        new = "int a; // x\nkeep\nint c;\n"
        self.assertEqual(hb.without_layout(old, new), "int a;   // x\nkeep\nint c;\n")



class Options(unittest.TestCase):
    LISTS = ('option(IDEMIP_ENABLE_SHA3 "FIPS 202" ${IDEMIP_CRYPTO_ALL})\nadd_child_option(IDEMIP_ENABLE_LMS "RFC 8554" ${IDEMIP_CRYPTO_ALL}\n'
             'option(IDEMIP_ENABLE_TIME_DETERMINISM "Enable time determinism" OFF)\n')

    def test_an_option_that_cmake_forgot(self):
        cache = "IDEMIP_ENABLE_SHA3:BOOL=OFF\nIDEMIP_ENABLE_LMS:BOOL=ON\nIDEMIP_ENABLE_TIME_DETERMINISM:BOOL=OFF\n"
        every = ["IDEMIP_CRYPTO_ALL=ON"]
        self.assertEqual(hb.lost(cache, every, self.LISTS), ["IDEMIP_ENABLE_SHA3"])
        self.assertEqual(hb.lost(cache, every + ["IDEMIP_ENABLE_SHA3=OFF"], self.LISTS), [])
        self.assertEqual(hb.lost(cache, [], self.LISTS), [])
        self.assertEqual(hb.lost(cache.replace("OFF", "ON"), every, self.LISTS), [])

    def test_a_tree_that_lost_an_option_begins_again(self):
        with tempfile.TemporaryDirectory() as tree:
            os.makedirs(os.path.join(tree, "build", "all"))
            with open(os.path.join(tree, "CMakeLists.txt"), "w", encoding="utf-8") as handle:
                handle.write(self.LISTS)
            # The first run finds the folder with an old file in it, and says that an option is off.
            code = ("import os; new = not os.path.isdir('build/all'); os.makedirs('build/all', exist_ok=True); "
                    "open('build/all/CMakeCache.txt', 'w').write('IDEMIP_ENABLE_SHA3:BOOL=%s\\n' % ('ON' if new else 'OFF'))")
            log = os.path.join(tree, "build", "log")
            self.assertEqual(hb.configured([sys.executable, "-c", code], ["IDEMIP_CRYPTO_ALL=ON"], tree, "build/all", log), 0)
            self.assertIn("=ON", hb.text_of(os.path.join(tree, "build", "all", "CMakeCache.txt")))

    def test_the_compiler_has_its_path(self):
        whole = hb.whole_names(["CMAKE_C_COMPILER=" + os.path.basename(sys.executable), "CMAKE_C_COMPILER=no-such-compiler", "A=B"])
        self.assertEqual(whole[1:], ["CMAKE_C_COMPILER=no-such-compiler", "A=B"])


if __name__ == "__main__":
    unittest.main()
