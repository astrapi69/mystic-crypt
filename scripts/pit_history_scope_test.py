#!/usr/bin/env python3
"""Tests for pit_history_scope.py against throwaway git repositories.

Each case builds a base commit and a head commit the way a pull request's merge ref has them (the
base branch as the first parent, the merged state as the commit), and runs the script the way the
workflow runs it: in the repository, with the two commits as arguments and GITHUB_OUTPUT naming a
file. PIT's history misses a change to a file under src/test that is no test class (a helper, a base
class, test data), so such a change asks for a full run; any other change keeps the history.

Run: python3 scripts/pit_history_scope_test.py
"""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "pit_history_scope.py"

TEST_CLASS = """package p;

import org.junit.jupiter.api.Test;

class AmountTest {
    @Test
    void adds() {
    }
}
"""
PARAMETERIZED_TEST_CLASS = """package p;

class AmountCasesTest {
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(ints = { 1 })
    void adds(int value) {
    }
}
"""
HELPER = """package p;

/** Builds amounts for the tests. */
final class Amounts {
    static int one() {
        return 1;
    }
}
"""
HELPER_MENTIONING_TEST = """package p;

/**
 * Builds amounts for the tests; every method annotated
 * @Test in AmountTest uses it.
 */
final class Amounts {
}
"""
BASE_CLASS = """package p;

abstract class AbstractAmountTest {
    protected int one() {
        return 1;
    }
}
"""
MAIN_CLASS = """package p;

public final class Amount {
}
"""

BASE_FILES = {
    "src/main/java/p/Amount.java": MAIN_CLASS,
    "src/test/java/p/AmountTest.java": TEST_CLASS,
    "src/test/java/p/AmountCasesTest.java": PARAMETERIZED_TEST_CLASS,
    "src/test/java/p/Amounts.java": HELPER,
    "src/test/java/p/AbstractAmountTest.java": BASE_CLASS,
    "src/test/resources/amounts.txt": "1\n",
    "docs/src/test/notes.md": "not a test source\n",
}

CHANGED = "\n// changed\n"

# case: (files written in the head, files deleted in the head, renames in the head, history, named files)
CASES = {
    "nothing changed": ({}, [], [], "read", []),
    "only main code changed": (
        {"src/main/java/p/Amount.java": MAIN_CLASS + CHANGED}, [], [], "read", []),
    "a test class changed": (
        {"src/test/java/p/AmountTest.java": TEST_CLASS + CHANGED}, [], [], "read", []),
    "a parameterized test class with qualified annotations changed": (
        {"src/test/java/p/AmountCasesTest.java": PARAMETERIZED_TEST_CLASS + CHANGED}, [], [], "read", []),
    "a test class deleted": ({}, ["src/test/java/p/AmountTest.java"], [], "read", []),
    "a path that only contains src/test": (
        {"docs/src/test/notes.md": "changed\n"}, [], [], "read", []),
    "a helper changed": (
        {"src/test/java/p/Amounts.java": HELPER + CHANGED}, [], [], "none", ["src/test/java/p/Amounts.java"]),
    "a helper whose Javadoc mentions @Test changed": (
        {"src/test/java/p/Amounts.java": HELPER_MENTIONING_TEST}, [], [], "none",
        ["src/test/java/p/Amounts.java"]),
    "a base class without tests changed": (
        {"src/test/java/p/AbstractAmountTest.java": BASE_CLASS + CHANGED}, [], [], "none",
        ["src/test/java/p/AbstractAmountTest.java"]),
    "a resource changed": (
        {"src/test/resources/amounts.txt": "2\n"}, [], [], "none", ["src/test/resources/amounts.txt"]),
    "a helper deleted": ({}, ["src/test/java/p/Amounts.java"], [], "none", ["src/test/java/p/Amounts.java"]),
    "a helper added": (
        {"src/test/java/p/MoreAmounts.java": HELPER.replace("Amounts", "MoreAmounts")}, [], [], "none",
        ["src/test/java/p/MoreAmounts.java"]),
    "a helper renamed": (
        {}, [], [("src/test/java/p/Amounts.java", "src/test/java/p/AmountFixtures.java")], "none",
        ["src/test/java/p/AmountFixtures.java", "src/test/java/p/Amounts.java"]),
    "a test class and a helper changed": (
        {"src/test/java/p/AmountTest.java": TEST_CLASS + CHANGED,
         "src/test/java/p/Amounts.java": HELPER + CHANGED}, [], [], "none", ["src/test/java/p/Amounts.java"]),
}


def git(repository, *arguments):
    environment = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org",
                       GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org")
    return subprocess.run(["git", "-C", str(repository), *arguments], check=True, capture_output=True,
                          text=True, env=environment).stdout.strip()


def write(repository, files):
    for path, content in files.items():
        target = repository / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def repository_with(folder, written, deleted, renamed):
    """A repository whose base commit holds BASE_FILES and whose head commit holds the change"""
    repository = Path(folder)
    # git -C needs the directory to exist; git init would create it, but -C is resolved first
    repository.mkdir(parents=True)
    git(repository, "init", "-q")
    write(repository, BASE_FILES)
    git(repository, "add", "-A")
    git(repository, "commit", "-q", "-m", "base")
    write(repository, written)
    for path in deleted:
        git(repository, "rm", "-q", path)
    for old, new in renamed:
        git(repository, "mv", old, new)
    git(repository, "add", "-A")
    git(repository, "commit", "-q", "--allow-empty", "-m", "head")
    return repository, git(repository, "rev-parse", "HEAD~1"), git(repository, "rev-parse", "HEAD")


def scope(repository, base, head, output):
    return subprocess.run([sys.executable, "-I", str(SCRIPT), base, head], cwd=repository,
                          capture_output=True, text=True, env=dict(os.environ, GITHUB_OUTPUT=str(output)))


class PitHistoryScope(unittest.TestCase):

    def test_cases(self):
        for case, (written, deleted, renamed, history, named) in CASES.items():
            with self.subTest(case), tempfile.TemporaryDirectory() as folder:
                repository, base, head = repository_with(Path(folder, "repository"), written, deleted, renamed)
                output = Path(folder, "github-output")
                result = scope(repository, base, head, output)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual(f"history={history}\n", output.read_text(encoding="utf-8"), case)
                for path in named:
                    self.assertIn(path, result.stdout, case)
                if history == "read":
                    self.assertIn("PIT history: read", result.stdout, case)
                else:
                    self.assertIn("PIT history: none, a full run", result.stdout, case)

    def test_without_github_output_it_prints_the_decision(self):
        with tempfile.TemporaryDirectory() as folder:
            repository, base, head = repository_with(
                Path(folder, "repository"), {"src/test/java/p/Amounts.java": HELPER + CHANGED}, [], [])
            environment = {key: value for key, value in os.environ.items() if key != "GITHUB_OUTPUT"}
            result = subprocess.run([sys.executable, "-I", str(SCRIPT), base, head], cwd=repository,
                                    capture_output=True, text=True, env=environment)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn("PIT history: none, a full run", result.stdout)

    def test_an_unknown_commit_fails_instead_of_keeping_the_history(self):
        with tempfile.TemporaryDirectory() as folder:
            repository, base, _ = repository_with(Path(folder, "repository"), {}, [], [])
            output = Path(folder, "github-output")
            result = scope(repository, base, "0" * 40, output)
            self.assertNotEqual(0, result.returncode)
            self.assertFalse(output.exists() and "history=read" in output.read_text(encoding="utf-8"))

    def test_wrong_arguments_fail(self):
        result = subprocess.run([sys.executable, "-I", str(SCRIPT), "only-one"], capture_output=True, text=True)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("usage", result.stderr)


if __name__ == "__main__":
    unittest.main()
