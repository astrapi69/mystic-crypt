#!/usr/bin/env python3
"""Decides whether a pull request's PIT run may take the history of the last full run on develop.

PIT's history (gradle/mutation-testing.gradle) reuses a mutant's result when the mutated class and
the test classes that cover it are unchanged. It does not see a change to a file under src/test that
is no test class: a helper the tests call, a base class without tests of its own, test data or a
resource. Measured in astrapi69/mutantenjagd and astrapi69/silly-collection (PIT 1.30.1 and 1.30.2):
a helper that no longer compares left 17 mutants KILLED with the history that a full run reports as
SURVIVED. So a pull request that changes such a file runs PIT in full; every other one reads the
history (the maintainer's decision of 2026-12-07).

A file under src/test is a test class when it is a .java file with a test annotation of JUnit 5
(@Test, @ParameterizedTest, @RepeatedTest, @TestFactory, @TestTemplate, also written with its
package) at the start of a line, in the head commit, or for a deleted file in the base commit.

Usage: python3 scripts/pit_history_scope.py <base commit> <head commit>

The workflow passes the merge ref's first parent (the base branch) and the merge ref itself. The
decision goes to standard output and, when GITHUB_OUTPUT names a file, as history=read or
history=none into it. A commit git cannot read stops the script with a failure, so the step fails
instead of keeping the history.
"""

import os
import re
import subprocess
import sys

TEST_SOURCES = "src/test/"
TEST_ANNOTATION = re.compile(
    r"^\s*@(?:[\w.]+\.)?(?:Test|ParameterizedTest|RepeatedTest|TestFactory|TestTemplate)\b", re.MULTILINE)
USAGE = "usage: pit_history_scope.py <base commit> <head commit>"


def git(*arguments):
    return subprocess.run(["git", *arguments], check=True, capture_output=True, text=True).stdout


def changed_files(base, head):
    """The paths the head changes against the base; a rename counts as a deletion and an addition"""
    return [path for path in git("diff", "--name-only", "--no-renames", base, head).splitlines() if path]


def content(commit, path):
    """The file's text in the commit, or None when the commit does not hold it"""
    result = subprocess.run(["git", "show", f"{commit}:{path}"], capture_output=True, text=True)
    return result.stdout if result.returncode == 0 else None


def is_test_class(base, head, path):
    if not path.endswith(".java"):
        return False
    text = content(head, path)
    if text is None:
        text = content(base, path) or ""
    return bool(TEST_ANNOTATION.search(text))


def files_the_history_misses(base, head):
    return [path for path in changed_files(base, head)
            if path.startswith(TEST_SOURCES) and not is_test_class(base, head, path)]


def main(arguments):
    if len(arguments) != 2:
        print(USAGE, file=sys.stderr)
        return 2
    base, head = arguments
    try:
        for commit in (base, head):
            git("rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}")
        missed = files_the_history_misses(base, head)
    except subprocess.CalledProcessError as failure:
        print(f"PIT history: no decision, git failed: {' '.join(failure.cmd)}: {failure.stderr.strip()}",
              file=sys.stderr)
        return 1
    history = "none" if missed else "read"
    if missed:
        print(f"PIT history: none, a full run: {len(missed)} files under {TEST_SOURCES} that are no test classes "
              f"changed: {', '.join(missed)}")
    else:
        print(f"PIT history: read, no file under {TEST_SOURCES} that is no test class changed")
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(f"history={history}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
