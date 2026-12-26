#!/usr/bin/env python3
"""Tests for surviving_mutants.py, each against a report written in PIT's own XML form.

Run: python3 scripts/surviving_mutants_test.py
"""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "surviving_mutants.py"
PACKAGE = "io.github.astrapi69.mystic.crypt"


def mutant(status, detected, mutated_class, line, description="removed call"):
    return (
        f"<mutation detected='{str(detected).lower()}' status='{status}' numberOfTestsRun='1'>"
        f"<sourceFile>{mutated_class}.java</sourceFile>"
        f"<mutatedClass>{PACKAGE}.{mutated_class}</mutatedClass>"
        "<mutatedMethod>wipe</mutatedMethod><methodDescription>()V</methodDescription>"
        f"<lineNumber>{line}</lineNumber>"
        "<mutator>org.pitest.mutationtest.engine.gregor.mutators.VoidMethodCallMutator</mutator>"
        f"<description>{description}</description></mutation>"
    )


class SurvivingMutantsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.report = Path(directory.name) / "mutations.xml"

    def run_on(self, *mutants):
        self.report.write_text(
            "<?xml version='1.0' encoding='UTF-8'?><mutations partial='true'>"
            + "".join(mutants)
            + "</mutations>",
            encoding="utf-8",
        )
        return self.run_script()

    def run_script(self):
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPT), str(self.report)], capture_output=True, text=True
        )

    def test_names_every_mutant_no_test_noticed_and_counts_the_rest(self):
        run = self.run_on(
            mutant("KILLED", True, "sha.Hasher", 10),
            mutant("SURVIVED", False, "pw.PasswordHasher$Kind", 12, "removed call to Arrays::fill"),
            mutant("NO_COVERAGE", False, "cli.MysticCryptCli", 7),
        )
        self.assertEqual(0, run.returncode, run.stderr)
        self.assertEqual(
            [
                "2 of 3 mutants not detected: 1 SURVIVED, 1 NO_COVERAGE",
                "NO_COVERAGE cli.MysticCryptCli.wipe:7 VoidMethodCallMutator, removed call",
                "SURVIVED pw.PasswordHasher$Kind.wipe:12 VoidMethodCallMutator, removed call to Arrays::fill",
                "0 of 1 detected mutants timed out",
            ],
            run.stdout.splitlines(),
        )

    def test_counts_the_detected_mutants_that_timed_out_by_package(self):
        run = self.run_on(
            mutant("TIMED_OUT", True, "gnupg.GnuPgHome", 1),
            mutant("TIMED_OUT", True, "gnupg.OfflineMedium", 2),
            mutant("TIMED_OUT", True, "cli.HashCommand", 3),
            mutant("KILLED", True, "cli.HashCommand", 4),
        )
        self.assertEqual(0, run.returncode, run.stderr)
        self.assertEqual(
            [
                "0 of 4 mutants not detected",
                "3 of 4 detected mutants timed out: 2 gnupg, 1 cli",
            ],
            run.stdout.splitlines(),
        )

    def test_a_report_without_mutants_is_a_failure(self):
        run = self.run_on()
        self.assertEqual(1, run.returncode)
        self.assertEqual("", run.stdout)
        self.assertIn("names no mutant", run.stderr)

    def test_a_missing_report_is_a_failure(self):
        run = self.run_script()
        self.assertEqual(1, run.returncode)
        self.assertEqual("", run.stdout)
        self.assertIn(str(self.report), run.stderr)

    def test_a_report_cut_off_in_the_middle_is_a_failure(self):
        self.report.write_text("<mutations><mutation detected='true'", encoding="utf-8")
        run = self.run_script()
        self.assertEqual(1, run.returncode)
        self.assertEqual("", run.stdout)
        self.assertIn(str(self.report), run.stderr)


if __name__ == "__main__":
    unittest.main()
