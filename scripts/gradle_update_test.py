#!/usr/bin/env python3
"""Tests for gradle-update.sh against a throwaway git repository whose gradlew is a stub.

The stub records the arguments of every call and writes the wrapper jar and gradle-wrapper.properties
the way the wrapper task does, so no Gradle runs and nothing is downloaded. The version service is a
file the test writes; the script is given its file:// address through GRADLE_VERSION_SERVICE. The
answer has the fields https://services.gradle.org/versions/current had on 2026-12-01.

Run: python3 scripts/gradle_update_test.py
"""

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "gradle-update.sh"

VERSION = "9.9.9"
DISTRIBUTION_CHECKSUM = "4f2135b741f272acc88c168a52202a0a63fceee0cd61ee753da79694cd2b1e4b"
NEW_JAR = "the wrapper jar of the new Gradle"
NEW_JAR_CHECKSUM = hashlib.sha256(NEW_JAR.encode()).hexdigest()
OLD_JAR = "the wrapper jar of the old Gradle"
OLD_PROPERTIES = (
    "distributionBase=GRADLE_USER_HOME\n"
    "distributionUrl=https\\://services.gradle.org/distributions/gradle-1.0-bin.zip\n"
)

# What the wrapper task does, as far as the script looks at it: it writes the wrapper jar and a
# gradle-wrapper.properties that names the version and the checksum it was given. The STUB_ variables
# make it leave one of them out, or fail in a given run.
STUB_GRADLEW = r"""#!/bin/sh
{
  printf 'CALL\n'
  for argument in "$@"; do printf 'ARG=%s\n' "$argument"; done
} >> "$STUB_LOG"
run=$(grep -c '^CALL$' "$STUB_LOG")
if [ "${STUB_FAILS_IN_RUN:-0}" = "$run" ]; then exit 1; fi
version=
sum=
while [ $# -gt 0 ]; do
  case "$1" in
    --gradle-version) version=$2; shift ;;
    --gradle-distribution-sha256-sum) sum=$2; shift ;;
  esac
  shift
done
mkdir -p gradle/wrapper
if [ "${STUB_WRITES_NO_JAR:-no}" != yes ]; then
  printf '%s' "$STUB_JAR" > gradle/wrapper/gradle-wrapper.jar
fi
if [ "${STUB_KEEPS_THE_OLD_URL:-no}" = yes ]; then version=1.0; fi
{
  printf 'distributionBase=GRADLE_USER_HOME\n'
  printf 'distributionUrl=https\\://services.gradle.org/distributions/gradle-%s-bin.zip\n' "$version"
  if [ "${STUB_WRITES_NO_SUM:-no}" != yes ]; then printf 'distributionSha256Sum=%s\n' "$sum"; fi
} > gradle/wrapper/gradle-wrapper.properties
"""


def git(repo, *arguments):
    subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@example.org", "-C", str(repo),
                    *arguments], check=True, capture_output=True)


def current_release(**changes):
    """The answer of the version service for a final release, with the given fields changed"""
    answer = {
        "version": VERSION,
        "buildTime": "20261127140414+0000",
        "current": True,
        "snapshot": False,
        "nightly": False,
        "releaseNightly": False,
        "activeRc": False,
        "rcFor": "",
        "milestoneFor": "",
        "broken": False,
        "downloadUrl": f"https://services.gradle.org/distributions/gradle-{VERSION}-bin.zip",
        "checksumUrl": f"https://services.gradle.org/distributions/gradle-{VERSION}-bin.zip.sha256",
        "checksum": DISTRIBUTION_CHECKSUM,
        "wrapperChecksumUrl": f"https://services.gradle.org/distributions/gradle-{VERSION}-wrapper.jar.sha256",
        "wrapperChecksum": NEW_JAR_CHECKSUM,
        "released": True,
        "releasedOrActiveRc": True,
        "final": True,
    }
    answer.update(changes)
    return answer


class GradleUpdateTest(unittest.TestCase):

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="gradle-update-test."))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.repo = self.root / "repo"
        self.wrapper = self.repo / "gradle" / "wrapper"
        self.wrapper.mkdir(parents=True)
        self.jar = self.wrapper / "gradle-wrapper.jar"
        self.jar.write_text(OLD_JAR)
        self.properties = self.wrapper / "gradle-wrapper.properties"
        self.properties.write_text(OLD_PROPERTIES)
        (self.repo / "src" / "main").mkdir(parents=True)
        (self.repo / "src" / "main" / "kept").write_text("")
        self.gradlew = self.repo / "gradlew"
        self.gradlew.write_text(STUB_GRADLEW)
        self.gradlew.chmod(0o755)
        git(self.root, "init", "-q", str(self.repo))
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-q", "-m", "stub")
        self.stub_log = self.root / "stub.log"
        self.service = self.root / "current.json"
        self.service.write_text(json.dumps(current_release()))

    def run_script(self, extra_env=None, cwd=None):
        env = dict(os.environ, STUB_LOG=str(self.stub_log), STUB_JAR=NEW_JAR,
                   GRADLE_VERSION_SERVICE=self.service.as_uri())
        for name in ("STUB_FAILS_IN_RUN", "STUB_WRITES_NO_JAR", "STUB_WRITES_NO_SUM", "STUB_KEEPS_THE_OLD_URL"):
            env.pop(name, None)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(["bash", str(SCRIPT)], cwd=str(cwd or self.repo), env=env, capture_output=True,
                              text=True, timeout=60)

    def calls(self):
        """The arguments of every call of the stub, in order"""
        if not self.stub_log.exists():
            return []
        calls = []
        for line in self.stub_log.read_text().splitlines():
            if line == "CALL":
                calls.append([])
            elif line.startswith("ARG="):
                calls[-1].append(line[len("ARG="):])
        return calls

    def assert_refused_before_any_run(self, result, message):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(message, result.stderr)
        self.assertEqual(self.calls(), [], "gradlew must not run")
        self.assertEqual(self.jar.read_text(), OLD_JAR, "the wrapper jar must stay as it was")
        self.assertEqual(self.properties.read_text(), OLD_PROPERTIES, "the properties must stay as they were")

    def test_a_final_release_runs_the_wrapper_task_twice_with_the_published_checksum(self):
        result = self.run_script()

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        expected = ["wrapper", "--gradle-version", VERSION, "--distribution-type", "bin",
                    "--gradle-distribution-sha256-sum", DISTRIBUTION_CHECKSUM]
        self.assertEqual(self.calls(), [expected, expected])
        self.assertEqual(self.jar.read_text(), NEW_JAR)
        self.assertIn(f"distributionSha256Sum={DISTRIBUTION_CHECKSUM}\n", self.properties.read_text())
        self.assertIn(f"Gradle {VERSION}", result.stdout)
        self.assertIn(NEW_JAR_CHECKSUM, result.stdout)

    def test_it_works_on_the_repository_of_the_working_directory_from_any_directory_in_it(self):
        result = self.run_script(cwd=self.repo / "src" / "main")

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(self.calls()), 2)
        self.assertEqual(self.jar.read_text(), NEW_JAR, "the wrapper of the repository the call came from")

    def test_outside_a_git_repository_it_refuses(self):
        outside = self.root / "outside"
        outside.mkdir()

        result = self.run_script(cwd=outside, extra_env={"GIT_CEILING_DIRECTORIES": str(self.root)})

        self.assert_refused_before_any_run(result, "not inside a git repository")

    def test_a_repository_without_an_executable_gradlew_is_refused(self):
        self.gradlew.chmod(0o644)

        result = self.run_script()

        self.assert_refused_before_any_run(result, "no executable gradlew")

    def test_a_service_that_does_not_answer_is_refused(self):
        self.service.unlink()

        result = self.run_script()

        self.assert_refused_before_any_run(result, "did not answer")

    def test_an_answer_that_is_no_json_is_refused(self):
        self.service.write_text("<html>maintenance</html>")

        result = self.run_script()

        self.assert_refused_before_any_run(result, "is no JSON")

    def test_what_is_no_final_release_is_refused(self):
        not_final = {
            "a snapshot": {"snapshot": True},
            "a nightly": {"nightly": True},
            "a release nightly": {"releaseNightly": True},
            "an active release candidate": {"activeRc": True},
            "a broken release": {"broken": True},
            "not marked final": {"final": False},
            "final missing": {"final": None},
            "not released": {"released": False},
        }
        for name, change in not_final.items():
            with self.subTest(name):
                self.service.write_text(json.dumps(current_release(**change)))

                result = self.run_script()

                self.assert_refused_before_any_run(result, f"Gradle {VERSION} is no final release")

    def test_a_version_that_is_no_release_number_is_refused(self):
        for version in ("9.10.0-rc-1", "9.9.9-20261127140414+0000", "", "9", "9.9.9 --offline", "../9.9.9"):
            with self.subTest(version):
                self.service.write_text(json.dumps(current_release(version=version)))

                result = self.run_script()

                self.assert_refused_before_any_run(result, "is no release version")

    def test_a_checksum_that_is_not_64_hex_digits_is_refused(self):
        not_a_checksum = ("", "4f2135", DISTRIBUTION_CHECKSUM.upper(), DISTRIBUTION_CHECKSUM + "0",
                          "g" * 64, DISTRIBUTION_CHECKSUM[:-1] + " ")
        for field, message in (("checksum", "the checksum of the distribution"),
                               ("wrapperChecksum", "the checksum of the wrapper jar")):
            for value in not_a_checksum:
                with self.subTest(field=field, value=value):
                    self.service.write_text(json.dumps(current_release(**{field: value})))

                    result = self.run_script()

                    self.assert_refused_before_any_run(result, message)

    def test_a_failing_wrapper_task_stops_the_script_and_names_the_run(self):
        for run, calls in ((1, 1), (2, 2)):
            with self.subTest(run=run):
                self.stub_log.unlink(missing_ok=True)

                result = self.run_script({"STUB_FAILS_IN_RUN": str(run)})

                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(f"run {run} of the wrapper task failed", result.stderr)
                self.assertEqual(len(self.calls()), calls, "no run after the failed one")

    def test_a_wrapper_jar_that_is_not_the_published_one_fails(self):
        result = self.run_script({"STUB_JAR": "another wrapper jar"})

        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        written = hashlib.sha256(b"another wrapper jar").hexdigest()
        self.assertIn(f"has sha256 {written}, Gradle publishes {NEW_JAR_CHECKSUM}", result.stderr)

    def test_a_missing_wrapper_jar_fails(self):
        self.jar.unlink()

        result = self.run_script({"STUB_WRITES_NO_JAR": "yes"})

        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("gradle-wrapper.jar is missing", result.stderr)

    def test_properties_without_the_checksum_of_the_distribution_fail(self):
        result = self.run_script({"STUB_WRITES_NO_SUM": "yes"})

        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"does not carry distributionSha256Sum={DISTRIBUTION_CHECKSUM}", result.stderr)

    def test_properties_that_still_name_another_gradle_fail(self):
        result = self.run_script({"STUB_KEEPS_THE_OLD_URL": "yes"})

        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"does not name gradle-{VERSION}-bin.zip", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
