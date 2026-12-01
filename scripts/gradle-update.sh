#!/usr/bin/env bash
#
# Raises the Gradle wrapper of this repository to the newest stable Gradle and changes nothing else.
#
# It asks Gradle's version service which release is current, generates the wrapper twice with that
# version and the published SHA-256 of its distribution (the first run rewrites
# gradle-wrapper.properties with the wrapper that is there, the second writes the wrapper jar and the
# start scripts with the new one), and then checks the wrapper jar it wrote against the SHA-256 Gradle
# publishes for it. Editing the distributionUrl by hand leaves the old jar in place; this is the way
# that does not.
#
# Usage: scripts/gradle-update.sh        (make gradle-update)
#
# It refuses, and writes nothing, when the service does not answer, when what it names is no final
# release (a snapshot, a nightly, a release candidate, a broken release) or when a checksum is not 64
# hex digits. It fails after the two runs when the wrapper jar does not match its published checksum,
# or when gradle-wrapper.properties does not name the new version and the checksum of its
# distribution.
#
# GRADLE_VERSION_SERVICE names another address for the version service; the test sets it
# (scripts/gradle_update_test.py).

set -euo pipefail

service="${GRADLE_VERSION_SERVICE:-https://services.gradle.org/versions/current}"

fail() {
  printf 'gradle-update: %s\n' "$1" >&2
  exit 1
}

root="$(git rev-parse --show-toplevel)" || fail "not inside a git repository"
cd "$root"
[ -x ./gradlew ] || fail "no executable gradlew in $root"

answer="$(curl -fsS "$service")" || fail "the version service $service did not answer"

# one value per line: version, checksum, wrapperChecksum, and "final" when the release is one
fields="$(printf '%s' "$answer" | python3 -I -c '
import json, sys
try:
    current = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
final = (current.get("final") is True and current.get("released") is True
         and not any(current.get(flag) for flag in ("snapshot", "nightly", "releaseNightly", "activeRc", "broken")))
print(current.get("version", ""))
print(current.get("checksum", ""))
print(current.get("wrapperChecksum", ""))
print("final" if final else "not final")
')" || fail "the answer of $service is no JSON"

{ read -r version; read -r checksum; read -r wrapper_checksum; read -r kind; } <<EOF
$fields
EOF

[[ "$version" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || fail "'$version' is no release version"
[ "$kind" = "final" ] || fail "Gradle $version is no final release"
[[ "$checksum" =~ ^[0-9a-f]{64}$ ]] || fail "the checksum of the distribution of Gradle $version is not 64 hex digits"
[[ "$wrapper_checksum" =~ ^[0-9a-f]{64}$ ]] || fail "the checksum of the wrapper jar of Gradle $version is not 64 hex digits"

for run in 1 2; do
  ./gradlew wrapper --gradle-version "$version" --distribution-type bin \
    --gradle-distribution-sha256-sum "$checksum" \
    || fail "run $run of the wrapper task failed"
done

jar=gradle/wrapper/gradle-wrapper.jar
[ -f "$jar" ] || fail "$jar is missing after the wrapper task"
written="$(sha256sum "$jar" | cut -d' ' -f1)"
[ "$written" = "$wrapper_checksum" ] \
  || fail "$jar has sha256 $written, Gradle publishes $wrapper_checksum for $version"

properties=gradle/wrapper/gradle-wrapper.properties
[ -f "$properties" ] || fail "$properties is missing after the wrapper task"
grep -qxF "distributionSha256Sum=$checksum" "$properties" \
  || fail "$properties does not carry distributionSha256Sum=$checksum"
grep -qE "^distributionUrl=.*/gradle-${version//./\\.}-bin\.zip\$" "$properties" \
  || fail "$properties does not name gradle-$version-bin.zip"

printf 'gradle-update: Gradle %s, distributionSha256Sum %s, wrapper jar %s as published\n' \
  "$version" "$checksum" "$written"
