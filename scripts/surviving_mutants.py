#!/usr/bin/env python3
"""Prints the mutants of a PIT report that no test noticed, and how many of the others timed out.

PIT's own output counts the mutants and names none. Which ones survived stands only in the report,
an archive of the run that has to be downloaded and is gone after 14 days; the log is what
docs/COVERAGE_EXCEPTIONS.md is compared with.

Usage: surviving_mutants.py <mutations.xml>
Exit code 1 without a report, for one that cannot be read and for one that names no mutant.
"""

import sys
import xml.etree.ElementTree as ElementTree
from collections import Counter

PACKAGE = "io.github.astrapi69.mystic.crypt."


def place_of(mutant):
    """The class without the library's package, the method and the line."""
    mutated_class = mutant.findtext("mutatedClass").removeprefix(PACKAGE)
    return mutated_class, mutant.findtext("mutatedMethod"), int(mutant.findtext("lineNumber"))


def counted(names):
    """The names with how often each occurs, the most frequent first."""
    return ", ".join(f"{count} {name}" for name, count in Counter(names).most_common())


def lines_of(mutants):
    missed = [mutant for mutant in mutants if mutant.get("detected") != "true"]
    detected = len(mutants) - len(missed)
    timed_out = [mutant for mutant in mutants if mutant.get("status") == "TIMED_OUT"]
    statuses = counted(mutant.get("status") for mutant in missed)
    packages = counted(place_of(mutant)[0].rpartition(".")[0] for mutant in timed_out)
    yield f"{len(missed)} of {len(mutants)} mutants not detected" + (f": {statuses}" if missed else "")
    for mutant in sorted(missed, key=place_of):
        mutated_class, method, line = place_of(mutant)
        mutator = mutant.findtext("mutator").rpartition(".")[2]
        yield (
            f"{mutant.get('status')} {mutated_class}.{method}:{line} {mutator},"
            f" {mutant.findtext('description')}"
        )
    yield f"{len(timed_out)} of {detected} detected mutants timed out" + (
        f": {packages}" if timed_out else ""
    )


def main(arguments):
    if len(arguments) != 1:
        sys.exit("usage: surviving_mutants.py <mutations.xml>")
    report = arguments[0]
    try:
        mutants = ElementTree.parse(report).getroot().findall("mutation")
    except (OSError, ElementTree.ParseError) as unreadable:
        sys.exit(f"{report} cannot be read: {unreadable}")
    if not mutants:
        sys.exit(f"{report} names no mutant")
    print("\n".join(lines_of(mutants)))


if __name__ == "__main__":
    main(sys.argv[1:])
