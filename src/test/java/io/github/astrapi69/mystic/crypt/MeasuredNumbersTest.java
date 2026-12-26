/*
 * The MIT License
 *
 * Copyright (C) 2015 Asterios Raptis
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
 * LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
 * OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
 * WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package io.github.astrapi69.mystic.crypt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Properties;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Checks that the test, coverage and mutation numbers of this library are not left behind by a
 * release. Their one place is the table in {@code docs/TESTING.md}; the README and
 * {@code docs/COVERAGE_EXCEPTIONS.md} repeat some of them. The numbers themselves come from a run
 * and cannot be checked here, but the version they were measured on can: the table still named 13.9
 * when 13.17 was released.
 */
class MeasuredNumbersTest
{

	private static final Path TESTING = Path.of("docs", "TESTING.md");

	private static final Path COVERAGE_EXCEPTIONS = Path.of("docs", "COVERAGE_EXCEPTIONS.md");

	private static final Path README = Path.of("README.md");

	private static final String SNAPSHOT = "-SNAPSHOT";

	private static final Pattern ROW = Pattern
		.compile("^\\| `mystic-crypt` \\| `(?<commit>[0-9a-f]{8})` \\((?<version>[^)]+)\\), "
			+ "(?<date>\\d{4}-\\d{2}-\\d{2}) \\| (?<tests>\\d+) \\| (?<line>[\\d.]+)% "
			+ "\\| (?<branch>[\\d.]+)% \\| (?<score>[\\d.]+)% \\((?<killed>\\d+) / "
			+ "(?<generated>\\d+)\\) \\|", Pattern.MULTILINE);

	/**
	 * The row of this library in the table
	 *
	 * @param commit
	 *            the commit the numbers were measured on
	 * @param version
	 *            the version that commit has
	 * @param date
	 *            the day of the run
	 * @param tests
	 *            how many tests ran
	 * @param score
	 *            the share of the mutants the tests noticed, in percent
	 * @param killed
	 *            how many mutants the tests noticed
	 * @param generated
	 *            how many mutants there were
	 */
	record Measured(String commit, String version, String date, String tests, String score,
		String killed, String generated) {
	}

	private static Measured measured() throws IOException
	{
		Matcher row = ROW.matcher(Files.readString(TESTING));
		assertTrue(row.find(), TESTING
			+ " has no row for mystic-crypt with the commit, its version "
			+ "and the day, as in: | `mystic-crypt` | `0123abcd` (14.0-SNAPSHOT), 2026-12-26 | ...");
		return new Measured(row.group("commit"), row.group("version"), row.group("date"),
			row.group("tests"), row.group("score"), row.group("killed"), row.group("generated"));
	}

	/**
	 * The versions the numbers may have been measured on: the one the build has, and while that is
	 * a snapshot also the release before it, since a new cycle starts with the release's numbers
	 */
	private static List<String> versionsInForce(final String projectVersion,
		final String latestRelease)
	{
		return projectVersion.endsWith(SNAPSHOT)
			? List.of(withoutSnapshot(projectVersion), latestRelease)
			: List.of(projectVersion);
	}

	private static String withoutSnapshot(final String version)
	{
		return version.endsWith(SNAPSHOT)
			? version.substring(0, version.length() - SNAPSHOT.length())
			: version;
	}

	@Test
	void theNumbersAreOfThisVersionOrOfTheReleaseBeforeIt() throws IOException
	{
		Properties properties = new Properties();
		try (InputStream input = Files.newInputStream(Path.of("gradle.properties")))
		{
			properties.load(input);
		}
		List<String> inForce = versionsInForce(properties.getProperty("projectVersion"),
			ReleaseConsistencyTest.latestReleaseVersion());

		assertTrue(inForce.contains(withoutSnapshot(measured().version())),
			TESTING + " has the numbers of " + measured().version() + ", and only those of "
				+ String.join(" or ", inForce) + " are current: take them from a run with "
				+ "the mutation tests (docs-and-numbers.md)");
	}

	@ParameterizedTest(name = "{0} after {1} takes the numbers of {2}")
	@CsvSource({ "14.0-SNAPSHOT, 13.17, 14.0 13.17", "14.0, 13.17, 14.0", "14.0, 14.0, 14.0" })
	void aReleaseTakesOnlyItsOwnNumbers(final String projectVersion, final String latestRelease,
		final String expected)
	{
		assertEquals(expected, String.join(" ", versionsInForce(projectVersion, latestRelease)));
	}

	@Test
	void theReadmeRepeatsTheNumbersOfTheTable() throws IOException
	{
		String readme = Files.readString(README).replaceAll("\\s+", " ");
		Measured measured = measured();

		assertContains(README, readme, "mutation%20score-" + measured.score() + "%25");
		assertContains(README, readme, "Measured " + measured.date() + " at `" + measured.commit()
			+ "`: " + measured.tests() + " tests");
		assertContains(README, readme, measured.score() + "% (" + measured.killed() + " of "
			+ measured.generated() + " mutants");
	}

	@Test
	void theExceptionsAreCountedAgainstTheMutantsOfTheTable() throws IOException
	{
		Measured measured = measured();
		int notDetected = Integer.parseInt(measured.generated())
			- Integer.parseInt(measured.killed());

		assertContains(COVERAGE_EXCEPTIONS, Files.readString(COVERAGE_EXCEPTIONS),
			notDetected + " mutants not detected of " + measured.generated());
	}

	private static void assertContains(final Path file, final String text, final String expected)
	{
		assertTrue(text.contains(expected), file + " does not say: " + expected);
	}

}
