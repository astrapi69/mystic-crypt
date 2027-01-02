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
package io.github.astrapi69.mystic.crypt.gnupg;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * What a failed gpg call in the GnuPG tests leaves to read (#309, as
 * astrapi69/mystic-crypt-ui#940).
 * <p>
 * The message of a failed call points to the file that holds gpg's standard error. That file lies
 * next to the home in the test's {@code @TempDir}, which JUnit deletes when the test ends, so a run
 * that failed says nothing about why. The failure used here exits with code 2: a subkey for a key
 * the home does not have.
 * <p>
 * Now the message carries what gpg wrote to standard error for that one call.
 * <p>
 * And a key generation in which gpg refuses the key file it has just written itself is made once
 * more, while any other failure is reported as it is: a stand-in for gpg, written for the test,
 * answers the first call either way and runs gpg from then on.
 */
class ThrowawayGnuPgHomeTest
{

	/** A fingerprint no key in a fresh home has */
	private static final String NO_SUCH_KEY = "0000000000000000000000000000000000000000";

	private static final String SIGNER = "Plugin Signer <plugins@example.org>";

	/** The file a failed key generation leaves in the home, as gpg's agent writes one */
	private static final String LEFT_BEHIND = "0123456789ABCDEF0123456789ABCDEF01234567.key";

	/** How a key is made in a throwaway home */
	enum Generation
	{
		PROTECTED {
			@Override
			String of(final ThrowawayGnuPgHome home) throws IOException
			{
				return home.generate(SIGNER, "ed25519", "sign,cert", "0");
			}
		},

		UNPROTECTED {
			@Override
			String of(final ThrowawayGnuPgHome home) throws IOException
			{
				return home.generateUnprotected(SIGNER, "ed25519", "sign,cert");
			}
		};

		abstract String of(ThrowawayGnuPgHome home) throws IOException;
	}

	/**
	 * gpg answers a key generation now and then with a key file it cannot read again (GnuPG's
	 * {@code nvc_set_private_key}), and about every hundredth generation of an Ed448 key with a
	 * secret key it does not find; this stand-in for gpg answers so once, leaving such a file
	 * behind, and is gpg itself from then on
	 */
	@ParameterizedTest(name = "{0}: {1}")
	@CsvSource({ //
			"PROTECTED, gpg: make_keysig_packet failed for backsig: Corrupted protection",
			"UNPROTECTED, gpg: key generation failed: No secret key" })
	@DisplayName("a key generation in which gpg refuses its own key file is made once more, without the file it left")
	void aKeyFileGpgRefuses_isGeneratedOnceMore(final Generation generation, final String answer,
		@TempDir final Path directory) throws IOException
	{
		Path gpg = gpgThatFailsOnce(directory, answer);
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home"),
			gpg.toString()))
		{
			String primary = generation.of(home);

			assertTrue(Files.exists(failedOnce(gpg)), "the first generation was answered so");
			assertFalse(
				Files.exists(home.directory().resolve(GnuPgHome.PRIVATE_KEYS).resolve(LEFT_BEHIND)),
				"the file the failed generation left is gone");
			assertTrue(GnuPgHome.secretKeyFileOf(home.directory(), primary).isPresent(),
				"the second generation made the key");
		}
	}

	@ParameterizedTest
	@EnumSource(Generation.class)
	@DisplayName("a key generation that fails for another reason is not made again")
	void aKeyGenerationThatFailsForAnotherReason_isNotMadeAgain(final Generation generation,
		@TempDir final Path directory) throws IOException
	{
		Path gpg = gpgThatFailsOnce(directory, "gpg: agent_genkey failed: No pinentry");
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home"),
			gpg.toString()))
		{
			IOException failure = assertThrows(IOException.class, () -> generation.of(home));

			assertTrue(failure.getMessage().contains("No pinentry"), failure.getMessage());
		}
	}

	/**
	 * A stand-in for gpg: its first call writes the given answer to standard error, leaves a key
	 * file in the home it is given, exits with code 2 and marks that it did; every later call runs
	 * gpg
	 */
	private static Path gpgThatFailsOnce(final Path directory, final String answer)
		throws IOException
	{
		Path gpg = directory.resolve("gpg-that-fails-once");
		Files.writeString(gpg, "#!/bin/sh\n" //
			+ "if [ ! -e \"$0.failed\" ]; then\n" //
			+ "  : > \"$0.failed\"\n" //
			+ "  cat > /dev/null\n" //
			+ "  previous=\n" //
			+ "  for argument in \"$@\"; do\n" //
			+ "    if [ \"$previous\" = --homedir ]; then home=$argument; fi\n" //
			+ "    previous=$argument\n" //
			+ "  done\n" //
			+ "  mkdir -p \"$home/" + GnuPgHome.PRIVATE_KEYS + "\"\n" //
			+ "  : > \"$home/" + GnuPgHome.PRIVATE_KEYS + "/" + LEFT_BEHIND + "\"\n" //
			+ "  echo '" + answer + "' >&2\n" //
			+ "  exit 2\n" //
			+ "fi\n" //
			+ "exec gpg \"$@\"\n", StandardCharsets.US_ASCII);
		Files.setPosixFilePermissions(gpg, PosixFilePermissions.fromString("rwx------"));
		return gpg;
	}

	private static Path failedOnce(final Path gpg)
	{
		return gpg.resolveSibling(gpg.getFileName() + ".failed");
	}

	@Test
	@DisplayName("a failed gpg call carries what gpg answered into its message")
	void aFailedCallCarriesTheAnswer(@TempDir final Path directory) throws IOException
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			IOException failure = assertThrows(IOException.class,
				() -> home.addSubkey(NO_SUCH_KEY, "ed25519", "sign", "1y"));

			assertTrue(failure.getMessage().startsWith("exit code 2 from "), failure.getMessage());
			assertTrue(failure.getMessage().contains(NO_SUCH_KEY + "\" not found"),
				"gpg's own answer is in the message, so the report holds it after the temporary "
					+ "directory is gone: " + failure.getMessage());
		}
	}

	@Test
	@DisplayName("the answer is the failed call's own, not what earlier calls wrote to the same log")
	void theAnswerIsTheFailedCallsOwn(@TempDir final Path directory) throws IOException
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			assertThrows(IOException.class,
				() -> home.addSubkey(NO_SUCH_KEY, "ed25519", "sign", "1y"));
			String other = NO_SUCH_KEY.replace('0', '1');

			IOException second = assertThrows(IOException.class,
				() -> home.addSubkey(other, "ed25519", "sign", "1y"));

			assertTrue(second.getMessage().contains(other + "\" not found"), second.getMessage());
			assertFalse(second.getMessage().contains(NO_SUCH_KEY),
				"the first call's answer belongs to the first failure only: "
					+ second.getMessage());
		}
	}
}
