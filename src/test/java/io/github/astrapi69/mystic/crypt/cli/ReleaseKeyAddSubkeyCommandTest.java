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
package io.github.astrapi69.mystic.crypt.cli;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * The {@code release-key add-subkey} subcommand. The exit code is the contract: 0 when the subkey
 * was written, 1 when the named primary key cannot bind one, 2 when something else prevented it.
 * The passphrase never comes as an argument.
 */
class ReleaseKeyAddSubkeyCommandTest extends AbstractCliTest
{

	private static final String EXPIRES = LocalDate.now(ZoneOffset.UTC).plusYears(2).toString();

	private static OpenPGPKey key;

	private static String primary;

	@TempDir
	Path directory;

	@BeforeAll
	static void makeTheKey() throws Exception
	{
		key = new BcOpenPGPApi()
			.generateKey(PublicKeyPacket.VERSION_4,
				Date.from(Instant.now().minus(30, ChronoUnit.DAYS)))
			.withPrimaryKey(generator -> generator.generateLegacyEd25519KeyPair())
			.addUserId("Release Signer <release@example.org>").build(PASSPHRASE.toCharArray());
		primary = ThrowawayOpenPgpKeys.fingerprintOf(key);
	}

	private String secretKeyFile() throws IOException
	{
		return Files.writeString(directory.resolve("primary-secret.asc"),
			key.toAsciiArmoredString(), StandardCharsets.US_ASCII).toString();
	}

	private Path subkeyFile()
	{
		return directory.resolve("subkey-secret.asc");
	}

	private int addSubkey(final String passphrase, final String fingerprint, final String expires,
		final String... more) throws IOException
	{
		List<String> arguments = new ArrayList<>(List.of("release-key", "add-subkey",
			"--secret-key", secretKeyFile(), "--key", fingerprint, "--out", subkeyFile().toString(),
			"--expires", expires, "--passphrase-stdin"));
		arguments.addAll(List.of(more));
		return runWithStdin(passphrase + "\n", arguments.toArray(String[]::new));
	}

	@Test
	void theSubkey_isWritten_andSignsForThePrimaryKey() throws Exception
	{
		int exitCode = addSubkey(PASSPHRASE, primary, EXPIRES, "--algorithm", "ed25519");

		assertEquals(0, exitCode, err);
		Matcher made = Pattern.compile("made: " + Pattern.quote(subkeyFile().toString())
			+ " holds the signing subkey ([0-9A-F]{40}) \\(ed25519\\) of " + primary
			+ ", created \\S+, expires " + EXPIRES + "T00:00:00Z").matcher(out.strip());
		assertTrue(made.matches(), out);
		String signed = Files.writeString(directory.resolve("release.zip"), "released\n")
			.toString();
		assertEquals(0, runWithStdin(PASSPHRASE + "\n", "sign-openpgp", "--in", signed,
			"--secret-key", subkeyFile().toString(), "--key", made.group(1), "--passphrase-stdin"),
			err);
	}

	@Test
	void theAlgorithm_isRsa4096_whenNoneIsNamed() throws Exception
	{
		assertEquals(0, addSubkey(PASSPHRASE, primary, EXPIRES), err);

		assertTrue(out.contains(" (rsa4096) of "), out);
	}

	@ParameterizedTest(name = "{0}")
	@CsvSource({ "a passphrase that opens the key, '', 0", "a wrong passphrase, -wrong, 1" })
	void thePassphrase_isOverwritten_whetherTheSubkeyIsMadeOrNot(final String what,
		final String ending, final int expectedExitCode) throws Exception
	{
		String passphrase = PASSPHRASE + ending;
		List<Object> overwritten = new ArrayList<>();

		int exitCode;
		try (SecretCopies.Watch watching = SecretCopies.watch(overwritten::add))
		{
			exitCode = addSubkey(passphrase, primary, EXPIRES, "--algorithm", "ed25519");
		}

		assertEquals(expectedExitCode, exitCode, err);
		List<char[]> characters = overwritten.stream().filter(char[].class::isInstance)
			.map(char[].class::cast).filter(copy -> copy.length == passphrase.length()).toList();
		assertFalse(characters.isEmpty(), "the passphrase was held");
		for (char[] copy : characters)
		{
			assertArrayEquals(new char[passphrase.length()], copy);
		}
	}

	@Test
	void aWrongPassphrase_answersWithOne_andWritesNothing() throws Exception
	{
		int exitCode = addSubkey("another-" + UUID.randomUUID(), primary, EXPIRES);

		assertEquals(1, exitCode);
		assertTrue(err.contains("the passphrase does not open the secret key of " + primary), err);
		assertFalse(Files.exists(subkeyFile()));
	}

	@ParameterizedTest(name = "{0}")
	@CsvSource({ "an expiry in the past, 2020-01-01, rsa4096, expires after that",
			"an algorithm that is not offered, 2100-01-01, dsa1024, Use rsa4096 or ed25519" })
	void aValueThatIsRefused_answersWithTwo_andWritesNothing(final String what,
		final String expires, final String algorithm, final String reason) throws Exception
	{
		int exitCode = addSubkey(PASSPHRASE, primary, expires, "--algorithm", algorithm);

		assertEquals(2, exitCode);
		assertTrue(err.contains(reason), err);
		assertFalse(Files.exists(subkeyFile()));
	}

	@Test
	void aFileThatIsThere_answersWithTwo_andStaysAsItWas() throws Exception
	{
		Files.writeString(subkeyFile(), "a key that is there already");

		int exitCode = addSubkey(PASSPHRASE, primary, EXPIRES, "--algorithm", "ed25519");

		assertEquals(2, exitCode);
		assertTrue(err.contains("is not overwritten"), err);
		assertEquals("a key that is there already", Files.readString(subkeyFile()));
	}
}
