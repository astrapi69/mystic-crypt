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
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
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
 * The {@code release-key extend-subkey} subcommand. The exit code is the contract: 0 when the new
 * expiry was written, 1 when the subkey cannot be extended, 2 when something else prevented it. The
 * passphrase never comes as an argument.
 */
class ReleaseKeyExtendSubkeyCommandTest extends AbstractCliTest
{

	private static final Instant MADE = Instant.now().truncatedTo(ChronoUnit.SECONDS).minus(30,
		ChronoUnit.DAYS);

	private static final Instant OLD_EXPIRY = MADE.plus(60, ChronoUnit.DAYS);

	private static final LocalDate IN_TWO_YEARS = LocalDate.now(ZoneOffset.UTC).plusYears(2);

	private static OpenPGPKey key;

	private static String subkey;

	@TempDir
	Path directory;

	@BeforeAll
	static void makeTheKey() throws Exception
	{
		key = ThrowawayOpenPgpKeys.ed25519WithExpiringSubkeys(
			"Release Signer <release@example.org>", MADE, PASSPHRASE.toCharArray(),
			ChronoUnit.SECONDS.between(MADE, OLD_EXPIRY));
		OpenPGPComponentKey signing = key.getKeys().stream()
			.filter(component -> !component.isPrimaryKey()).findFirst().orElseThrow();
		subkey = HexFormat.of().withUpperCase()
			.formatHex(signing.getPGPPublicKey().getFingerprint());
	}

	private Path extendedFile()
	{
		return directory.resolve("extended.asc");
	}

	private int extend(final String passphrase, final String fingerprint, final String expires)
		throws IOException
	{
		Path secretKey = Files.writeString(directory.resolve("primary-secret.asc"),
			key.toAsciiArmoredString(), StandardCharsets.US_ASCII);
		Path certificate = Files.writeString(directory.resolve("public.asc"),
			ThrowawayOpenPgpKeys.publicKeyOf(key), StandardCharsets.US_ASCII);
		return runWithStdin(passphrase + "\n", "release-key", "extend-subkey", "--secret-key",
			secretKey.toString(), "--certificate", certificate.toString(), "--subkey", fingerprint,
			"--expires", expires, "--out", extendedFile().toString(), "--passphrase-stdin");
	}

	@Test
	void theNewExpiry_isWritten_atTheStartOfTheDayNamed() throws Exception
	{
		int exitCode = extend(PASSPHRASE, subkey, IN_TWO_YEARS.toString());

		assertEquals(0, exitCode, err);
		Instant newExpiry = IN_TWO_YEARS.atStartOfDay(ZoneOffset.UTC).toInstant();
		assertEquals("extended: " + extendedFile() + " holds the public key "
			+ ThrowawayOpenPgpKeys.fingerprintOf(key) + " with its subkey " + subkey
			+ ", which expires " + newExpiry + " instead of " + OLD_EXPIRY, out.strip());
		assertEquals(List.of(Date.from(newExpiry)),
			new BcOpenPGPApi().readKeyOrCertificate()
				.parseCertificate(Files.readString(extendedFile())).getKeys().stream()
				.filter(component -> !component.isPrimaryKey())
				.map(OpenPGPComponentKey::getKeyExpirationDate).toList());
	}

	@ParameterizedTest(name = "{0}")
	@CsvSource({ "a passphrase that opens the key, '', 0", "a wrong passphrase, -wrong, 1" })
	void thePassphrase_isOverwritten_whetherTheSubkeyIsExtendedOrNot(final String what,
		final String ending, final int expectedExitCode) throws Exception
	{
		String passphrase = PASSPHRASE + ending;
		List<Object> overwritten = new ArrayList<>();

		int exitCode;
		try (SecretCopies.Watch _ = SecretCopies.watch(overwritten::add))
		{
			exitCode = extend(passphrase, subkey, IN_TWO_YEARS.toString());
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
		int exitCode = extend("another-" + UUID.randomUUID(), subkey, IN_TWO_YEARS.toString());

		assertEquals(1, exitCode);
		assertTrue(err.contains("the passphrase does not open the secret key of "
			+ ThrowawayOpenPgpKeys.fingerprintOf(key)), err);
		assertFalse(Files.exists(extendedFile()));
	}

	@ParameterizedTest(name = "{0}")
	@CsvSource({ "a day that is over, 2020-01-01, is not after now",
			"no day at all, soon, Invalid value for option" })
	void aWrongDay_answersWithTwo_andWritesNothing(final String what, final String expires,
		final String reason) throws Exception
	{
		int exitCode = extend(PASSPHRASE, subkey, expires);

		assertEquals(2, exitCode);
		assertTrue(err.contains(reason), err);
		assertFalse(Files.exists(extendedFile()));
	}

	@Test
	void aSubkeyNamedByItsKeyId_answersWithTwo_andWritesNothing() throws Exception
	{
		int exitCode = extend(PASSPHRASE, subkey.substring(24), IN_TWO_YEARS.toString());

		assertEquals(2, exitCode);
		assertTrue(err.contains("name the subkey by its full fingerprint"), err);
		assertFalse(Files.exists(extendedFile()));
	}

	@Test
	void aFileThatIsThere_answersWithTwo_andStaysAsItWas() throws Exception
	{
		Files.writeString(extendedFile(), "a key that is there already");

		int exitCode = extend(PASSPHRASE, subkey, IN_TWO_YEARS.toString());

		assertEquals(2, exitCode);
		assertTrue(err.contains("is not overwritten"), err);
		assertEquals("a key that is there already", Files.readString(extendedFile()));
	}
}
