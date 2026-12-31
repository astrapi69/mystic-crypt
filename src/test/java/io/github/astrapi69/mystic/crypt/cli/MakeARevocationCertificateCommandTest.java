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
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.regex.Pattern;

import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * The {@code release-key revocation-certificate} subcommand. The exit code is the contract: 0 when
 * the certificate was written, 1 when the key cannot make one, 2 when something else prevented it.
 * The passphrase never comes as an argument.
 */
class MakeARevocationCertificateCommandTest extends AbstractCliTest
{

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

	private Path certificate()
	{
		return directory.resolve("release-key-revoke.asc");
	}

	private Path secretKey()
	{
		return directory.resolve("primary-secret.asc");
	}

	private int make(final String passphrase, final String fingerprint) throws IOException
	{
		Files.writeString(secretKey(), key.toAsciiArmoredString(), StandardCharsets.US_ASCII);
		return runWithStdin(passphrase + "\n", "release-key", "revocation-certificate",
			"--secret-key", secretKey().toString(), "--key", fingerprint, "--out",
			certificate().toString(), "--passphrase-stdin");
	}

	@Test
	@DisplayName("the certificate is written, the answer says that the key is not revoked, and the key file stays")
	void theCertificate_isWritten_andTheKeyFileStaysAsItWas() throws Exception
	{
		int exitCode = make(PASSPHRASE, primary);

		assertEquals(0, exitCode, err);
		assertTrue(Pattern.matches("written: " + Pattern.quote(certificate().toString())
			+ " holds the revocation certificate of the key " + primary
			+ ", made at \\S+Z; the key is not revoked", out.strip()), out);
		assertTrue(Files.readString(certificate()).lines()
			.anyMatch(":-----BEGIN PGP PUBLIC KEY BLOCK-----"::equals));
		assertEquals(key.toAsciiArmoredString(), Files.readString(secretKey()));
	}

	@ParameterizedTest(name = "{0}")
	@CsvSource({ "a passphrase that opens the key, '', 0", "a wrong passphrase, -wrong, 1" })
	void thePassphrase_isOverwritten_whetherTheCertificateIsWrittenOrNot(final String what,
		final String ending, final int expectedExitCode) throws Exception
	{
		String passphrase = PASSPHRASE + ending;
		List<Object> overwritten = new ArrayList<>();

		int exitCode;
		try (SecretCopies.Watch _ = SecretCopies.watch(overwritten::add))
		{
			exitCode = make(passphrase, primary);
		}

		assertEquals(expectedExitCode, exitCode, err);
		assertEquals(expectedExitCode == 0, Files.exists(certificate()));
		List<char[]> characters = overwritten.stream().filter(char[].class::isInstance)
			.map(char[].class::cast).filter(copy -> copy.length == passphrase.length()).toList();
		assertFalse(characters.isEmpty(), "the passphrase was held");
		for (char[] copy : characters)
		{
			assertArrayEquals(new char[passphrase.length()], copy);
		}
	}

	@Test
	@DisplayName("a wrong passphrase answers with one and says which key it does not open")
	void aWrongPassphrase_answersWithOne_andSaysWhichKeyItDoesNotOpen() throws Exception
	{
		int exitCode = make(PASSPHRASE + "-wrong", primary);

		assertEquals(1, exitCode);
		assertTrue(err.contains("the passphrase does not open the secret key of " + primary), err);
		assertFalse(Files.exists(certificate()));
	}

	@Test
	@DisplayName("a key named by its key ID answers with two and writes nothing")
	void aKeyNamedByItsKeyId_answersWithTwo_andWritesNothing() throws Exception
	{
		int exitCode = make(PASSPHRASE, primary.substring(24));

		assertEquals(2, exitCode);
		assertTrue(err.contains("name the primary key by its full fingerprint"), err);
		assertFalse(Files.exists(certificate()));
	}

	@Test
	@DisplayName("a file that is there answers with two and stays as it was")
	void aFileThatIsThere_answersWithTwo_andStaysAsItWas() throws Exception
	{
		Files.writeString(certificate(), "a certificate that is there already");

		int exitCode = make(PASSPHRASE, primary);

		assertEquals(2, exitCode);
		assertTrue(err.contains("is not overwritten"), err);
		assertEquals("a certificate that is there already", Files.readString(certificate()));
	}
}
