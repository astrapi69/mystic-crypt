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
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

import org.bouncycastle.bcpg.PublicKeyPacket;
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
 * The {@code release-key revoke-subkey} subcommand. The exit code is the contract: 0 when the
 * revocation was written, 1 when the subkey cannot be revoked, 2 when something else prevented it.
 * The passphrase never comes as an argument.
 */
class ReleaseKeyRevokeSubkeyCommandTest extends AbstractCliTest
{

	private static OpenPGPKey key;

	private static String subkey;

	@TempDir
	Path directory;

	@BeforeAll
	static void makeTheKey() throws Exception
	{
		key = new BcOpenPGPApi()
			.generateKey(PublicKeyPacket.VERSION_4,
				Date.from(Instant.now().minus(30, ChronoUnit.DAYS)))
			.withPrimaryKey(generator -> generator.generateLegacyEd25519KeyPair())
			.addSigningSubkey(generator -> generator.generateLegacyEd25519KeyPair())
			.addUserId("Release Signer <release@example.org>").build(PASSPHRASE.toCharArray());
		OpenPGPComponentKey signing = key.getKeys().stream()
			.filter(component -> !component.isPrimaryKey()).findFirst().orElseThrow();
		subkey = HexFormat.of().withUpperCase()
			.formatHex(signing.getPGPPublicKey().getFingerprint());
	}

	private Path revokedFile()
	{
		return directory.resolve("revoked.asc");
	}

	private int revoke(final String passphrase, final String fingerprint, final String... more)
		throws IOException
	{
		Path secretKey = Files.writeString(directory.resolve("primary-secret.asc"),
			key.toAsciiArmoredString(), StandardCharsets.US_ASCII);
		Path certificate = Files.writeString(directory.resolve("public.asc"),
			ThrowawayOpenPgpKeys.publicKeyOf(key), StandardCharsets.US_ASCII);
		List<String> arguments = new ArrayList<>(List.of("release-key", "revoke-subkey",
			"--secret-key", secretKey.toString(), "--certificate", certificate.toString(),
			"--subkey", fingerprint, "--out", revokedFile().toString(), "--passphrase-stdin"));
		arguments.addAll(List.of(more));
		return runWithStdin(passphrase + "\n", arguments.toArray(String[]::new));
	}

	@ParameterizedTest(name = "--reason {0}")
	@CsvSource({ "superseded, false", "compromised, true" })
	void theReason_isTheOneNamed_andSaid(final String reason, final boolean nothingSignedCounts)
		throws Exception
	{
		int exitCode = revoke(PASSPHRASE, subkey, "--reason", reason);

		assertEquals(0, exitCode, err);
		assertTrue(out.contains(" with its subkey " + subkey + " revoked as " + reason + " at "),
			out);
		OpenPGPComponentKey revoked = new BcOpenPGPApi().readKeyOrCertificate()
			.parseCertificate(Files.readString(revokedFile())).getKeys().stream()
			.filter(component -> !component.isPrimaryKey()).findFirst().orElseThrow();
		assertEquals(nothingSignedCounts,
			revoked.getRevocation().getSignature().isHardRevocation());
	}

	@Test
	void anUnknownReason_answersWithTwo_namesTheReasonsThereAre_andWritesNothing() throws Exception
	{
		int exitCode = revoke(PASSPHRASE, subkey, "--reason", "lost");

		assertEquals(2, exitCode);
		assertTrue(
			err.contains(
				"unknown reason 'lost' to revoke a subkey for. Use superseded or compromised"),
			err);
		assertFalse(Files.exists(revokedFile()));
	}

	@Test
	void theRevocation_isWritten_andTheSubkeyIsRevokedInIt() throws Exception
	{
		int exitCode = revoke(PASSPHRASE, subkey);

		assertEquals(0, exitCode, err);
		assertTrue(
			Pattern.matches("revoked: " + Pattern.quote(revokedFile().toString())
				+ " holds the public key " + ThrowawayOpenPgpKeys.fingerprintOf(key)
				+ " with its subkey " + subkey + " revoked as superseded at \\S+Z", out.strip()),
			out);
		assertTrue(new BcOpenPGPApi().readKeyOrCertificate()
			.parseCertificate(Files.readString(revokedFile())).getKeys().stream()
			.filter(component -> !component.isPrimaryKey())
			.allMatch(component -> component.getRevocation() != null));
	}

	@ParameterizedTest(name = "{0}")
	@CsvSource({ "a passphrase that opens the key, '', 0", "a wrong passphrase, -wrong, 1" })
	void thePassphrase_isOverwritten_whetherTheSubkeyIsRevokedOrNot(final String what,
		final String ending, final int expectedExitCode) throws Exception
	{
		String passphrase = PASSPHRASE + ending;
		List<Object> overwritten = new ArrayList<>();

		int exitCode;
		try (SecretCopies.Watch _ = SecretCopies.watch(overwritten::add))
		{
			exitCode = revoke(passphrase, subkey);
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
		int exitCode = revoke("another-" + UUID.randomUUID(), subkey);

		assertEquals(1, exitCode);
		assertTrue(err.contains("the passphrase does not open the secret key of "
			+ ThrowawayOpenPgpKeys.fingerprintOf(key)), err);
		assertFalse(Files.exists(revokedFile()));
	}

	@Test
	void aSubkeyNamedByItsKeyId_answersWithTwo_andWritesNothing() throws Exception
	{
		int exitCode = revoke(PASSPHRASE, subkey.substring(24));

		assertEquals(2, exitCode);
		assertTrue(err.contains("name the subkey by its full fingerprint"), err);
		assertFalse(Files.exists(revokedFile()));
	}

	@Test
	void aFileThatIsThere_answersWithTwo_andStaysAsItWas() throws Exception
	{
		Files.writeString(revokedFile(), "a key that is there already");

		int exitCode = revoke(PASSPHRASE, subkey);

		assertEquals(2, exitCode);
		assertTrue(err.contains("is not overwritten"), err);
		assertEquals("a key that is there already", Files.readString(revokedFile()));
	}
}
