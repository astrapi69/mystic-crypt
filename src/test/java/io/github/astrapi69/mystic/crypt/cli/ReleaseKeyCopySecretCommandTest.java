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
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * The {@code release-key copy-secret} subcommand. The exit code is the contract: 0 when the copy
 * was written, 1 when a named key cannot be copied, 2 when something else prevented it. Neither
 * passphrase ever comes as an argument.
 */
class ReleaseKeyCopySecretCommandTest extends AbstractCliTest
{

	private static final String OWNER = "Release Signer <release@example.org>";

	private static final String COPY_PASSPHRASE = "copy-" + UUID.randomUUID();

	private static OpenPGPKey key;

	private static String primary;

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
			.addUserId(OWNER).build(PASSPHRASE.toCharArray());
		primary = ThrowawayOpenPgpKeys.fingerprintOf(key);
		subkey = subkeyOf(key);
	}

	private static String subkeyOf(final OpenPGPKey key)
	{
		return key.getKeys().stream().filter(component -> !component.isPrimaryKey())
			.map(component -> HexFormat.of().withUpperCase()
				.formatHex(component.getPGPPublicKey().getFingerprint()))
			.findFirst().orElseThrow();
	}

	private Path copyFile()
	{
		return directory.resolve("copy.asc");
	}

	private int copy(final String standardInput, final String... more) throws IOException
	{
		return copyOf(key, standardInput, more);
	}

	private String secretKeyFileOf(final OpenPGPKey key) throws IOException
	{
		return Files.writeString(directory.resolve("secret.asc"), key.toAsciiArmoredString(),
			StandardCharsets.US_ASCII).toString();
	}

	private int copyOf(final OpenPGPKey key, final String standardInput, final String... more)
		throws IOException
	{
		String secretKeyFile = secretKeyFileOf(key);
		List<String> arguments = new ArrayList<>(List.of("release-key", "copy-secret",
			"--secret-key", secretKeyFile, "--out", copyFile().toString(), "--passphrase-stdin"));
		arguments.addAll(List.of(more));
		return runWithStdin(standardInput, arguments.toArray(String[]::new));
	}

	private int signWithTheCopy(final String passphrase) throws IOException
	{
		return signWithTheCopy(passphrase, subkey);
	}

	private int signWithTheCopy(final String passphrase, final String fingerprint)
		throws IOException
	{
		Path signature = directory.resolve("release.zip.asc");
		Files.deleteIfExists(signature);
		String signed = Files.writeString(directory.resolve("release.zip"), "released\n")
			.toString();
		return runWithStdin(passphrase + "\n", "sign-openpgp", "--in", signed, "--secret-key",
			copyFile().toString(), "--key", fingerprint, "--passphrase-stdin");
	}

	@Test
	void theCopy_isWritten_andOpensWithItsOwnPassphraseAlone() throws Exception
	{
		int exitCode = copy(PASSPHRASE + "\n" + COPY_PASSPHRASE + "\n", "--key", subkey);

		assertEquals(0, exitCode, err);
		assertEquals(
			"copied: " + copyFile() + " holds " + subkey + " of the primary key " + primary,
			out.strip());
		assertEquals(1, signWithTheCopy(PASSPHRASE));
		assertEquals(0, signWithTheCopy(COPY_PASSPHRASE), err);
	}

	@Test
	void theCopy_keepsThePassphrase_whenAskedTo() throws Exception
	{
		assertEquals(0,
			copy(PASSPHRASE + "\n", "--key", primary, "--key", subkey, "--same-passphrase"), err);

		assertTrue(out.contains(" holds " + primary + ", " + subkey + " of "), out);
		assertEquals(0, signWithTheCopy(PASSPHRASE), err);
	}

	@Test
	void theCopy_ofASubkeyThatWasExtended_signsAgain_onlyWithTheNewPublicKey() throws Exception
	{
		OpenPGPKey expired = ThrowawayOpenPgpKeys.ed25519WithExpiringSubkeys(OWNER,
			Instant.now().truncatedTo(ChronoUnit.SECONDS).minus(30, ChronoUnit.DAYS),
			PASSPHRASE.toCharArray(), Duration.ofDays(10).toSeconds());
		String expiredSubkey = subkeyOf(expired);
		String publicKey = Files.writeString(directory.resolve("public.asc"),
			ThrowawayOpenPgpKeys.publicKeyOf(expired), StandardCharsets.US_ASCII).toString();
		String extended = directory.resolve("extended.asc").toString();
		String passphrases = PASSPHRASE + "\n" + COPY_PASSPHRASE + "\n";
		assertEquals(0,
			runWithStdin(PASSPHRASE + "\n", "release-key", "extend-subkey", "--secret-key",
				secretKeyFileOf(expired), "--certificate", publicKey, "--subkey", expiredSubkey,
				"--expires", LocalDate.now(ZoneOffset.UTC).plusYears(1).toString(), "--out",
				extended, "--passphrase-stdin"),
			err);

		assertEquals(0, copyOf(expired, passphrases, "--key", expiredSubkey), err);
		assertEquals(1, signWithTheCopy(COPY_PASSPHRASE, expiredSubkey));
		Files.delete(copyFile());
		assertEquals(0,
			copyOf(expired, passphrases, "--key", expiredSubkey, "--certificate", extended), err);
		assertEquals(0, signWithTheCopy(COPY_PASSPHRASE, expiredSubkey), err);
	}

	@Test
	void thePassphrases_areOverwritten() throws Exception
	{
		List<Object> overwritten = new ArrayList<>();

		int exitCode;
		try (SecretCopies.Watch _ = SecretCopies.watch(overwritten::add))
		{
			exitCode = copy(PASSPHRASE + "\n" + COPY_PASSPHRASE + "\n", "--key", subkey);
		}

		assertEquals(0, exitCode, err);
		for (String passphrase : List.of(PASSPHRASE, COPY_PASSPHRASE))
		{
			List<char[]> held = overwritten.stream().filter(char[].class::isInstance)
				.map(char[].class::cast).filter(copy -> copy.length == passphrase.length())
				.toList();
			// the library holds one copy of its own, the command the one it read
			assertEquals(2, held.size());
			held.forEach(copy -> assertArrayEquals(new char[passphrase.length()], copy));
		}
	}

	@Test
	void aWrongPassphrase_answersWithOne_andWritesNothing() throws Exception
	{
		int exitCode = copy("another-" + UUID.randomUUID() + "\n" + COPY_PASSPHRASE + "\n", "--key",
			subkey);

		assertEquals(1, exitCode);
		assertTrue(err.contains("the passphrase does not open the secret key of " + subkey), err);
		assertFalse(Files.exists(copyFile()));
	}

	@Test
	void aMissingPassphraseOfTheCopy_answersWithTwo_andWritesNothing() throws Exception
	{
		int exitCode = copy(PASSPHRASE + "\n", "--key", subkey);

		assertEquals(2, exitCode);
		assertTrue(err.contains("no passphrase of the copy was provided on standard input"), err);
		assertFalse(Files.exists(copyFile()));
	}

	@Test
	void aFileThatIsThere_answersWithTwo_andStaysAsItWas() throws Exception
	{
		Files.writeString(copyFile(), "a key that is there already");

		int exitCode = copy(PASSPHRASE + "\n" + COPY_PASSPHRASE + "\n", "--key", subkey);

		assertEquals(2, exitCode);
		assertTrue(err.contains("is not overwritten"), err);
		assertEquals("a key that is there already", Files.readString(copyFile()));
	}
}
