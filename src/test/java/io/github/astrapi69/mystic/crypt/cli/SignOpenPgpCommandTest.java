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

import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import io.github.astrapi69.mystic.crypt.gnupg.ThrowawayGnuPgHome;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSignatureMade;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * The {@code sign-openpgp} subcommand. The exit code is the contract: 0 when the signature was
 * written, 1 when the named key cannot sign (a wrong passphrase, a key that is expired, revoked or
 * not marked for signing, a fingerprint the key file does not hold), 2 when something else
 * prevented signing. The passphrase never comes as an argument.
 */
class SignOpenPgpCommandTest extends AbstractCliTest
{

	private static final String SIGNER = "Plugin Signer <plugins@example.org>";

	private static final String PASSPHRASE = "throwaway-" + UUID.randomUUID();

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
			.addUserId(SIGNER).build(PASSPHRASE.toCharArray());
		subkey = key.getKeys().stream().filter(component -> !component.isPrimaryKey())
			.map(component -> HexFormat.of().withUpperCase()
				.formatHex(component.getPGPPublicKey().getFingerprint()))
			.findFirst().orElseThrow();
	}

	private String plugin() throws IOException
	{
		return Files.writeString(directory.resolve("checksum-plugin-1.0.0.zip"),
			"the bytes of a plugin zip\n").toString();
	}

	private String secretKeyFile() throws IOException
	{
		return Files.writeString(directory.resolve("signer-secret.asc"), key.toAsciiArmoredString(),
			StandardCharsets.US_ASCII).toString();
	}

	private String publicKeyFile() throws IOException
	{
		return Files.writeString(directory.resolve("signer.asc"),
			ThrowawayOpenPgpKeys.publicKeyOf(key), StandardCharsets.US_ASCII).toString();
	}

	@Test
	void theSignature_isWrittenBesideTheFile_withThePassphraseFromStandardInput() throws Exception
	{
		String plugin = plugin();

		int exitCode = runWithStdin(PASSPHRASE + "\n", "sign-openpgp", "--in", plugin,
			"--secret-key", secretKeyFile(), "--key", subkey, "--passphrase-stdin");

		assertEquals(0, exitCode, err);
		assertTrue(
			out.startsWith("signed: " + plugin + ".asc by "
				+ ThrowawayOpenPgpKeys.fingerprintOf(key) + " (subkey " + subkey + "), created "),
			out);
		assertEquals(0, run("verify-openpgp", "--in", plugin, "--signature", plugin + ".asc",
			"--key", publicKeyFile()), out + err);
	}

	@ParameterizedTest(name = "{0}")
	@CsvSource({ "a passphrase that opens the key, '', 0", "a wrong passphrase, -wrong, 1" })
	void thePassphrase_isOverwritten_whetherTheKeySignsOrNot(final String what, final String ending,
		final int expectedExitCode) throws Exception
	{
		String passphrase = PASSPHRASE + ending;
		List<Object> overwritten = new ArrayList<>();

		int exitCode;
		try (SecretCopies.Watch watching = SecretCopies.watch(overwritten::add))
		{
			exitCode = runWithStdin(passphrase + "\n", "sign-openpgp", "--in", plugin(),
				"--secret-key", secretKeyFile(), "--key", subkey, "--passphrase-stdin");
		}

		assertEquals(expectedExitCode, exitCode, err);
		List<char[]> passphrases = overwritten.stream().filter(char[].class::isInstance)
			.map(char[].class::cast).filter(copy -> copy.length == passphrase.length()).toList();
		assertEquals(1, passphrases.size(), "the passphrase the command holds");
		assertArrayEquals(new char[passphrase.length()], passphrases.get(0));
	}

	@Test
	void theLine_namesNoSubkey_whenThePrimaryKeySigned()
	{
		String primary = ThrowawayOpenPgpKeys.fingerprintOf(key);

		String line = SignOpenPgpCommand.signedLine(Path.of("plugin.zip.asc"),
			new OpenPgpSignatureMade(primary, primary, Instant.parse("2026-12-24T12:00:00Z")));

		assertEquals("signed: plugin.zip.asc by " + primary + ", created 2026-12-24T12:00:00Z",
			line);
	}

	@Test
	void theSignature_isWrittenWhereSignatureSays() throws Exception
	{
		String plugin = plugin();
		String elsewhere = directory.resolve("signatures").resolve("plugin.asc").toString();
		Files.createDirectories(directory.resolve("signatures"));

		int exitCode = runWithStdin(PASSPHRASE + "\n", "sign-openpgp", "--in", plugin,
			"--secret-key", secretKeyFile(), "--key", subkey, "--signature", elsewhere,
			"--passphrase-stdin");

		assertEquals(0, exitCode, err);
		assertTrue(out.startsWith("signed: " + elsewhere + " by "), out);
		assertFalse(Files.exists(Path.of(plugin + ".asc")), "nothing was written beside the file");
		assertEquals(0, run("verify-openpgp", "--in", plugin, "--signature", elsewhere, "--key",
			publicKeyFile()), out + err);
	}

	@Test
	void aWrongPassphrase_exitsWithOne_andWritesNoSignature() throws Exception
	{
		String plugin = plugin();

		int exitCode = runWithStdin("another-" + UUID.randomUUID() + "\n", "sign-openpgp", "--in",
			plugin, "--secret-key", secretKeyFile(), "--key", subkey, "--passphrase-stdin");

		assertEquals(1, exitCode, out);
		assertTrue(err.contains("the passphrase does not open the secret key of " + subkey), err);
		assertFalse(Files.exists(Path.of(plugin + ".asc")));
	}

	@Test
	void aSecretKeyFileThatIsNotThere_exitsWithTwo() throws Exception
	{
		String plugin = plugin();

		int exitCode = runWithStdin(PASSPHRASE + "\n", "sign-openpgp", "--in", plugin,
			"--secret-key", directory.resolve("no-such-key.asc").toString(), "--key", subkey,
			"--passphrase-stdin");

		assertEquals(2, exitCode, out);
		assertTrue(err.contains("no-such-key.asc is not a file"), err);
	}

	@Test
	void withoutAPassphrase_andWithoutATerminal_exitsWithTwo_andNamesTheWayToGiveOne()
		throws Exception
	{
		String plugin = plugin();

		int exitCode = run("sign-openpgp", "--in", plugin, "--secret-key", secretKeyFile(), "--key",
			subkey);

		assertEquals(2, exitCode, out);
		assertTrue(err.contains("pass --passphrase-stdin"), err);
		assertFalse(Files.exists(Path.of(plugin + ".asc")));
	}

	@Test
	void theKeyIsTakenFromAGnuPgHome_whenGnupgHomeNamesOne() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate(SIGNER, "ed25519", "cert", "0");
			home.addSubkey(primary, "ed25519", "sign", "1y");
			String homeSubkey = home.listKeys().stream().filter(listed -> !listed.primary())
				.map(ThrowawayGnuPgHome.ListedKey::fingerprint).findFirst().orElseThrow();
			String plugin = plugin();

			int exitCode = runWithStdin(new String(home.passphrase()) + "\n", "sign-openpgp",
				"--in", plugin, "--gnupg-home", home.directory().toString(), "--key", homeSubkey,
				"--passphrase-stdin");

			assertEquals(0, exitCode, err);
			assertTrue(out.startsWith("signed: " + plugin + ".asc by " + primary + " (subkey "
				+ homeSubkey + "), created "), out);
			assertTrue(home.verify(Path.of(plugin), Path.of(plugin + ".asc"))
				.contains("[GNUPG:] VALIDSIG " + homeSubkey + " "));
		}
	}

	@Test
	void aGnuPgHomeWithADamagedKeybox_exitsWithTwo_andNamesTheFile() throws Exception
	{
		Path keybox = Files.createDirectory(directory.resolve("damaged-home"))
			.resolve("pubring.kbx");
		Files.write(keybox, new byte[2]);
		String plugin = plugin();

		int exitCode = runWithStdin(PASSPHRASE + "\n", "sign-openpgp", "--in", plugin,
			"--gnupg-home", keybox.getParent().toString(), "--key", subkey, "--passphrase-stdin");

		assertEquals(2, exitCode, out);
		assertTrue(err.contains(keybox + " cannot be read as a keybox: "), err);
		assertFalse(Files.exists(Path.of(plugin + ".asc")));
	}

	@Test
	void bothKeySources_exitWithTwo_andNothingIsSigned() throws Exception
	{
		String plugin = plugin();

		int exitCode = runWithStdin(PASSPHRASE + "\n", "sign-openpgp", "--in", plugin,
			"--secret-key", secretKeyFile(), "--gnupg-home", directory.toString(), "--key", subkey,
			"--passphrase-stdin");

		assertEquals(2, exitCode, out);
		assertTrue(err.contains("mutually exclusive"), err);
		assertFalse(Files.exists(Path.of(plugin + ".asc")));
	}

	private String plugin(final String name) throws IOException
	{
		return Files.writeString(directory.resolve(name), "the bytes of " + name + "\n").toString();
	}

	/**
	 * Several files are signed with one passphrase, as a release signs every plugin zip: each gets
	 * its signature beside it, and a line in the order given
	 */
	@Test
	void severalFiles_areEachSignedBesideThemselves_withOnePassphrase() throws Exception
	{
		String first = plugin("checksum-plugin-1.0.0.zip");
		String second = plugin("keygen-plugin-1.0.0.zip");
		String third = plugin("console-plugin-1.0.0.zip");

		int exitCode = runWithStdin(PASSPHRASE + "\n", "sign-openpgp", "--in", first, "--in",
			second, "--in", third, "--secret-key", secretKeyFile(), "--key", subkey,
			"--passphrase-stdin");

		assertEquals(0, exitCode, err);
		String[] lines = out.strip().split("\n");
		assertEquals(3, lines.length, out);
		String[] files = { first, second, third };
		for (int index = 0; index < files.length; index++)
		{
			assertTrue(lines[index].startsWith("signed: " + files[index] + ".asc by "
				+ ThrowawayOpenPgpKeys.fingerprintOf(key) + " (subkey " + subkey + "), created "),
				out);
			assertEquals(0, run("verify-openpgp", "--in", files[index], "--signature",
				files[index] + ".asc", "--key", publicKeyFile()), out + err);
		}
	}

	/** One {@code --signature} cannot name the signatures of several files */
	@Test
	void severalFiles_withSignature_exitWithTwo_andNothingIsSigned() throws Exception
	{
		String first = plugin("checksum-plugin-1.0.0.zip");
		String second = plugin("keygen-plugin-1.0.0.zip");

		int exitCode = runWithStdin(PASSPHRASE + "\n", "sign-openpgp", "--in", first, "--in",
			second, "--secret-key", secretKeyFile(), "--key", subkey, "--signature",
			directory.resolve("plugins.asc").toString(), "--passphrase-stdin");

		assertEquals(2, exitCode, out);
		assertTrue(err.contains("--signature names one signature, so it takes one --in, not 2"),
			err);
		assertFalse(Files.exists(Path.of(first + ".asc")));
		assertFalse(Files.exists(Path.of(second + ".asc")));
		assertFalse(Files.exists(directory.resolve("plugins.asc")));
	}

	/**
	 * Every file is looked for before the first is signed, so a missing one leaves no partial set
	 * of signatures
	 */
	@Test
	void severalFiles_oneOfThemMissing_exitWithTwo_andNothingIsSigned() throws Exception
	{
		String first = plugin("checksum-plugin-1.0.0.zip");
		String missing = directory.resolve("keygen-plugin-1.0.0.zip").toString();

		int exitCode = runWithStdin(PASSPHRASE + "\n", "sign-openpgp", "--in", first, "--in",
			missing, "--secret-key", secretKeyFile(), "--key", subkey, "--passphrase-stdin");

		assertEquals(2, exitCode, out);
		assertTrue(err.contains(missing + " is not a file"), err);
		assertFalse(Files.exists(Path.of(first + ".asc")), "the file before it is not signed");
	}

	/** A passphrase that does not open the key is found at the first file, before any is signed */
	@Test
	void severalFiles_withAWrongPassphrase_exitWithOne_andNothingIsSigned() throws Exception
	{
		String first = plugin("checksum-plugin-1.0.0.zip");
		String second = plugin("keygen-plugin-1.0.0.zip");

		int exitCode = runWithStdin("another-" + UUID.randomUUID() + "\n", "sign-openpgp", "--in",
			first, "--in", second, "--secret-key", secretKeyFile(), "--key", subkey,
			"--passphrase-stdin");

		assertEquals(1, exitCode, out);
		assertTrue(err.contains("the passphrase does not open the secret key of " + subkey), err);
		assertFalse(Files.exists(Path.of(first + ".asc")));
		assertFalse(Files.exists(Path.of(second + ".asc")));
	}

	@Test
	void noKeySource_exitsWithTwo_andNamesBoth() throws Exception
	{
		String plugin = plugin();

		int exitCode = runWithStdin(PASSPHRASE + "\n", "sign-openpgp", "--in", plugin, "--key",
			subkey, "--passphrase-stdin");

		assertEquals(2, exitCode, out);
		assertTrue(err.contains("--secret-key") && err.contains("--gnupg-home"), err);
		assertFalse(Files.exists(Path.of(plugin + ".asc")));
	}
}
