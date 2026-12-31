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

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Stream;

import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.crypt.api.algorithm.key.KeyPairGeneratorAlgorithm;
import io.github.astrapi69.crypt.data.factory.KeyPairFactory;
import io.github.astrapi69.mystic.crypt.key.KeyFileWriter;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;
import io.github.astrapi69.mystic.crypt.provider.SecurityProviderSupport;

/**
 * What a command that opens a private key or a key store says when other accounts can read the
 * file: one line on standard error with the command that changes it, and nothing else is different
 */
@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
class KeyFilesOthersCanReadCommandTest extends AbstractCliTest
{

	private static KeyPair rsa;

	private static KeyPair ed25519;

	private static OpenPGPKey openPgp;

	private static String signingSubkey;

	@TempDir
	Path directory;

	@BeforeAll
	static void makeTheKeys() throws Exception
	{
		SecurityProviderSupport.ensureBouncyCastle();
		rsa = KeyPairFactory.newKeyPair(KeyPairGeneratorAlgorithm.RSA, 2048);
		ed25519 = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
		openPgp = ThrowawayOpenPgpKeys.ed25519WithExpiringSubkeys("Signer <signer@example.org>",
			Instant.now().minus(1, ChronoUnit.DAYS), PASSPHRASE.toCharArray(),
			ChronoUnit.WEEKS.getDuration().toSeconds());
		signingSubkey = openPgp.getKeys().stream().filter(component -> !component.isPrimaryKey())
			.map(component -> HexFormat.of().withUpperCase()
				.formatHex(component.getPGPPublicKey().getFingerprint()))
			.findFirst().orElseThrow();
	}

	/** A file a command opens, and how the command is called */
	record Opened(Path file, String stdin, List<String> arguments) {

		static Opened by(final Path file, final String stdin, final String... arguments)
		{
			return new Opened(file, stdin, List.of(arguments));
		}
	}

	/** Makes the file and what else the command needs */
	@FunctionalInterface
	interface Preparation
	{
		Opened in(KeyFilesOthersCanReadCommandTest test) throws Exception;
	}

	static Stream<Arguments> commandsThatOpenAPrivateKey()
	{
		return Stream.of(//
			command("keystore list", test -> test.keyStore("list")),
			command("keystore add-keypair",
				test -> test.keyStore("add-keypair", "--alias", "another")),
			command("keystore import-cert",
				test -> test.keyStore("import-cert", "--alias", "another", "--certificate",
					test.certificate().toString())),
			command("keystore export-cert",
				test -> test.keyStore("export-cert", "--alias", "first", "--out",
					test.path("exported.pem"))),
			command("keystore delete", test -> test.keyStore("delete", "--alias", "first")),
			command("sign with an RSA key",
				test -> test.sign("SHA256withRSA", test.pem(rsa.getPrivate()))),
			command("sign with an Ed25519 key",
				test -> test.sign("Ed25519", test.pem(ed25519.getPrivate()))),
			command("sign with a DER file",
				test -> test.sign("SHA256withRSA", test.der(rsa.getPrivate()))),
			command("sign-openpgp --secret-key", KeyFilesOthersCanReadCommandTest::signOpenPgp),
			command("release-key add-subkey", KeyFilesOthersCanReadCommandTest::addSubkey),
			command("release-key extend-subkey", KeyFilesOthersCanReadCommandTest::extendSubkey),
			command("release-key revoke-subkey", KeyFilesOthersCanReadCommandTest::revokeSubkey),
			command("release-key copy-secret", KeyFilesOthersCanReadCommandTest::copySecret),
			command("release-key revocation-certificate",
				KeyFilesOthersCanReadCommandTest::revocationCertificate),
			command("keyx receive", KeyFilesOthersCanReadCommandTest::receive),
			command("convert a private key", test -> {
				Path key = test.pem(rsa.getPrivate());
				return Opened.by(key, "", "convert", "--in", key.toString(), "--to", "pkcs8");
			}), //
			command("convert --describe of a private key", test -> {
				Path key = test.pem(rsa.getPrivate());
				return Opened.by(key, "", "convert", "--in", key.toString(), "--describe");
			}), //
			command("der2pem", test -> {
				Path key = test.der(rsa.getPrivate());
				return Opened.by(key, "", "der2pem", "--in", key.toString());
			}));
	}

	static Stream<Arguments> commandsThatOpenSomethingPublic()
	{
		return Stream.of(//
			command("convert a public key", test -> {
				Path key = test.file("public.pem", KeyFileWriter.toPem(rsa.getPublic()));
				return Opened.by(key, "", "convert", "--in", key.toString(), "--to", "pem");
			}), //
			command("convert a certificate", test -> {
				Path certificate = test.certificate();
				return Opened.by(certificate, "", "convert", "--in", certificate.toString(), "--to",
					"pem");
			}), //
			command("sign a file others can read", test -> {
				Path key = test.pem(rsa.getPrivate());
				give(key, "rw-------");
				Opened signing = test.sign("SHA256withRSA", key);
				return new Opened(test.directory.resolve("document"), "", signing.arguments());
			}));
	}

	private static Arguments command(final String name, final Preparation preparation)
	{
		return Arguments.of(name, preparation);
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("commandsThatOpenAPrivateKey")
	void aFileOthersCanRead_isNamedOnce_withTheCommandThatChangesIt(final String name,
		final Preparation preparation) throws Exception
	{
		for (String permissions : List.of("rw-r--r--", "rw-r-----", "rw----r--"))
		{
			Opened opened = preparation.in(this);
			give(opened.file(), permissions);

			int exitCode = runWithStdin(opened.stdin(), opened.arguments().toArray(String[]::new));

			assertEquals(0, exitCode, err);
			assertEquals(
				List.of("warning: other accounts can read '" + opened.file() + "' (" + permissions
					+ "); to keep it to yourself run: chmod 600 '" + opened.file() + "'"),
				warnings());
			assertEquals(permissions, permissionsOf(opened.file()), "the command changes nothing");
		}
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("commandsThatOpenAPrivateKey")
	void aFileOnlyItsOwnerCanRead_isNotMentioned(final String name, final Preparation preparation)
		throws Exception
	{
		for (String permissions : List.of("rw-------", "rw--w--w-"))
		{
			Opened opened = preparation.in(this);
			give(opened.file(), permissions);

			int exitCode = runWithStdin(opened.stdin(), opened.arguments().toArray(String[]::new));

			assertEquals(0, exitCode, err);
			assertEquals(List.of(), warnings());
		}
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("commandsThatOpenSomethingPublic")
	void aFileThatIsNoSecret_isNotMentioned(final String name, final Preparation preparation)
		throws Exception
	{
		Opened opened = preparation.in(this);
		give(opened.file(), "rw-r--r--");

		int exitCode = runWithStdin(opened.stdin(), opened.arguments().toArray(String[]::new));

		assertEquals(0, exitCode, err);
		assertEquals(List.of(), warnings());
	}

	@ParameterizedTest(name = "{0}")
	@CsvSource(quoteCharacter = '"', value = { //
			"a blank, my key.pem, 'my key.pem'", //
			"a quote, it's.pem, 'it'\\''s.pem'", //
			"what a shell would run, $(id);.pem, '$(id);.pem'" })
	void theName_isQuotedForTheShell(final String name, final String fileName,
		final String quotedFileName) throws Exception
	{
		Path key = file(fileName, KeyFileWriter.toPem(rsa.getPrivate(), false));
		give(key, "rw-r--r--");

		assertEquals(0, run("convert", "--in", key.toString(), "--describe"), err);

		String quoted = "'" + directory + "/" + quotedFileName.substring(1);
		assertEquals(List.of("warning: other accounts can read " + quoted
			+ " (rw-r--r--); to keep it to yourself run: chmod 600 " + quoted), warnings());
	}

	@Test
	void aControlCharacterInTheName_isNotSentToTheTerminal() throws Exception
	{
		Path key = file("two\nlines.pem", KeyFileWriter.toPem(rsa.getPrivate(), false));
		give(key, "rw-r--r--");

		assertEquals(0, run("convert", "--in", key.toString(), "--describe"), err);

		String shown = "'" + directory + "/two?lines.pem'";
		assertEquals(List.of("warning: other accounts can read " + shown
			+ " (rw-r--r--); to keep it to yourself run: chmod 600 " + shown), warnings());
	}

	/** The key comes from a file, but the command was given a descriptor and no name to change */
	@Test
	@EnabledOnOs(value = OS.LINUX, disabledReason = "/dev/stdin is a link to the open file there")
	void aKeyOnStandardInput_isNotMentioned() throws Exception
	{
		Path key = pem(rsa.getPrivate());
		give(key, "rw-r--r--");
		Opened signing = sign("SHA256withRSA", Path.of("/dev/stdin"));

		SeparateJvm.Answer answer = SeparateJvm.run(directory.toFile(), 64, key.toFile(),
			signing.arguments().toArray(String[]::new));

		assertEquals(0, answer.exitCode(), answer.err());
		assertEquals(List.of(), warningsIn(answer.err()));
	}

	private Opened keyStore(final String subcommand, final String... options) throws Exception
	{
		String file = path("keys.p12");
		Files.deleteIfExists(Path.of(file));
		assertEquals(0,
			runWithStdin(PASSWORD + "\n", "keystore", "create", "--file", file, "--password-stdin"),
			err);
		assertEquals(0, runWithStdin(PASSWORD + "\n", "keystore", "add-keypair", "--file", file,
			"--password-stdin", "--alias", "first"), err);
		return new Opened(Path.of(file), PASSWORD + "\n",
			Stream.concat(Stream.of("keystore", subcommand, "--file", file, "--password-stdin"),
				Stream.of(options)).toList());
	}

	private Opened sign(final String algorithm, final Path key) throws IOException
	{
		Path document = file("document", "what is signed");
		return Opened.by(key, "", "sign", "--algorithm", algorithm, "--key", key.toString(), "--in",
			document.toString(), "--signature", path("signature"));
	}

	private Opened signOpenPgp() throws IOException
	{
		Path key = file("secret.asc", openPgp.toAsciiArmoredString());
		return Opened.by(key, PASSPHRASE + "\n", "sign-openpgp", "--in",
			file("first.zip", "one").toString(), "--in", file("second.zip", "two").toString(),
			"--secret-key", key.toString(), "--key", signingSubkey, "--passphrase-stdin");
	}

	private Opened addSubkey() throws IOException
	{
		Path key = file("primary.asc", openPgp.toAsciiArmoredString());
		Files.deleteIfExists(directory.resolve("subkey.asc"));
		return Opened.by(key, PASSPHRASE + "\n", "release-key", "add-subkey", "--secret-key",
			key.toString(), "--key",
			HexFormat.of().withUpperCase().formatHex(openPgp.getFingerprint()), "--out",
			path("subkey.asc"), "--expires", "2100-01-01", "--algorithm", "ed25519",
			"--passphrase-stdin");
	}

	private Opened extendSubkey() throws IOException
	{
		Path key = file("primary.asc", openPgp.toAsciiArmoredString());
		Files.deleteIfExists(directory.resolve("extended.asc"));
		return Opened.by(key, PASSPHRASE + "\n", "release-key", "extend-subkey", "--secret-key",
			key.toString(), "--certificate",
			file("public.asc", openPgp.toCertificate().toAsciiArmoredString()).toString(),
			"--subkey", signingSubkey, "--expires", "2100-01-01", "--out", path("extended.asc"),
			"--passphrase-stdin");
	}

	private Opened revokeSubkey() throws IOException
	{
		Path key = file("primary.asc", openPgp.toAsciiArmoredString());
		Files.deleteIfExists(directory.resolve("revoked.asc"));
		return Opened.by(key, PASSPHRASE + "\n", "release-key", "revoke-subkey", "--secret-key",
			key.toString(), "--certificate",
			file("public.asc", openPgp.toCertificate().toAsciiArmoredString()).toString(),
			"--subkey", signingSubkey, "--out", path("revoked.asc"), "--passphrase-stdin");
	}

	private Opened revocationCertificate() throws IOException
	{
		Path key = file("primary.asc", openPgp.toAsciiArmoredString());
		Files.deleteIfExists(directory.resolve("revoke.asc"));
		return Opened.by(key, PASSPHRASE + "\n", "release-key", "revocation-certificate",
			"--secret-key", key.toString(), "--key",
			HexFormat.of().withUpperCase().formatHex(openPgp.getFingerprint()), "--out",
			path("revoke.asc"), "--passphrase-stdin");
	}

	private Opened copySecret() throws IOException
	{
		Path key = file("primary.asc", openPgp.toAsciiArmoredString());
		Files.deleteIfExists(directory.resolve("copy.asc"));
		return Opened.by(key, PASSPHRASE + "\n", "release-key", "copy-secret", "--secret-key",
			key.toString(), "--key", signingSubkey, "--out", path("copy.asc"), "--same-passphrase",
			"--passphrase-stdin");
	}

	private Opened receive() throws Exception
	{
		String key = path("own.key");
		assertEquals(0, run("keyx", "new", "--key", key, "--public", path("own.pub")), err);
		assertEquals(0,
			run("keyx", "send", "--recipient", path("own.pub"), "--out", path("handshake")), err);
		return Opened.by(Path.of(key), "", "keyx", "receive", "--key", key, "--handshake",
			path("handshake"));
	}

	private Path certificate() throws Exception
	{
		Opened store = keyStore("list");
		assertEquals(0,
			runWithStdin(PASSWORD + "\n", "keystore", "export-cert", "--file",
				store.file().toString(), "--password-stdin", "--alias", "first", "--out",
				path("certificate.pem")),
			err);
		return directory.resolve("certificate.pem");
	}

	private Path pem(final PrivateKey privateKey) throws IOException
	{
		return file("private.pem", KeyFileWriter.toPem(privateKey, false));
	}

	private Path der(final PrivateKey privateKey) throws IOException
	{
		return Files.write(directory.resolve("private.der"), KeyFileWriter.toPkcs8(privateKey));
	}

	private Path file(final String name, final String content) throws IOException
	{
		return Files.writeString(directory.resolve(name), content, StandardCharsets.UTF_8);
	}

	private String path(final String name)
	{
		return new File(directory.toFile(), name).getPath();
	}

	private static void give(final Path file, final String permissions) throws IOException
	{
		Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(permissions));
	}

	private static String permissionsOf(final Path file) throws IOException
	{
		return PosixFilePermissions.toString(Files.getPosixFilePermissions(file));
	}

	private List<String> warnings()
	{
		return warningsIn(err);
	}

	private static List<String> warningsIn(final String standardError)
	{
		return standardError.lines().filter(line -> line.startsWith("warning:")).toList();
	}
}
