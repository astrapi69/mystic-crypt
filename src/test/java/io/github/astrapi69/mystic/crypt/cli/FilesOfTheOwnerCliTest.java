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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.crypt.api.algorithm.key.KeyPairGeneratorAlgorithm;
import io.github.astrapi69.crypt.data.factory.KeyPairFactory;

/**
 * Who can read what the commands write: a private key, a key store, shares, a rebuilt secret and a
 * decrypted file belong to the one who ran the command
 */
@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
class FilesOfTheOwnerCliTest extends AbstractCliTest
{

	private static final String OWNER_ALONE = "rw-------";

	private static final String GROUP_READS = "rw-r-----";

	private static final String EVERYBODY_READS = "rw-r--r--";

	private static final byte[] BEFORE = { 1, 2, 3, 4 };

	@TempDir
	Path directory;

	private String written;

	@BeforeEach
	void nameTheFile()
	{
		written = inTheDirectory("written");
	}

	private String inTheDirectory(final String name)
	{
		return directory.resolve(name).toString();
	}

	private String prepared(final String name, final byte[] content) throws IOException
	{
		return Files.write(directory.resolve(name), content).toString();
	}

	private void prepareWritten(final String permissions) throws IOException
	{
		prepared("written", BEFORE);
		Files.setPosixFilePermissions(Path.of(written),
			PosixFilePermissions.fromString(permissions));
	}

	private static String permissionsOf(final String file) throws IOException
	{
		return PosixFilePermissions.toString(Files.getPosixFilePermissions(Path.of(file)));
	}

	private void assertWritten() throws IOException
	{
		assertFalse(Arrays.equals(BEFORE, Files.readAllBytes(Path.of(written))),
			"the command left the file as it was");
	}

	private void succeeds(final String stdin, final String... arguments)
	{
		assertEquals(0, runWithStdin(stdin, arguments), err);
	}

	private String privateKeyInDer() throws Exception
	{
		return prepared("key.der", KeyPairFactory.newKeyPair(KeyPairGeneratorAlgorithm.RSA, 2048)
			.getPrivate().getEncoded());
	}

	/** The commands that write a private key without a password around it */
	enum KeyWriter
	{
		KEYGEN, CONVERT_TO_DER, CONVERT_TO_PEM, DER2PEM, KEYX_NEW
	}

	private void write(final KeyWriter command) throws Exception
	{
		switch (command)
		{
			case KEYGEN -> succeeds("", "keygen", "-a", "RSA", "-s", "2048", "--out-private",
				written, "--out-public", inTheDirectory("public.pem"));
			case CONVERT_TO_DER -> succeeds("", "convert", "--in", privateKeyInDer(), "--to", "der",
				"--out", written);
			case CONVERT_TO_PEM -> succeeds("", "convert", "--in", privateKeyInDer(), "--to", "pem",
				"--out", written);
			case DER2PEM -> succeeds("", "der2pem", "--in", privateKeyInDer(), "--out", written);
			case KEYX_NEW -> succeeds("", "keyx", "new", "-k", written, "-p",
				inTheDirectory("exchange.pub"));
		}
	}

	@ParameterizedTest
	@EnumSource(KeyWriter.class)
	@DisplayName("a new private key file is its owner's alone")
	void aNewPrivateKeyFile(final KeyWriter command) throws Exception
	{
		write(command);

		assertEquals(OWNER_ALONE, permissionsOf(written));
	}

	@ParameterizedTest
	@EnumSource(KeyWriter.class)
	@DisplayName("a private key written over a file everybody reads is its owner's alone")
	void aPrivateKeyOverAFileEverybodyReads(final KeyWriter command) throws Exception
	{
		prepareWritten(EVERYBODY_READS);

		write(command);

		assertWritten();
		assertEquals(OWNER_ALONE, permissionsOf(written));
	}

	@Test
	@DisplayName("a private key der2pem prints is in no temporary file on the way")
	void aPrintedPrivateKey_isInNoTemporaryFile() throws Exception
	{
		Path out = directory.resolve("stdout");
		Path err = directory.resolve("stderr");
		Process command = new ProcessBuilder(
			Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-Xmx128m",
			"-Djava.io.tmpdir=" + inTheDirectory("no-such-directory"), "-cp",
			System.getProperty("java.class.path"), MysticCryptCli.class.getName(), "der2pem",
			"--in", privateKeyInDer()).redirectOutput(out.toFile()).redirectError(err.toFile())
				.start();
		assertTrue(command.waitFor(2, TimeUnit.MINUTES), "the run must end within two minutes");

		assertEquals(0, command.exitValue(), Files.readString(err));
		assertTrue(Files.readString(out).startsWith("-----BEGIN RSA PRIVATE KEY-----"),
			"the key was not printed");
	}

	/** The commands that write something else that is the user's alone */
	enum SecretWriter
	{
		SHARE_SPLIT, SHARE_COMBINE, DECRYPT
	}

	private void write(final SecretWriter command) throws Exception
	{
		switch (command)
		{
			case SHARE_SPLIT -> split(written);
			case SHARE_COMBINE -> {
				split(inTheDirectory("shares"));
				succeeds("", "share", "combine", "--file", inTheDirectory("shares"), "-o", written);
			}
			case DECRYPT -> {
				succeeds(PASSPHRASE + "\n", "encrypt", "-i", prepared("plain", new byte[] { 9, 8 }),
					"-o", inTheDirectory("encrypted"), "--passphrase-stdin");
				succeeds(PASSPHRASE + "\n", "decrypt", "-i", inTheDirectory("encrypted"), "-o",
					written, "--passphrase-stdin");
			}
		}
	}

	private void split(final String shares)
	{
		succeeds(PASSWORD + "\n", "share", "split", "-t", "2", "-n", "3", "--secret-stdin", "-o",
			shares);
	}

	@ParameterizedTest
	@EnumSource(SecretWriter.class)
	@DisplayName("a new file with a secret in it is its owner's alone")
	void aNewFileWithASecret(final SecretWriter command) throws Exception
	{
		write(command);

		assertEquals(OWNER_ALONE, permissionsOf(written));
	}

	@ParameterizedTest
	@EnumSource(SecretWriter.class)
	@DisplayName("a secret written over a file others read is its owner's alone")
	void aSecretOverAFile(final SecretWriter command) throws Exception
	{
		prepareWritten(GROUP_READS);

		write(command);

		assertWritten();
		assertEquals(OWNER_ALONE, permissionsOf(written));
	}

	private void createKeyStore()
	{
		succeeds(PASSWORD + "\n", "keystore", "create", "--file", written, "--password-stdin");
	}

	@Test
	@DisplayName("a new key store is its owner's alone")
	void aNewKeyStore() throws Exception
	{
		createKeyStore();

		assertEquals(OWNER_ALONE, permissionsOf(written));
	}

	@ParameterizedTest
	@ValueSource(strings = { OWNER_ALONE, GROUP_READS, EVERYBODY_READS })
	@DisplayName("a key store that is changed keeps the permissions its owner gave it")
	void aChangedKeyStore(final String given) throws Exception
	{
		createKeyStore();
		Files.setPosixFilePermissions(Path.of(written), PosixFilePermissions.fromString(given));

		succeeds(PASSWORD + "\n", "keystore", "add-keypair", "--file", written, "--password-stdin",
			"--alias", "one", "--key-size", "2048");

		assertEquals(given, permissionsOf(written));
		succeeds(PASSWORD + "\n", "keystore", "list", "--file", written, "--password-stdin");
		assertTrue(out.contains("1 entries"), out);
	}

	@Test
	@DisplayName("a public key and an encrypted file are written as every other file is")
	void whatEverybodyMayRead_isWrittenAsBefore() throws Exception
	{
		String ordinary = permissionsOf(prepared("ordinary", new byte[0]));

		write(KeyWriter.KEYGEN);
		write(SecretWriter.DECRYPT);
		succeeds("", "convert", "--in", inTheDirectory("public.pem"), "--to", "der", "--out",
			inTheDirectory("public.der"));

		assertEquals(ordinary, permissionsOf(inTheDirectory("public.pem")));
		assertEquals(ordinary, permissionsOf(inTheDirectory("public.der")));
		assertEquals(ordinary, permissionsOf(inTheDirectory("encrypted")));
	}
}
