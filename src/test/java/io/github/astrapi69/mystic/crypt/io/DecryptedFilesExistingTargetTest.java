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
package io.github.astrapi69.mystic.crypt.io;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@link DecryptedFiles} on a target name that is already taken, by a file or by a link, with a
 * padded AES cipher and a key made per run; {@link DecryptedFiles#write} and
 * {@link DecryptedFiles#replace} alike
 */
@DisabledOnOs(value = OS.WINDOWS, disabledReason = "POSIX modes, and links need a privilege there")
class DecryptedFilesExistingTargetTest
{

	private static final String TRANSFORMATION = "AES/CBC/PKCS5Padding";

	@TempDir
	Path directory;

	private SecretKey key;

	private IvParameterSpec iv;

	private byte[] plaintext;

	@BeforeEach
	void setUp() throws GeneralSecurityException
	{
		KeyGenerator generator = KeyGenerator.getInstance("AES");
		generator.init(128);
		key = generator.generateKey();
		byte[] ivBytes = new byte[16];
		new SecureRandom().nextBytes(ivBytes);
		iv = new IvParameterSpec(ivBytes);
		plaintext = new byte[1024];
		new SecureRandom().nextBytes(plaintext);
	}

	private Cipher cipher(final int mode) throws GeneralSecurityException
	{
		Cipher cipher = Cipher.getInstance(TRANSFORMATION);
		cipher.init(mode, key, iv);
		return cipher;
	}

	private void decryptInto(final Path target) throws GeneralSecurityException, IOException
	{
		byte[] ciphertext = cipher(Cipher.ENCRYPT_MODE).doFinal(plaintext);
		DecryptedFiles.write(new ByteArrayInputStream(ciphertext), cipher(Cipher.DECRYPT_MODE),
			target.toFile(), directory.resolve("plain.enc").toFile());
	}

	@Test
	void write_toALink_replacesTheLink_andLeavesTheFileItNamedAsItWas() throws Exception
	{
		Path named = Files.write(directory.resolve("named"), new byte[] { 1, 2, 3 });
		Path link = Files.createSymbolicLink(directory.resolve("plain.decrypted"), named);

		decryptInto(link);

		assertFalse(Files.isSymbolicLink(link));
		assertArrayEquals(plaintext, Files.readAllBytes(link));
		assertArrayEquals(new byte[] { 1, 2, 3 }, Files.readAllBytes(named));
	}

	@Test
	void write_toAFileThatIsThere_replacesItByANewFileOfItsOwnerAlone() throws Exception
	{
		Path target = Files.write(directory.resolve("plain.decrypted"), new byte[] { 1, 2, 3 });
		Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rw-rw-rw-"));

		decryptInto(target);

		assertArrayEquals(plaintext, Files.readAllBytes(target));
		assertEquals(PosixFilePermissions.fromString("rw-------"),
			Files.getPosixFilePermissions(target));
	}

	@Test
	void replace_ofAFileOthersMayRead_givesTheNewFileToItsOwnerAlone() throws Exception
	{
		Path decrypted = Files.write(directory.resolve("plain.decrypted"), new byte[] { 1, 2, 3 });
		Files.setPosixFilePermissions(decrypted, PosixFilePermissions.fromString("rw-rw-rw-"));

		DecryptedFiles.replace(decrypted.toFile(), plaintext);

		assertArrayEquals(plaintext, Files.readAllBytes(decrypted));
		assertEquals(PosixFilePermissions.fromString("rw-------"),
			Files.getPosixFilePermissions(decrypted));
	}

	@Test
	void replace_ofALink_replacesTheLink_andLeavesTheFileItNamedAsItWas() throws Exception
	{
		Path named = Files.write(directory.resolve("named"), new byte[] { 1, 2, 3 });
		Path link = Files.createSymbolicLink(directory.resolve("plain.decrypted"), named);

		DecryptedFiles.replace(link.toFile(), plaintext);

		assertFalse(Files.isSymbolicLink(link));
		assertArrayEquals(plaintext, Files.readAllBytes(link));
		assertArrayEquals(new byte[] { 1, 2, 3 }, Files.readAllBytes(named));
	}
}
