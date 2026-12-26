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
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.AccessDeniedException;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@link DecryptedFiles} with a padded AES cipher and a key made per run. What a damaged last block
 * and a wrong key do through the file decryptors is measured in
 * {@code FileDecryptorsWhenTheCipherRefusesTest}; here the cases around them: a decryption the
 * cipher accepts, a ciphertext the cipher cannot even take as whole blocks, a ciphertext that
 * cannot be read, a target that cannot be replaced, and a new file that cannot be deleted after the
 * decryption failed
 */
class DecryptedFilesTest
{

	private static final String TRANSFORMATION = "AES/CBC/PKCS5Padding";

	/** More than one copy buffer of {@link InputStream#transferTo}, and not a whole AES block */
	private static final int PLAINTEXT_LENGTH = 3 * 16384 + 5;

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
		plaintext = new byte[PLAINTEXT_LENGTH];
		new SecureRandom().nextBytes(plaintext);
	}

	private Cipher cipher(final int mode) throws GeneralSecurityException
	{
		Cipher cipher = Cipher.getInstance(TRANSFORMATION);
		cipher.init(mode, key, iv);
		return cipher;
	}

	private byte[] ciphertext() throws GeneralSecurityException
	{
		return cipher(Cipher.ENCRYPT_MODE).doFinal(plaintext);
	}

	/** The files of the directory that a decryption writes into before it moves them */
	private List<Path> partialFiles() throws IOException
	{
		try (Stream<Path> files = Files.list(directory))
		{
			return files.filter(file -> file.getFileName().toString().endsWith(".partial"))
				.toList();
		}
	}

	@Test
	void write_ofACiphertextTheCipherAccepts_writesThePlaintext() throws Exception
	{
		File decrypted = directory.resolve("plain.decrypted").toFile();

		DecryptedFiles.write(new ByteArrayInputStream(ciphertext()), cipher(Cipher.DECRYPT_MODE),
			decrypted, directory.resolve("plain.enc").toFile());

		assertArrayEquals(plaintext, Files.readAllBytes(decrypted.toPath()));
		assertEquals(List.of(), partialFiles());
	}

	/**
	 * A ciphertext cut short is no whole number of blocks: the cipher refuses it with an
	 * {@link IllegalBlockSizeException}, which is reported as a refusal too
	 */
	@Test
	void write_ofACiphertextCutShort_isRefused_andLeavesNoFileBehind() throws Exception
	{
		byte[] ciphertext = ciphertext();
		byte[] cutShort = Arrays.copyOf(ciphertext, ciphertext.length - 1);
		File encrypted = directory.resolve("plain.enc").toFile();
		File decrypted = directory.resolve("plain.decrypted").toFile();

		IOException refusal = assertThrows(IOException.class,
			() -> DecryptedFiles.write(new ByteArrayInputStream(cutShort),
				cipher(Cipher.DECRYPT_MODE), decrypted, encrypted));

		assertInstanceOf(IllegalBlockSizeException.class, refusal.getCause());
		assertTrue(refusal.getMessage().startsWith(encrypted + " does not decrypt"),
			refusal.getMessage());
		assertFalse(decrypted.exists());
		assertEquals(List.of(), partialFiles());
	}

	/**
	 * A ciphertext that cannot be read to its end is no refusal of the cipher: its exception is
	 * reported as it is, and the part already written is deleted
	 */
	@Test
	void write_ofACiphertextThatCannotBeRead_reportsItsException_andLeavesNoFileBehind()
		throws Exception
	{
		IOException unreadable = new IOException("the disk went away");
		InputStream ciphertext = new ByteArrayInputStream(ciphertext());
		InputStream breaksOff = new InputStream()
		{
			@Override
			public int read() throws IOException
			{
				throw unreadable;
			}

			@Override
			public int read(final byte[] buffer, final int offset, final int length)
				throws IOException
			{
				if (ciphertext.available() < PLAINTEXT_LENGTH / 2)
				{
					throw unreadable;
				}
				return ciphertext.read(buffer, offset, Math.min(length, 4096));
			}
		};
		File decrypted = directory.resolve("plain.decrypted").toFile();

		IOException reported = assertThrows(IOException.class, () -> DecryptedFiles.write(breaksOff,
			cipher(Cipher.DECRYPT_MODE), decrypted, directory.resolve("plain.enc").toFile()));

		assertSame(unreadable, reported);
		assertFalse(decrypted.exists());
		assertEquals(List.of(), partialFiles());
	}

	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void write_toANewTarget_givesItToItsOwnerAlone() throws Exception
	{
		Path decrypted = directory.resolve("plain.decrypted");

		DecryptedFiles.write(new ByteArrayInputStream(ciphertext()), cipher(Cipher.DECRYPT_MODE),
			decrypted.toFile(), directory.resolve("plain.enc").toFile());

		assertEquals(PosixFilePermissions.fromString("rw-------"),
			Files.getPosixFilePermissions(decrypted));
	}

	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void write_toAReadOnlyTarget_isRefused_andLeavesItAsItWas() throws Exception
	{
		Path decrypted = Files.write(directory.resolve("plain.decrypted"), new byte[] { 1, 2, 3 });
		Files.setPosixFilePermissions(decrypted, PosixFilePermissions.fromString("r--------"));

		assertThrows(AccessDeniedException.class,
			() -> DecryptedFiles.write(new ByteArrayInputStream(ciphertext()),
				cipher(Cipher.DECRYPT_MODE), decrypted.toFile(),
				directory.resolve("plain.enc").toFile()));

		assertArrayEquals(new byte[] { 1, 2, 3 }, Files.readAllBytes(decrypted));
		assertEquals(List.of(), partialFiles());
	}

	@Test
	void write_ofARefusedDecryption_leavesATargetThatWasThereAsItWas() throws Exception
	{
		byte[] ciphertext = ciphertext();
		byte[] cutShort = Arrays.copyOf(ciphertext, ciphertext.length - 1);
		Path decrypted = Files.write(directory.resolve("plain.decrypted"), new byte[] { 1, 2, 3 });

		assertThrows(IOException.class,
			() -> DecryptedFiles.write(new ByteArrayInputStream(cutShort),
				cipher(Cipher.DECRYPT_MODE), decrypted.toFile(),
				directory.resolve("plain.enc").toFile()));

		assertArrayEquals(new byte[] { 1, 2, 3 }, Files.readAllBytes(decrypted));
		assertEquals(List.of(), partialFiles());
	}

	@Test
	void write_ofACiphertextStreamThatFailsUnchecked_leavesTheTargetAsItWas() throws Exception
	{
		IllegalStateException broken = new IllegalStateException("the stream is broken");
		InputStream failsUnchecked = new InputStream()
		{
			@Override
			public int read()
			{
				throw broken;
			}
		};
		Path decrypted = Files.write(directory.resolve("plain.decrypted"), new byte[] { 1, 2, 3 });

		IllegalStateException reported = assertThrows(IllegalStateException.class,
			() -> DecryptedFiles.write(failsUnchecked, cipher(Cipher.DECRYPT_MODE),
				decrypted.toFile(), directory.resolve("plain.enc").toFile()));

		assertSame(broken, reported);
		assertArrayEquals(new byte[] { 1, 2, 3 }, Files.readAllBytes(decrypted));
		assertEquals(List.of(), partialFiles());
	}

	/**
	 * A target that cannot be replaced, here a directory, stays as it is: the exception of the move
	 * is reported, and the new file is deleted
	 */
	@Test
	void write_toATargetThatCannotBeReplaced_reportsItsException_andLeavesTheTargetAlone()
		throws Exception
	{
		File directoryAsTarget = Files.createDirectory(directory.resolve("plain.decrypted"))
			.toFile();

		assertThrows(FileSystemException.class,
			() -> DecryptedFiles.write(new ByteArrayInputStream(ciphertext()),
				cipher(Cipher.DECRYPT_MODE), directoryAsTarget,
				directory.resolve("plain.enc").toFile()));

		assertTrue(directoryAsTarget.isDirectory());
		assertEquals(List.of(), partialFiles());
	}

	/** A pipe is refused before anything is decrypted: a move would put a file in its place */
	@Test
	@Timeout(value = 1, unit = TimeUnit.MINUTES, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "there is no mkfifo")
	void write_toAPipe_isRefused_andLeavesThePipe() throws Exception
	{
		Path pipe = directory.resolve("plain.decrypted");
		assertEquals(0,
			new ProcessBuilder("mkfifo", pipe.toString()).inheritIO().start().waitFor());

		FileSystemException refused = assertThrows(FileSystemException.class,
			() -> DecryptedFiles.write(new ByteArrayInputStream(ciphertext()),
				cipher(Cipher.DECRYPT_MODE), pipe.toFile(),
				directory.resolve("plain.enc").toFile()));

		assertEquals(
			pipe + ": neither a file nor a directory, but something like a pipe or a"
				+ " device, which the decrypted file would replace: give the name of a file",
			refused.getMessage());
		assertTrue(Files.readAttributes(pipe, BasicFileAttributes.class).isOther());
		assertEquals(List.of(), partialFiles());
	}

	/**
	 * A failed decryption whose new file cannot be deleted afterwards reports its own exception,
	 * with the failed deletion attached as suppressed. Here the ciphertext stream replaces the file
	 * being written by a directory that is not empty before it fails, which an open file allows
	 * outside Windows only
	 */
	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "Windows does not let an open file be replaced")
	void write_whoseNewFileCannotBeDeletedAfterItFailed_reportsItsException_withTheDeletionSuppressed()
		throws Exception
	{
		IOException unreadable = new IOException("the disk went away");
		InputStream replacesTheNewFile = new InputStream()
		{
			@Override
			public int read() throws IOException
			{
				Path partial = partialFiles().get(0);
				Files.delete(partial);
				Files.createDirectory(partial);
				Files.createFile(partial.resolve("in-the-way"));
				throw unreadable;
			}
		};

		IOException reported = assertThrows(IOException.class,
			() -> DecryptedFiles.write(replacesTheNewFile, cipher(Cipher.DECRYPT_MODE),
				directory.resolve("plain.decrypted").toFile(),
				directory.resolve("plain.enc").toFile()));

		assertSame(unreadable, reported);
		assertEquals(1, reported.getSuppressed().length);
		assertInstanceOf(DirectoryNotEmptyException.class, reported.getSuppressed()[0]);
		assertTrue(Files.isDirectory(partialFiles().get(0)));
	}
}
