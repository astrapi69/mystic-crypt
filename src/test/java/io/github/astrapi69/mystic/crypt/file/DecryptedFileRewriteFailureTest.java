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
package io.github.astrapi69.mystic.crypt.file;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.AbstractList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import javax.crypto.Cipher;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import io.github.astrapi69.crypt.api.algorithm.SunJCEAlgorithm;
import io.github.astrapi69.crypt.data.model.CryptModel;
import io.github.astrapi69.crypt.data.model.CryptObjectDecorator;

/**
 * The unit test class for a failed rewrite of the decrypted file in {@link FileDecryptor} and
 * {@link PBEFileDecryptor} (#272). With decorators, {@code onAfterDecrypt} reads the decrypted
 * file, strips the decorators and writes the file again. These tests let that write fail: the
 * decrypted file lies in a directory of its own, and the decorator list takes away the permission
 * to create a file there when the decryptor asks it for the decorator, which is after the read and
 * before the write. The rewrite writes into a new file beside the decrypted one, so it cannot even
 * begin.
 */
@EnabledOnOs(OS.LINUX)
public class DecryptedFileRewriteFailureTest
{

	private static final String KEY = "D1D15ED36B887AF1";

	/** a fixed salt so that separately built encryptor and decryptor models derive the same key */
	private static final byte[] SALT = { 1, 2, 3, 4, 5, 6, 7, 8 };

	private static final String CONTENT = "the quick brown fox jumps over the lazy dog";

	@TempDir
	Path temporaryDirectory;

	/** The directory of the decrypted file, in which the rewrite cannot create a file */
	private Path out;

	/** The decrypted file as the first write left it, read before the rewrite */
	private final AtomicReference<byte[]> firstWrite = new AtomicReference<>();

	private static CryptObjectDecorator<String> newDecorator()
	{
		return CryptObjectDecorator.<String> builder().prefix("<<").suffix(">>").build();
	}

	private static CryptModel<Cipher, String, String> newCryptModel()
	{
		return CryptModel.<Cipher, String, String> builder().key(KEY)
			.algorithm(SunJCEAlgorithm.PBEWithMD5AndDES).salt(SALT).build();
	}

	private static CryptModel<Cipher, String, String> newEncryptionModel()
	{
		CryptModel<Cipher, String, String> model = newCryptModel();
		model.setDecorators(List.of(newDecorator()));
		return model;
	}

	private static void setPermissions(final Path directory, final String permissions)
	{
		try
		{
			Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString(permissions));
		}
		catch (IOException exception)
		{
			throw new UncheckedIOException(exception);
		}
	}

	/**
	 * Creates the directory of the decrypted file and skips the test for a user whom a directory
	 * without the write permission does not stop, such as root
	 */
	@BeforeEach
	void setUp() throws IOException
	{
		out = Files.createDirectory(temporaryDirectory.resolve("out"));
		setPermissions(out, "r-x------");
		boolean refused = !Files.isWritable(out);
		setPermissions(out, "rwx------");
		assumeTrue(refused, "a directory without the write permission does not stop this user");
	}

	@AfterEach
	void tearDown()
	{
		setPermissions(out, "rwx------");
	}

	/**
	 * The model of a decryptor whose decorator list keeps the decrypted file as the first write
	 * left it, and then takes away the permission to create a file in its directory, when the
	 * decryptor asks it for its decorator. The list is set after the build, because the builder
	 * copies a list and would ask for the decorator while copying it.
	 */
	private CryptModel<Cipher, String, String> newDecryptionModelThatFailsTheRewrite(
		final Path decryptedFile)
	{
		CryptModel<Cipher, String, String> model = newCryptModel();
		CryptObjectDecorator<String> decorator = newDecorator();
		model.setDecorators(new AbstractList<>()
		{
			@Override
			public CryptObjectDecorator<String> get(final int index)
			{
				keepTheFirstWrite(decryptedFile);
				setPermissions(out, "r-x------");
				return decorator;
			}

			@Override
			public int size()
			{
				return 1;
			}
		});
		return model;
	}

	private void keepTheFirstWrite(final Path decryptedFile)
	{
		try
		{
			firstWrite.set(Files.readAllBytes(decryptedFile));
		}
		catch (IOException exception)
		{
			throw new UncheckedIOException(exception);
		}
	}

	private File newFileToEncrypt() throws IOException
	{
		return Files.writeString(temporaryDirectory.resolve("secret-message.txt"), CONTENT,
			StandardCharsets.UTF_8).toFile();
	}

	private File newEncryptedFile()
	{
		return temporaryDirectory.resolve("secret-message.enc").toFile();
	}

	/** The decrypted file is as the first write left it, and no other file is in its directory */
	private void assertTheDecryptedFileIsTheFirstWrite(final Path decrypted) throws IOException
	{
		assertArrayEquals(firstWrite.get(), Files.readAllBytes(decrypted));
		try (Stream<Path> files = Files.list(out))
		{
			assertEquals(List.of(decrypted), files.toList());
		}
	}

	/**
	 * A {@link PBEFileDecryptor} that deletes the encrypted file after the decryption fails with
	 * the {@link IOException} of the failed rewrite, and keeps the encrypted original as it was.
	 *
	 * @throws Exception
	 *             is thrown if an error occurs
	 */
	@Test
	public void pbeFileDecryptor_aFailedRewrite_failsTheDecryption_andKeepsTheEncryptedOriginal()
		throws Exception
	{
		File encrypted = new PBEFileEncryptor(newEncryptionModel(), newEncryptedFile())
			.encrypt(newFileToEncrypt());
		byte[] encryptedBytes = Files.readAllBytes(encrypted.toPath());
		Path decrypted = out.resolve("decrypted.txt");
		PBEFileDecryptor decryptor = new PBEFileDecryptor(
			newDecryptionModelThatFailsTheRewrite(decrypted), decrypted.toFile(),
			PBEFileDecryptor.DEFAULT_DECRYPTED_FILE_EXTENSION, true);

		assertThrows(IOException.class, () -> decryptor.decrypt(encrypted));

		assertTheDecryptedFileIsTheFirstWrite(decrypted);
		assertArrayEquals(encryptedBytes, Files.readAllBytes(encrypted.toPath()),
			"the encrypted original is kept as it was");
	}

	/**
	 * A {@link FileDecryptor} fails with the {@link IOException} of the failed rewrite.
	 *
	 * @throws Exception
	 *             is thrown if an error occurs
	 */
	@Test
	public void fileDecryptor_aFailedRewrite_failsTheDecryption() throws Exception
	{
		File encrypted = new FileEncryptor(newEncryptionModel(), newEncryptedFile())
			.encrypt(newFileToEncrypt());
		Path decrypted = out.resolve("decrypted.txt");
		FileDecryptor decryptor = new FileDecryptor(
			newDecryptionModelThatFailsTheRewrite(decrypted), decrypted.toFile());

		assertThrows(IOException.class, () -> decryptor.decrypt(encrypted));

		assertTheDecryptedFileIsTheFirstWrite(decrypted);
	}
}
