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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.AbstractList;
import java.util.List;

import javax.crypto.Cipher;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import io.github.astrapi69.crypt.api.algorithm.SunJCEAlgorithm;
import io.github.astrapi69.crypt.data.model.CryptModel;
import io.github.astrapi69.crypt.data.model.CryptObjectDecorator;

/**
 * What {@link FileDecryptor} and {@link PBEFileDecryptor} write when the decrypted file is replaced
 * by a symbolic link while they strip the decorators. With decorators, {@code onAfterDecrypt} reads
 * the decrypted file, strips the decorators and writes the file again; the decorator list of these
 * tests replaces the decrypted file by a link to another file when the decryptor asks it for the
 * decorator, which is after the read and before the write.
 */
@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a symbolic link there needs a privilege")
class DecryptedFileRewriteLinkTest
{

	private static final String KEY = "D1D15ED36B887AF1";

	/** a fixed salt so that separately built encryptor and decryptor models derive the same key */
	private static final byte[] SALT = { 1, 2, 3, 4, 5, 6, 7, 8 };

	private static final String CONTENT = "the quick brown fox jumps over the lazy dog";

	private static final String NAMED_CONTENT = "the file the link names";

	@TempDir
	Path directory;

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

	/**
	 * The model of a decryptor whose decorator list replaces the given decrypted file by a link to
	 * the given file when the decryptor asks it for its decorator. The list is set after the build,
	 * because the builder copies a list and would ask for the decorator while copying it.
	 */
	private static CryptModel<Cipher, String, String> newDecryptionModelThatLinks(
		final Path decryptedFile, final Path named)
	{
		CryptModel<Cipher, String, String> model = newCryptModel();
		CryptObjectDecorator<String> decorator = newDecorator();
		model.setDecorators(new AbstractList<>()
		{
			@Override
			public CryptObjectDecorator<String> get(final int index)
			{
				replaceByLink(decryptedFile, named);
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

	private static void replaceByLink(final Path file, final Path named)
	{
		try
		{
			Files.delete(file);
			Files.createSymbolicLink(file, named);
		}
		catch (IOException exception)
		{
			throw new UncheckedIOException(exception);
		}
	}

	private File newFileToEncrypt() throws IOException
	{
		return Files
			.writeString(directory.resolve("secret-message.txt"), CONTENT, StandardCharsets.UTF_8)
			.toFile();
	}

	private File newEncryptedFile()
	{
		return directory.resolve("secret-message.enc").toFile();
	}

	private Path newNamedFile() throws IOException
	{
		return Files.writeString(directory.resolve("named.txt"), NAMED_CONTENT,
			StandardCharsets.UTF_8);
	}

	/**
	 * The link is replaced by a new file of its owner alone that holds the content without the
	 * decorators, and the file the link named holds what it held
	 */
	private static void assertTheLinkWasReplaced(final Path decrypted, final Path named)
		throws IOException
	{
		assertFalse(Files.isSymbolicLink(decrypted));
		assertEquals(CONTENT, Files.readString(decrypted, StandardCharsets.UTF_8));
		assertEquals(PosixFilePermissions.fromString("rw-------"),
			Files.getPosixFilePermissions(decrypted));
		assertEquals(NAMED_CONTENT, Files.readString(named, StandardCharsets.UTF_8));
	}

	@Test
	void fileDecryptor_aDecryptedFileReplacedByALink_replacesTheLink() throws Exception
	{
		File encrypted = new FileEncryptor(newEncryptionModel(), newEncryptedFile())
			.encrypt(newFileToEncrypt());
		Path named = newNamedFile();
		Path decrypted = directory.resolve("decrypted.txt");
		FileDecryptor decryptor = new FileDecryptor(newDecryptionModelThatLinks(decrypted, named),
			decrypted.toFile());

		decryptor.decrypt(encrypted);

		assertTheLinkWasReplaced(decrypted, named);
	}

	@Test
	void pbeFileDecryptor_aDecryptedFileReplacedByALink_replacesTheLink() throws Exception
	{
		File encrypted = new PBEFileEncryptor(newEncryptionModel(), newEncryptedFile())
			.encrypt(newFileToEncrypt());
		Path named = newNamedFile();
		Path decrypted = directory.resolve("decrypted.txt");
		PBEFileDecryptor decryptor = new PBEFileDecryptor(
			newDecryptionModelThatLinks(decrypted, named), decrypted.toFile(),
			PBEFileDecryptor.DEFAULT_DECRYPTED_FILE_EXTENSION, false);

		decryptor.decrypt(encrypted);

		assertTheLinkWasReplaced(decrypted, named);
	}
}
