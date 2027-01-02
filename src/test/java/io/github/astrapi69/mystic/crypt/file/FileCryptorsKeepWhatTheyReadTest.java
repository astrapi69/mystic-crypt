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

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

import javax.crypto.Cipher;

import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.crypt.api.algorithm.SunJCEAlgorithm;
import io.github.astrapi69.crypt.data.model.CryptModel;
import io.github.astrapi69.mystic.crypt.pw.PasswordFileDecryptor;
import io.github.astrapi69.mystic.crypt.pw.PasswordFileEncryptor;

/**
 * The file encryptors and decryptors keep the file they read and the results they wrote before.
 * Without a target file they name the result after the file they read, so a file that already has
 * the extension of the result is its own target, and one encryptor used for two files has a target
 * for each.
 */
public class FileCryptorsKeepWhatTheyReadTest
{

	private static final String KEY = "D1D15ED36B887AF1";

	/** a fixed salt so that separately built encryptor and decryptor models derive the same key */
	private static final byte[] SALT = { 1, 2, 3, 4, 5, 6, 7, 8 };

	private static final String FIRST = "the quick brown fox jumps over the lazy dog";

	private static final String SECOND = "pack my box with five dozen liquor jugs";

	@TempDir
	Path directory;

	/** One encryptor or decryptor, whose target was given when it was made */
	@FunctionalInterface
	private interface FileCryptor
	{
		File crypt(File file) throws Exception;
	}

	/** Makes an encryptor or decryptor with the given target, null for the default one */
	@FunctionalInterface
	private interface FileCryptorFactory
	{
		FileCryptor to(File target) throws Exception;
	}

	private static CryptModel<Cipher, String, String> newCryptModel()
	{
		return CryptModel.<Cipher, String, String> builder().key(KEY)
			.algorithm(SunJCEAlgorithm.PBEWithMD5AndDES).salt(SALT).build();
	}

	private static final FileCryptorFactory FILE_ENCRYPTOR = target -> new FileEncryptor(
		newCryptModel(), target)::encrypt;

	private static final FileCryptorFactory PBE_ENCRYPTOR = target -> new PBEFileEncryptor(
		newCryptModel(), target)::encrypt;

	private static final FileCryptorFactory PBE_ENCRYPTOR_THAT_DELETES = target -> new PBEFileEncryptor(
		newCryptModel(), target, ".enc", true)::encrypt;

	private static final FileCryptorFactory PASSWORD_ENCRYPTOR = target -> new PasswordFileEncryptor(
		KEY.toCharArray(), target)::encrypt;

	private static final FileCryptorFactory FILE_DECRYPTOR = target -> new FileDecryptor(
		newCryptModel(), target)::decrypt;

	private static final FileCryptorFactory PBE_DECRYPTOR = target -> new PBEFileDecryptor(
		newCryptModel(), target)::decrypt;

	private static final FileCryptorFactory PBE_DECRYPTOR_THAT_DELETES = target -> new PBEFileDecryptor(
		newCryptModel(), target, ".decrypted", true)::decrypt;

	private static final FileCryptorFactory PASSWORD_DECRYPTOR = target -> new PasswordFileDecryptor(
		KEY.toCharArray(), target)::decrypt;

	/** Every encryptor with the decryptor that reads what it writes */
	static Stream<Arguments> pairs()
	{
		return Stream.of(Arguments.argumentSet("FileEncryptor", FILE_ENCRYPTOR, FILE_DECRYPTOR),
			Arguments.argumentSet("PBEFileEncryptor", PBE_ENCRYPTOR, PBE_DECRYPTOR),
			Arguments.argumentSet("PBEFileEncryptor that deletes what it read",
				PBE_ENCRYPTOR_THAT_DELETES, PBE_DECRYPTOR_THAT_DELETES),
			Arguments.argumentSet("PasswordFileEncryptor", PASSWORD_ENCRYPTOR, PASSWORD_DECRYPTOR));
	}

	private File newFile(final String name, final String content) throws IOException
	{
		return Files.writeString(directory.resolve(name), content).toFile();
	}

	private File fileOf(final String name)
	{
		return directory.resolve(name).toFile();
	}

	private static String contentOf(final File file) throws IOException
	{
		return Files.readString(file.toPath());
	}

	private List<Path> files() throws IOException
	{
		try (Stream<Path> files = Files.list(directory))
		{
			return files.sorted().toList();
		}
	}

	/**
	 * The file that is its own target is refused by its name, and nothing in the directory changes
	 */
	private void assertRefusedAndKept(final FileCryptor cryptor, final File file) throws IOException
	{
		byte[] before = Files.readAllBytes(file.toPath());

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> cryptor.crypt(file));

		assertEquals(file + " is both the file to read and the file to write, which would destroy"
			+ " it: give another target file", refused.getMessage());
		assertArrayEquals(before, Files.readAllBytes(file.toPath()));
		assertEquals(List.of(file.toPath()), files());
	}

	/**
	 * A file that ends with the extension of an encrypted file is the default target of its own
	 * encryption
	 */
	@ParameterizedTest
	@MethodSource("pairs")
	void encrypt_ofAFileThatIsItsOwnDefaultTarget_isRefusedAndKeepsTheFile(
		final FileCryptorFactory encryptor, final FileCryptorFactory decryptor) throws Exception
	{
		assertRefusedAndKept(encryptor.to(null), newFile("message.enc", FIRST));
	}

	/**
	 * A file that ends with the extension of a decrypted file is the default target of its own
	 * decryption
	 */
	@ParameterizedTest
	@MethodSource("pairs")
	void decrypt_ofAFileThatIsItsOwnDefaultTarget_isRefusedAndKeepsTheFile(
		final FileCryptorFactory encryptor, final FileCryptorFactory decryptor) throws Exception
	{
		File message = newFile("message.txt", FIRST);
		File encrypted = encryptor.to(fileOf("message.decrypted")).crypt(message);
		Files.deleteIfExists(message.toPath());

		assertRefusedAndKept(decryptor.to(null), encrypted);
	}

	/** Two names of one file are one file */
	@ParameterizedTest
	@MethodSource("pairs")
	void encrypt_ofAFileGivenAsItsTargetUnderAnotherName_isRefusedAndKeepsTheFile(
		final FileCryptorFactory encryptor, final FileCryptorFactory decryptor) throws Exception
	{
		File message = newFile("message.txt", FIRST);
		File sameFile = new File(new File(directory.toFile(), "."), "message.txt");

		assertRefusedAndKept(encryptor.to(sameFile), message);
	}

	/** One encryptor and one decryptor for two files give two results each */
	@ParameterizedTest
	@MethodSource("pairs")
	void crypt_ofTwoFilesWithoutATarget_givesEachItsOwnResult(final FileCryptorFactory encryptor,
		final FileCryptorFactory decryptor) throws Exception
	{
		FileCryptor encrypts = encryptor.to(null);
		FileCryptor decrypts = decryptor.to(null);

		File firstEncrypted = encrypts.crypt(newFile("first.txt", FIRST));
		File secondEncrypted = encrypts.crypt(newFile("second.txt", SECOND));
		File firstDecrypted = decrypts.crypt(firstEncrypted);
		File secondDecrypted = decrypts.crypt(secondEncrypted);

		assertEquals(
			List.of(fileOf("first.enc"), fileOf("second.enc"), fileOf("first.decrypted"),
				fileOf("second.decrypted")),
			List.of(firstEncrypted, secondEncrypted, firstDecrypted, secondDecrypted));
		assertEquals(FIRST, contentOf(firstDecrypted));
		assertEquals(SECOND, contentOf(secondDecrypted));
	}

	/** A target that was given is the target of every file, and what it held is replaced */
	@ParameterizedTest
	@MethodSource("pairs")
	void crypt_ofTwoFilesWithATarget_writesBothToIt(final FileCryptorFactory encryptor,
		final FileCryptorFactory decryptor) throws Exception
	{
		File target = fileOf("target.enc");
		FileCryptor encrypts = encryptor.to(target);

		assertEquals(target, encrypts.crypt(newFile("first.txt", FIRST)));
		assertEquals(target, encrypts.crypt(newFile("second.txt", SECOND)));

		assertEquals(SECOND, contentOf(decryptor.to(fileOf("target.txt")).crypt(target)));
	}

	/** An encrypted file is not lost to an encryption that has nothing to encrypt */
	@ParameterizedTest
	@MethodSource("pairs")
	void encrypt_ofAFileThatIsNotThere_keepsTheEncryptedFile(final FileCryptorFactory encryptor,
		final FileCryptorFactory decryptor) throws Exception
	{
		File message = newFile("message.txt", FIRST);
		File encrypted = encryptor.to(null).crypt(message);
		Files.deleteIfExists(message.toPath());

		assertThrows(FileNotFoundException.class, () -> encryptor.to(null).crypt(message));

		assertEquals(FIRST, contentOf(decryptor.to(null).crypt(encrypted)));
	}
}
