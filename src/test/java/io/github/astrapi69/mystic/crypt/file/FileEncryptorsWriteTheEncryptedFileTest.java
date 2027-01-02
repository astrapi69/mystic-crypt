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
import java.io.IOException;
import java.io.NotSerializableException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

import javax.crypto.Cipher;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.crypt.api.algorithm.SunJCEAlgorithm;
import io.github.astrapi69.crypt.data.model.CryptModel;
import io.github.astrapi69.mystic.crypt.pw.PasswordFileEncryptor;

/**
 * An encryption that fails leaves the encrypted file that was there before as it was, and no file
 * where there was none
 */
class FileEncryptorsWriteTheEncryptedFileTest
{

	private static final String KEY = "D1D15ED36B887AF1";

	private static final byte[] SALT = { 1, 2, 3, 4, 5, 6, 7, 8 };

	private static final byte[] BEFORE = "what an earlier encryption wrote"
		.getBytes(StandardCharsets.UTF_8);

	/** A file of the kernel that opens and refuses to be read, as a damaged disk does */
	private static final File NOT_READABLE_TO_ITS_END = new File("/proc/self/mem");

	@TempDir
	Path directory;

	/** Encrypts a file into a target */
	@FunctionalInterface
	private interface Encryption
	{
		File of(File toEncrypt, File target) throws Exception;
	}

	private static CryptModel<Cipher, String, String> newCryptModel()
	{
		return CryptModel.<Cipher, String, String> builder().key(KEY)
			.algorithm(SunJCEAlgorithm.PBEWithMD5AndDES).salt(SALT).build();
	}

	private static Arguments named(final String name, final Encryption encryption)
	{
		return Arguments.argumentSet(name, encryption);
	}

	static Stream<Arguments> encryptions()
	{
		return Stream.of(
			named("FileEncryptor",
				(toEncrypt, target) -> new FileEncryptor(newCryptModel(), target)
					.encrypt(toEncrypt)),
			named("PBEFileEncryptor",
				(toEncrypt, target) -> new PBEFileEncryptor(newCryptModel(), target)
					.encrypt(toEncrypt)),
			named("PasswordFileEncryptor",
				(toEncrypt, target) -> new PasswordFileEncryptor(KEY.toCharArray(), target)
					.encrypt(toEncrypt)));
	}

	private List<Path> files() throws IOException
	{
		try (Stream<Path> files = Files.list(directory))
		{
			return files.toList();
		}
	}

	@ParameterizedTest
	@MethodSource("encryptions")
	@EnabledOnOs(value = OS.LINUX, disabledReason = "/proc is of Linux")
	void encrypt_ofAFileThatCannotBeReadToItsEnd_keepsTheEncryptedFile(final Encryption encryption)
		throws Exception
	{
		Path encrypted = Files.write(directory.resolve("message.enc"), BEFORE);

		assertThrows(IOException.class,
			() -> encryption.of(NOT_READABLE_TO_ITS_END, encrypted.toFile()));

		assertArrayEquals(BEFORE, Files.readAllBytes(encrypted));
		assertEquals(List.of(encrypted), files());
	}

	@ParameterizedTest
	@MethodSource("encryptions")
	@EnabledOnOs(value = OS.LINUX, disabledReason = "/proc is of Linux")
	void encrypt_ofAFileThatCannotBeReadToItsEnd_leavesNoFileWhereThereWasNone(
		final Encryption encryption) throws Exception
	{
		assertThrows(IOException.class, () -> encryption.of(NOT_READABLE_TO_ITS_END,
			directory.resolve("message.enc").toFile()));

		assertEquals(List.of(), files());
	}

	/** An object that holds one that is not serializable fails after the first bytes are written */
	@Test
	void encrypt_ofAnObjectThatIsNotSerializable_keepsTheEncryptedFile() throws Exception
	{
		Path encrypted = Files.write(directory.resolve("object.enc"), BEFORE);
		GenericObjectEncryptor<Object, String> encryptor = new GenericObjectEncryptor<>(
			newCryptModel(), encrypted.toFile());

		assertThrows(NotSerializableException.class, () -> encryptor.encrypt(new Object()));

		assertArrayEquals(BEFORE, Files.readAllBytes(encrypted));
		assertEquals(List.of(encrypted), files());
	}
}
