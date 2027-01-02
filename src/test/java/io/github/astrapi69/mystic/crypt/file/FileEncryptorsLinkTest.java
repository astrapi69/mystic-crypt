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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.stream.Stream;

import javax.crypto.Cipher;

import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.crypt.api.algorithm.SunJCEAlgorithm;
import io.github.astrapi69.crypt.data.model.CryptModel;
import io.github.astrapi69.mystic.crypt.pw.PasswordFileEncryptor;

/**
 * The file encryptors on a target name that is a link, by the name they choose themselves and by a
 * name that was given
 */
@DisabledOnOs(value = OS.WINDOWS, disabledReason = "creating a link there needs a privilege")
class FileEncryptorsLinkTest
{

	private static final String KEY = "D1D15ED36B887AF1";

	private static final byte[] SALT = { 1, 2, 3, 4, 5, 6, 7, 8 };

	private static final byte[] NAMED = "a file of the user that nobody meant to touch"
		.getBytes(StandardCharsets.UTF_8);

	@TempDir
	Path directory;

	/** Encrypts the message; its target is message.enc in the same directory */
	@FunctionalInterface
	private interface Encryption
	{
		File of(File message) throws Exception;
	}

	private static CryptModel<Cipher, String, String> newCryptModel()
	{
		return CryptModel.<Cipher, String, String> builder().key(KEY)
			.algorithm(SunJCEAlgorithm.PBEWithMD5AndDES).salt(SALT).build();
	}

	private static File targetOf(final File message)
	{
		return new File(message.getParentFile(), "message.enc");
	}

	private static Arguments named(final String name, final Encryption encryption)
	{
		return Arguments.argumentSet(name, encryption);
	}

	static Stream<Arguments> encryptions()
	{
		return Stream
			.of(named("FileEncryptor, its own name",
				message -> new FileEncryptor(newCryptModel()).encrypt(message)),
				named("FileEncryptor, a given name",
					message -> new FileEncryptor(newCryptModel(), targetOf(message))
						.encrypt(message)),
				named("PBEFileEncryptor, its own name",
					message -> new PBEFileEncryptor(newCryptModel()).encrypt(message)),
				named("PBEFileEncryptor, a given name",
					message -> new PBEFileEncryptor(newCryptModel(), targetOf(message))
						.encrypt(message)),
				named("PasswordFileEncryptor, its own name",
					message -> new PasswordFileEncryptor(KEY.toCharArray()).encrypt(message)),
				named("PasswordFileEncryptor, a given name",
					message -> new PasswordFileEncryptor(KEY.toCharArray(), targetOf(message))
						.encrypt(message)),
				named("GenericObjectEncryptor, a given name",
					message -> new GenericObjectEncryptor<String, String>(newCryptModel(),
						targetOf(message)).encrypt("an object")));
	}

	@ParameterizedTest
	@MethodSource("encryptions")
	void encrypt_toALink_replacesTheLink_andLeavesTheFileItNamedAsItWas(final Encryption encryption)
		throws Exception
	{
		Path message = Files.writeString(directory.resolve("message.txt"), "the message");
		Path named = Files.write(directory.resolve("named"), NAMED);
		Path link = Files.createSymbolicLink(directory.resolve("message.enc"), named);

		encryption.of(message.toFile());

		assertArrayEquals(NAMED, Files.readAllBytes(named));
		assertFalse(Files.isSymbolicLink(link));
		assertTrue(Files.isRegularFile(link, LinkOption.NOFOLLOW_LINKS));
		assertTrue(Files.size(link) > 0);
	}

	@ParameterizedTest
	@MethodSource("encryptions")
	void encrypt_toALinkToNothing_replacesTheLink_andCreatesNoFileAtTheNameItNamed(
		final Encryption encryption) throws Exception
	{
		Path message = Files.writeString(directory.resolve("message.txt"), "the message");
		Path named = directory.resolve("not-there");
		Path link = Files.createSymbolicLink(directory.resolve("message.enc"), named);

		encryption.of(message.toFile());

		assertFalse(Files.exists(named, LinkOption.NOFOLLOW_LINKS));
		assertFalse(Files.isSymbolicLink(link));
		assertTrue(Files.isRegularFile(link, LinkOption.NOFOLLOW_LINKS));
	}
}
