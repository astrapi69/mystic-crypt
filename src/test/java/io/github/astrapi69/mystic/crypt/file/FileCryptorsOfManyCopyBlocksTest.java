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

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Random;
import java.util.UUID;
import java.util.stream.Stream;

import javax.crypto.Cipher;

import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.crypt.api.algorithm.SunJCEAlgorithm;
import io.github.astrapi69.crypt.data.model.CryptModel;

/**
 * The file encryptors of this package copy a file through a cipher stream. A binary file of many
 * copy blocks, whose last block is not full, has to come back from the matching decryptor byte for
 * byte. Without a decorator the file is read as it is, not as text, which is the path these tests
 * take
 */
class FileCryptorsOfManyCopyBlocksTest
{

	/**
	 * One mebibyte and 17 bytes: many blocks of any copy buffer, and a last block that neither a
	 * buffer nor the cipher's block fills
	 */
	private static final int CONTENT_LENGTH = 1024 * 1024 + 17;

	/**
	 * Neither file format carries the salt, so encryptor and decryptor agree on it through their
	 * models: a model without a salt gets a random one of its own when its cryptor is made
	 * ({@code AbstractCryptor.newSalt}), and two such models derive two different keys
	 */
	private static final byte[] SALT = { 1, 2, 3, 4, 5, 6, 7, 8 };

	@TempDir
	Path temporaryDirectory;

	/**
	 * A pair of a file encryptor and the decryptor of what it writes
	 */
	record CryptorPair(String name, FileRoundTrip roundTrip) {
		@Override
		public String toString()
		{
			return name;
		}
	}

	/**
	 * Encrypts a file into another and decrypts that into a third
	 */
	@FunctionalInterface
	interface FileRoundTrip
	{
		void encryptThenDecrypt(String key, File source, File encrypted, File decrypted)
			throws Exception;
	}

	static Stream<CryptorPair> cryptorPairs()
	{
		return Stream.of(new CryptorPair("FileEncryptor and FileDecryptor",
			(key, source, encrypted, decrypted) -> {
				new FileEncryptor(model(key), encrypted).encrypt(source);
				new FileDecryptor(model(key), decrypted).decrypt(encrypted);
			}), new CryptorPair("PBEFileEncryptor and PBEFileDecryptor",
				(key, source, encrypted, decrypted) -> {
					new PBEFileEncryptor(model(key), encrypted).encrypt(source);
					new PBEFileDecryptor(model(key), decrypted).decrypt(encrypted);
				}));
	}

	private static CryptModel<Cipher, String, String> model(final String key)
	{
		return CryptModel.<Cipher, String, String> builder().key(key)
			.algorithm(SunJCEAlgorithm.PBEWithMD5AndDES).salt(SALT).build();
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("cryptorPairs")
	void encryptThenDecrypt_ofAFileOfManyCopyBlocks_givesBackEveryByte(final CryptorPair pair)
		throws Exception
	{
		byte[] content = new byte[CONTENT_LENGTH];
		new Random(1).nextBytes(content);
		File source = temporaryDirectory.resolve("large.bin").toFile();
		Files.write(source.toPath(), content);
		File encrypted = temporaryDirectory.resolve("large.enc").toFile();
		File decrypted = temporaryDirectory.resolve("large.decrypted").toFile();

		pair.roundTrip().encryptThenDecrypt(UUID.randomUUID().toString(), source, encrypted,
			decrypted);

		assertArrayEquals(content, Files.readAllBytes(decrypted.toPath()));
	}
}
