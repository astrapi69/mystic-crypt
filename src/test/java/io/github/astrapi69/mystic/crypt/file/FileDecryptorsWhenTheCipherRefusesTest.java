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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Random;
import java.util.stream.Stream;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.crypt.api.algorithm.SunJCEAlgorithm;
import io.github.astrapi69.crypt.data.model.CryptModel;
import io.github.astrapi69.mystic.crypt.pw.PasswordFileDecryptor;
import io.github.astrapi69.mystic.crypt.pw.PasswordFileEncryptor;

/**
 * The file decryptors on a file their cipher refuses at its end: one whose last block was damaged,
 * or one decrypted with another key than it was encrypted with. The ciphers are padded CBC, so the
 * refusal comes at the very end, when the padding of the last block is checked.
 * <p>
 * Each case is the same on every run. A plaintext that fills its last block is followed by a whole
 * block of padding, each byte the block size; flipping the matching bits of the block before it
 * turns the last padding byte into a 0, which no padding has. The keys are drawn from seeded
 * generators and the models share a fixed salt, so a wrong key always meets the same padding: these
 * seeds give one the cipher refuses. A wrong password for {@link PasswordFileDecryptor} is not
 * among them, since its encryptor draws a new salt every time and the padding a wrong key meets
 * differs from run to run
 */
class FileDecryptorsWhenTheCipherRefusesTest
{

	/** A whole number of DES and of AES blocks, so the padding is a block of its own */
	private static final int PLAINTEXT_LENGTH = 1024;

	/** The block size of DES, the cipher of {@code PBEWithMD5AndDES} */
	private static final int DES_BLOCK = 8;

	/** The block size of AES, the cipher {@link PasswordFileEncryptor} uses */
	private static final int AES_BLOCK = 16;

	/** Neither file format of the models carries the salt, so both sides take this one */
	private static final byte[] SALT = { 1, 2, 3, 4, 5, 6, 7, 8 };

	private static final String KEY = Long.toHexString(new Random(2).nextLong());

	private static final String ANOTHER_KEY = Long.toHexString(new Random(3).nextLong());

	@TempDir
	Path directory;

	/** A file the cipher refuses at its end, and the decryptor that is given it */
	record Refused(String name, Decryption decryption) {
		@Override
		public String toString()
		{
			return name;
		}
	}

	/**
	 * Encrypts the source, spoils the result as the case says, and decrypts it into the target
	 */
	@FunctionalInterface
	interface Decryption
	{
		File decrypt(File source, File encrypted, File target) throws Exception;
	}

	static Stream<Refused> refusedFiles()
	{
		return Stream
			.of(new Refused("FileDecryptor, last block damaged", (source, encrypted, target) -> {
				new FileEncryptor(model(KEY), encrypted).encrypt(source);
				spoilThePadding(encrypted, DES_BLOCK);
				return new FileDecryptor(model(KEY), target).decrypt(encrypted);
			}), new Refused("PBEFileDecryptor, last block damaged", (source, encrypted, target) -> {
				new PBEFileEncryptor(model(KEY), encrypted).encrypt(source);
				spoilThePadding(encrypted, DES_BLOCK);
				return new PBEFileDecryptor(model(KEY), target).decrypt(encrypted);
			}), new Refused("PasswordFileDecryptor, last block damaged",
				(source, encrypted, target) -> {
					new PasswordFileEncryptor(KEY.toCharArray(), encrypted).encrypt(source);
					spoilThePadding(encrypted, AES_BLOCK);
					return new PasswordFileDecryptor(KEY.toCharArray(), target).decrypt(encrypted);
				}), new Refused("FileDecryptor, another key", (source, encrypted, target) -> {
					new FileEncryptor(model(KEY), encrypted).encrypt(source);
					return new FileDecryptor(model(ANOTHER_KEY), target).decrypt(encrypted);
				}), new Refused("PBEFileDecryptor, another key", (source, encrypted, target) -> {
					new PBEFileEncryptor(model(KEY), encrypted).encrypt(source);
					return new PBEFileDecryptor(model(ANOTHER_KEY), target).decrypt(encrypted);
				}));
	}

	private static CryptModel<Cipher, String, String> model(final String key)
	{
		return CryptModel.<Cipher, String, String> builder().key(key)
			.algorithm(SunJCEAlgorithm.PBEWithMD5AndDES).salt(SALT).build();
	}

	/**
	 * Turns the last padding byte of a plaintext that fills its last block into a 0: in CBC the
	 * block before the last is XORed into the last one, so its last byte is XORed with the block
	 * size, the value of every padding byte here
	 */
	private static void spoilThePadding(final File encrypted, final int blockSize)
		throws IOException
	{
		byte[] bytes = Files.readAllBytes(encrypted.toPath());
		bytes[bytes.length - blockSize - 1] ^= (byte)blockSize;
		Files.write(encrypted.toPath(), bytes);
	}

	private static byte[] plaintext()
	{
		byte[] plaintext = new byte[PLAINTEXT_LENGTH];
		new Random(1).nextBytes(plaintext);
		return plaintext;
	}

	private File source(final byte[] plaintext) throws IOException
	{
		return Files.write(directory.resolve("plain.bin"), plaintext).toFile();
	}

	/**
	 * The cipher holds the last block back until it has checked its padding, and its refusal is the
	 * decryption's: an {@link IOException} that names the file and carries the cipher's reason, and
	 * no decrypted file, not even the blocks before the last
	 */
	@ParameterizedTest(name = "{0}")
	@MethodSource("refusedFiles")
	void decrypt_ofAFileTheCipherRefuses_isRefused_andLeavesNoFileBehind(final Refused refused)
		throws Exception
	{
		File source = source(plaintext());
		File encrypted = directory.resolve("plain.enc").toFile();
		File target = directory.resolve("plain.decrypted").toFile();

		IOException refusal = assertThrows(IOException.class,
			() -> refused.decryption().decrypt(source, encrypted, target));

		assertInstanceOf(BadPaddingException.class, refusal.getCause());
		assertEquals(encrypted + " does not decrypt: the cipher refuses its last block, so the key"
			+ " or the password is wrong, or the file is damaged", refusal.getMessage());
		assertFalse(target.exists(), "no part of the refused decryption is left");
	}

	/**
	 * Told to delete the encrypted file after decrypting it, the decryptor keeps it when the
	 * decryption is refused, as it was, so that the right key can still decrypt it
	 */
	@Test
	void decrypt_withAnotherKey_andTheEncryptedFileToBeDeleted_keepsIt() throws Exception
	{
		byte[] plaintext = plaintext();
		File encrypted = directory.resolve("plain.enc").toFile();
		new PBEFileEncryptor(model(KEY), encrypted).encrypt(source(plaintext));
		byte[] encryptedBytes = Files.readAllBytes(encrypted.toPath());
		File target = directory.resolve("plain.decrypted").toFile();
		PBEFileDecryptor decryptor = new PBEFileDecryptor(model(ANOTHER_KEY), target, ".decrypted",
			true);

		assertThrows(IOException.class, () -> decryptor.decrypt(encrypted));

		assertArrayEquals(encryptedBytes, Files.readAllBytes(encrypted.toPath()));
		assertFalse(target.exists());
		File decrypted = new PBEFileDecryptor(model(KEY), target, ".decrypted", true)
			.decrypt(encrypted);
		assertArrayEquals(plaintext, Files.readAllBytes(decrypted.toPath()));
		assertFalse(encrypted.exists(), "the decryption the cipher accepts deletes it as told");
	}
}
