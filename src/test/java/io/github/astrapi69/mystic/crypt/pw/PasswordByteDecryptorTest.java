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
package io.github.astrapi69.mystic.crypt.pw;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

import io.github.astrapi69.collection.array.ArrayFactory;

/**
 * The unit test class for the class {@link PasswordByteDecryptor}
 *
 * @author Asterios Raptis
 * @version 1.0
 */
@SuppressWarnings("deprecation")
public class PasswordByteDecryptorTest
{

	/**
	 * Test method for test the method {@link PasswordByteDecryptor#decrypt(byte[])}
	 *
	 * <p>
	 * A random salt is now generated per call, so the exact ciphertext is no longer deterministic;
	 * assert non-determinism across two calls plus successful round-trip decryption instead of a
	 * golden byte literal.
	 */
	@Test
	public void testEncrypt() throws Exception
	{
		String password = "foo";
		byte[] textBytes = "bar".getBytes(StandardCharsets.UTF_8);
		PasswordByteEncryptor encryptor = new PasswordByteEncryptor(password);
		PasswordByteDecryptor decryptor = new PasswordByteDecryptor(password);

		byte[] firstEncrypted = encryptor.encrypt(textBytes);
		byte[] secondEncrypted = encryptor.encrypt(textBytes);
		assertNotNull(firstEncrypted);
		assertNotNull(secondEncrypted);
		assertFalse(Arrays.equals(firstEncrypted, secondEncrypted));

		byte[] decryptedBytes = decryptor.decrypt(firstEncrypted);
		assertArrayEquals(ArrayFactory.newByteArray(98, 97, 114), decryptedBytes);
		assertArrayEquals(textBytes, decryptor.decrypt(secondEncrypted));
	}

	/**
	 * Test method for {@link PasswordByteDecryptor#decrypt(byte[])} with the wrong password: the
	 * core security property is that the plaintext never comes back. The cipher is unauthenticated
	 * CBC, so a wrong key usually fails the padding check but can (about 1 in 256) produce garbage
	 * instead of an exception - the assertion therefore accepts either, but never the plaintext.
	 */
	@Test
	public void decrypt_withTheWrongPassword_neverYieldsThePlaintext() throws Exception
	{
		byte[] textBytes = "bar".getBytes(StandardCharsets.UTF_8);
		byte[] encrypted = new PasswordByteEncryptor("foo").encrypt(textBytes);
		PasswordByteDecryptor decryptor = new PasswordByteDecryptor("wrong-password");

		try
		{
			byte[] decrypted = decryptor.decrypt(encrypted);
			assertFalse(Arrays.equals(textBytes, decrypted),
				"decrypting with the wrong password must never yield the plaintext");
		}
		catch (Exception exception)
		{
			assertFalse(exception instanceof IllegalArgumentException,
				"the failure must come from the cipher, not from the length guard");
		}
	}

	/**
	 * Test method for {@link PasswordByteDecryptor#decrypt(byte[])}, encrypted data that is shorter
	 * than the salt prefix has to be rejected
	 */
	@Test
	public void decrypt_withDataShorterThanTheSaltPrefix_throwsAnIllegalArgumentException()
	{
		PasswordByteDecryptor decryptor = new PasswordByteDecryptor("foo");

		assertThrows(IllegalArgumentException.class,
			() -> decryptor.decrypt(new byte[PbeCipherSupport.SALT_LENGTH - 1]));
	}

	/**
	 * Test method for {@link PasswordByteDecryptor#decrypt(byte[])}, data of exactly the salt
	 * prefix length is <em>not</em> rejected by the length guard (it fails later during
	 * decryption). This pins the boundary of the {@code length < SALT_LENGTH} check so a {@code <=}
	 * mutant is caught.
	 */
	@Test
	public void decrypt_withDataOfExactlyTheSaltPrefixLength_isNotRejectedByTheLengthGuard()
	{
		PasswordByteDecryptor decryptor = new PasswordByteDecryptor("foo");

		Exception exception = assertThrows(Exception.class,
			() -> decryptor.decrypt(new byte[PbeCipherSupport.SALT_LENGTH]));
		assertFalse(exception instanceof IllegalArgumentException,
			"data of exactly the salt length must pass the length guard, not be rejected by it");
	}

	/**
	 * Test method for {@link PasswordByteDecryptor#decrypt(byte[])}, the encrypted data is
	 * mandatory
	 */
	@Test
	public void decrypt_withoutData_throwsANullPointerException()
	{
		PasswordByteDecryptor decryptor = new PasswordByteDecryptor("foo");

		assertThrows(NullPointerException.class, () -> decryptor.decrypt(null));
	}

	/**
	 * Test method for {@link PasswordByteDecryptor#resetPassword()}, after the password is reset
	 * nothing can be decrypted anymore
	 *
	 * @throws Exception
	 *             is thrown if an error occurs
	 */
	@Test
	public void resetPassword_clearsThePasswordSoNothingCanBeDecryptedAnymore() throws Exception
	{
		byte[] textBytes = "bar".getBytes(StandardCharsets.UTF_8);
		byte[] encrypted = new PasswordByteEncryptor("foo").encrypt(textBytes);
		PasswordByteDecryptor decryptor = new PasswordByteDecryptor("foo");
		assertArrayEquals(textBytes, decryptor.decrypt(encrypted));

		decryptor.resetPassword();

		assertThrows(NullPointerException.class, () -> decryptor.decrypt(encrypted));
	}
}
