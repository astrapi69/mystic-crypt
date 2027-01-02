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

import java.nio.CharBuffer;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.text.Normalizer;
import java.util.Objects;
import java.util.function.Function;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;

import io.github.astrapi69.mystic.crypt.secret.SecretBuffers;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * The password a cryptor of this package keeps between its calls, in Unicode NFC, until it is
 * reset. It is kept as characters, which the reset overwrites.
 * <p>
 * Every call works with a copy of its own, taken under the lock of the reset: a reset while another
 * thread encrypts never leaves that thread with a half overwritten password, under which nobody
 * could decrypt again.
 */
final class HeldPassword
{

	/**
	 * The first character NFC may write differently, the first accent that stands behind its
	 * letter. Whatever comes before it is in NFC already
	 */
	private static final char FIRST_ACCENT = '\u0300';

	private final SecretCopies copies = SecretCopies.open();

	/** The password in NFC, or null once it was reset */
	private char[] passwordInNfc;

	/**
	 * Keeps a password
	 *
	 * @param password
	 *            the password, zeroed before this constructor returns
	 */
	HeldPassword(final char[] password)
	{
		Objects.requireNonNull(password, "password");
		try
		{
			passwordInNfc = copies.hold(inNfc(password,
				characters -> Normalizer.normalize(characters, Normalizer.Form.NFC)));
		}
		finally
		{
			SecretBuffers.wipe(password);
		}
	}

	/**
	 * A password in NFC. The JDK's normalizer hands out a {@link String}, which nobody can
	 * overwrite, so it is asked only about a password with a character NFC may write differently
	 *
	 * @param password
	 *            the password, read and not modified
	 * @param normalizer
	 *            brings characters into NFC
	 * @return the password in NFC, always a new array
	 */
	static char[] inNfc(final char[] password, final Function<CharSequence, String> normalizer)
	{
		CharBuffer characters = CharBuffer.wrap(password);
		return characters.chars().allMatch(character -> character < FIRST_ACCENT)
			? password.clone()
			: normalizer.apply(characters).toCharArray();
	}

	/**
	 * Makes the cipher of one call
	 *
	 * @param operationMode
	 *            the operation mode
	 * @param salt
	 *            the salt
	 * @return the initialized cipher
	 * @throws NullPointerException
	 *             if the password was reset
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails.
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cipher object fails.
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails.
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails.
	 */
	Cipher newCipher(final int operationMode, final byte[] salt)
		throws NoSuchAlgorithmException, InvalidKeySpecException, NoSuchPaddingException,
		InvalidKeyException, InvalidAlgorithmParameterException
	{
		try (SecretCopies ofThisCall = SecretCopies.open())
		{
			return PbeCipherSupport.newCipher(ofThisCall.hold(copy()), operationMode, salt);
		}
	}

	private synchronized char[] copy()
	{
		return Objects.requireNonNull(passwordInNfc, "the password was reset").clone();
	}

	/**
	 * Overwrites the password. No cipher can be made with it afterwards
	 */
	synchronized void reset()
	{
		copies.close();
		passwordInNfc = null;
	}
}
