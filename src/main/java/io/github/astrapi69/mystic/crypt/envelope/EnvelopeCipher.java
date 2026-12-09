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
package io.github.astrapi69.mystic.crypt.envelope;

import java.util.Arrays;
import java.util.stream.Collectors;

/**
 * The ciphers of the content that a {@link KeyEnvelope} can name, each with the number the envelope
 * stores for it. The numbers are part of the persisted format: a number is never reused for another
 * cipher.
 */
public enum EnvelopeCipher
{

	/** AES in Galois/Counter Mode, the default of the hybrid encryption since 11.0.0 */
	AES_GCM(1, "AES/GCM/NoPadding", 12, true),

	/** ChaCha20 with the Poly1305 authenticator, RFC 8439 */
	CHACHA20_POLY1305(2, "ChaCha20-Poly1305", 12, true),

	/**
	 * The transformation {@code "AES"}, which the provider completes with its default mode and
	 * padding, {@code AES/ECB/PKCS5Padding} in the JDK's SunJCE provider: no nonce, no
	 * authentication, and the header of the envelope is not authenticated either. It is the content
	 * cipher of the hybrid encryption up to 9, kept so that a caller who still names it gets an
	 * envelope instead of a refusal. The envelope names it by the bare transformation only, so a
	 * caller who spells out {@code AES/ECB/PKCS5Padding} is refused
	 */
	AES(3, "AES", 0, false);

	private final int id;

	private final String transformation;

	private final int nonceLength;

	private final boolean authenticated;

	EnvelopeCipher(final int id, final String transformation, final int nonceLength,
		final boolean authenticated)
	{
		this.id = id;
		this.transformation = transformation;
		this.nonceLength = nonceLength;
		this.authenticated = authenticated;
	}

	/**
	 * The number the envelope stores for this cipher
	 *
	 * @return the number, 1 to 255
	 */
	public int id()
	{
		return id;
	}

	/**
	 * The transformation {@link javax.crypto.Cipher#getInstance(String)} takes for this cipher
	 *
	 * @return the transformation
	 */
	public String transformation()
	{
		return transformation;
	}

	/**
	 * The length of the nonce this cipher takes, 0 for a cipher without one
	 *
	 * @return the length in bytes
	 */
	public int nonceLength()
	{
		return nonceLength;
	}

	/**
	 * Whether this cipher authenticates the content and the additional data, so that the header of
	 * the envelope is authenticated with it
	 *
	 * @return true for an AEAD cipher
	 */
	public boolean authenticated()
	{
		return authenticated;
	}

	/**
	 * The cipher of the given transformation, compared without regard to case as
	 * {@link javax.crypto.Cipher#getInstance(String)} compares it
	 *
	 * @param transformation
	 *            the transformation as {@link javax.crypto.Cipher#getInstance(String)} takes it
	 * @return the cipher
	 * @throws IllegalArgumentException
	 *             if the envelope cannot name the transformation
	 */
	public static EnvelopeCipher ofTransformation(final String transformation)
	{
		return Arrays.stream(values())
			.filter(cipher -> cipher.transformation.equalsIgnoreCase(transformation)).findFirst()
			.orElseThrow(() -> new IllegalArgumentException("the key envelope cannot name "
				+ transformation + " as the cipher of its content; it names " + names()));
	}

	/**
	 * The cipher of the given number, as an envelope stores it
	 *
	 * @param id
	 *            the number
	 * @return the cipher
	 * @throws IllegalArgumentException
	 *             if no cipher has the number
	 */
	public static EnvelopeCipher ofId(final int id)
	{
		return Arrays.stream(values()).filter(cipher -> cipher.id == id).findFirst()
			.orElseThrow(() -> new IllegalArgumentException("the key envelope names cipher " + id
				+ ", which this release does not know; it knows " + names()));
	}

	private static String names()
	{
		return Arrays.stream(values()).map(cipher -> cipher.id + " " + cipher.transformation)
			.collect(Collectors.joining(", "));
	}
}
