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

import java.security.GeneralSecurityException;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;
import java.util.Optional;
import java.util.stream.Collectors;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;

/**
 * The ciphers of the content that a {@link KeyEnvelope} can name, each with the number the envelope
 * stores for it. The numbers are part of the persisted format: a number is never reused for another
 * cipher. Both are authenticated ciphers, so the header of the envelope is the additional
 * authenticated data of every content; the bare {@code AES} of the releases before 14.0, which a
 * provider completes with ECB, has no number (decided by the maintainer on 2026-12-09, #343).
 */
public enum EnvelopeCipher
{

	/** AES in Galois/Counter Mode, the default of the hybrid encryption since 11.0.0 */
	AES_GCM(1, "AES/GCM/NoPadding"),

	/** ChaCha20 with the Poly1305 authenticator, RFC 8439 */
	CHACHA20_POLY1305(2, "ChaCha20-Poly1305");

	/** The length of the nonce both ciphers take, in bytes: 96 bits */
	private static final int NONCE_LENGTH = 12;

	/** The length of the GCM authentication tag, in bits */
	private static final int GCM_TAG_LENGTH_BITS = 128;

	private final int id;

	private final String transformation;

	EnvelopeCipher(final int id, final String transformation)
	{
		this.id = id;
		this.transformation = transformation;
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
	 * The transformation {@link Cipher#getInstance(String)} takes for this cipher
	 *
	 * @return the transformation
	 */
	public String transformation()
	{
		return transformation;
	}

	/**
	 * The length of the nonce this cipher takes
	 *
	 * @return the length in bytes, 12 for both ciphers
	 */
	public int nonceLength()
	{
		return NONCE_LENGTH;
	}

	/**
	 * A cipher of this transformation, initialized with the given key and nonce
	 *
	 * @param mode
	 *            {@link Cipher#ENCRYPT_MODE} or {@link Cipher#DECRYPT_MODE}
	 * @param key
	 *            the content key
	 * @param nonce
	 *            the nonce, {@link #nonceLength()} bytes
	 * @return the initialized cipher
	 * @throws GeneralSecurityException
	 *             if no provider offers the transformation or the key does not fit it
	 */
	public Cipher newCipher(final int mode, final SecretKey key, final byte[] nonce)
		throws GeneralSecurityException
	{
		Cipher cipher = Cipher.getInstance(transformation);
		cipher.init(mode, key, parameters(nonce));
		return cipher;
	}

	private AlgorithmParameterSpec parameters(final byte[] nonce)
	{
		return switch (this)
		{
			case AES_GCM -> new GCMParameterSpec(GCM_TAG_LENGTH_BITS, nonce);
			case CHACHA20_POLY1305 -> new IvParameterSpec(nonce);
		};
	}

	/**
	 * The cipher of the given transformation, compared without regard to case as
	 * {@link Cipher#getInstance(String)} compares it
	 *
	 * @param transformation
	 *            the transformation as {@link Cipher#getInstance(String)} takes it
	 * @return the cipher, or empty if the envelope cannot name the transformation
	 */
	public static Optional<EnvelopeCipher> find(final String transformation)
	{
		return Arrays.stream(values())
			.filter(cipher -> cipher.transformation.equalsIgnoreCase(transformation)).findFirst();
	}

	/**
	 * The cipher of the given transformation, compared without regard to case as
	 * {@link Cipher#getInstance(String)} compares it
	 *
	 * @param transformation
	 *            the transformation as {@link Cipher#getInstance(String)} takes it
	 * @return the cipher
	 * @throws IllegalArgumentException
	 *             if the envelope cannot name the transformation
	 */
	public static EnvelopeCipher ofTransformation(final String transformation)
	{
		return find(transformation)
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
