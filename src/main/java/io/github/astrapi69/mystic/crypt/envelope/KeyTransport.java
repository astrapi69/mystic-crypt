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
import java.security.Key;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/**
 * How a {@link KeyEnvelope} encrypted its content key with the public key, each with the number the
 * envelope stores for it. The numbers are part of the persisted format: a number is never reused
 * for another transport.
 * <p>
 * Each transport sets its parameters itself, on the transformation {@value #TRANSFORMATION}, rather
 * than relying on what a provider makes of a name such as
 * {@code RSA/ECB/OAEPWithSHA-256AndMGF1Padding}: the JDK's SunJCE provider takes MGF1 over SHA-1
 * for that name, Bouncy Castle MGF1 over SHA-256, so the same name gives two different ciphers.
 * {@code RSA/ECB/PKCS1Padding} has no number: the envelope does not write a content key under PKCS
 * #1 v1.5 padding.
 */
public enum KeyTransport
{

	/**
	 * RSA-OAEP with SHA-1 as the hash of the label and MGF1 over SHA-1, the default parameters of
	 * RFC 8017, appendix A.2.1, and the transport of the hybrid encryption since it took OAEP
	 */
	RSA_OAEP_SHA1(1, "SHA-1", MGF1ParameterSpec.SHA1, "RSA/ECB/OAEPWithSHA1AndMGF1Padding",
		"RSA/ECB/OAEPWithSHA-1AndMGF1Padding"),

	/**
	 * RSA-OAEP with SHA-256 as the hash of the label and MGF1 over SHA-256, the parameters RFC
	 * 7518, section 4.3, names {@code RSA-OAEP-256}
	 */
	RSA_OAEP_SHA256(2, "SHA-256", MGF1ParameterSpec.SHA256, "RSA/ECB/OAEPWithSHA256AndMGF1Padding",
		"RSA/ECB/OAEPWithSHA-256AndMGF1Padding");

	/** The transformation every transport takes its cipher from, with its own parameters */
	public static final String TRANSFORMATION = "RSA/ECB/OAEPPadding";

	private final int id;

	private final String hash;

	private final MGF1ParameterSpec maskHash;

	private final List<String> transformations;

	KeyTransport(final int id, final String hash, final MGF1ParameterSpec maskHash,
		final String... transformations)
	{
		this.id = id;
		this.hash = hash;
		this.maskHash = maskHash;
		this.transformations = List.of(transformations);
	}

	/**
	 * The number the envelope stores for this transport
	 *
	 * @return the number, 1 to 255
	 */
	public int id()
	{
		return id;
	}

	/**
	 * The parameters of this transport: the hash of the label, MGF1 over its hash and the empty
	 * label
	 *
	 * @return the parameters
	 */
	public OAEPParameterSpec parameters()
	{
		return new OAEPParameterSpec(hash, "MGF1", maskHash, PSource.PSpecified.DEFAULT);
	}

	/**
	 * A cipher of this transport, initialized with the given key and this transport's parameters
	 *
	 * @param mode
	 *            {@link Cipher#ENCRYPT_MODE} with a public key or {@link Cipher#DECRYPT_MODE} with
	 *            a private key
	 * @param key
	 *            the RSA key
	 * @return the initialized cipher
	 * @throws GeneralSecurityException
	 *             if no provider offers the transformation or the key does not fit it
	 */
	public Cipher newCipher(final int mode, final Key key) throws GeneralSecurityException
	{
		Cipher cipher = Cipher.getInstance(TRANSFORMATION);
		cipher.init(mode, key, parameters());
		return cipher;
	}

	/**
	 * The transport of the given transformation, compared without regard to case as
	 * {@link Cipher#getInstance(String)} compares it; both spellings of the hash name it, with and
	 * without the hyphen
	 *
	 * @param transformation
	 *            the transformation of the RSA cipher, as the model of an encryptor or decryptor
	 *            names it
	 * @return the transport, or empty if the envelope cannot name the transformation
	 */
	public static Optional<KeyTransport> ofTransformation(final String transformation)
	{
		return Arrays.stream(values()).filter(transport -> transport.transformations.stream()
			.anyMatch(name -> name.equalsIgnoreCase(transformation))).findFirst();
	}

	/**
	 * The transport of the given number, as an envelope stores it
	 *
	 * @param id
	 *            the number
	 * @return the transport
	 * @throws IllegalArgumentException
	 *             if no transport has the number
	 */
	public static KeyTransport ofId(final int id)
	{
		return Arrays.stream(values()).filter(transport -> transport.id == id).findFirst()
			.orElseThrow(() -> new IllegalArgumentException("the key envelope names key transport "
				+ id + ", which this release does not know; it knows " + names()));
	}

	/**
	 * Every transport with its number and the transformation that names it, for a message
	 *
	 * @return the transports, for example
	 *         {@code 1 RSA/ECB/OAEPWithSHA1AndMGF1Padding, 2 RSA/ECB/OAEPWithSHA256AndMGF1Padding}
	 */
	public static String names()
	{
		return Arrays.stream(values()).map(KeyTransport::toString)
			.collect(Collectors.joining(", "));
	}

	/**
	 * The number and the first transformation that names this transport
	 *
	 * @return for example {@code 2 RSA/ECB/OAEPWithSHA256AndMGF1Padding}
	 */
	@Override
	public String toString()
	{
		return id + " " + transformations.get(0);
	}
}
