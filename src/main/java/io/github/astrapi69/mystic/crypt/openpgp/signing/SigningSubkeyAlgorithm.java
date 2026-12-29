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
package io.github.astrapi69.mystic.crypt.openpgp.signing;

import java.util.Arrays;
import java.util.Locale;
import java.util.stream.Collectors;

import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPKeyPair;
import org.bouncycastle.openpgp.api.KeyPairGeneratorCallback;
import org.bouncycastle.openpgp.operator.PGPKeyPairGenerator;

/**
 * The algorithms {@link OpenPgpSigningSubkeys} makes a signing subkey with, named as gpg names them
 */
public enum SigningSubkeyAlgorithm
{

	/** RSA with 4096 bits, which every OpenPGP program reads */
	RSA4096(generator -> generator.generateRsaKeyPair(4096)),

	/** Ed25519 in the form gpg writes it, with short keys and signatures */
	ED25519(PGPKeyPairGenerator::generateLegacyEd25519KeyPair);

	private final KeyPairGeneratorCallback keyPairs;

	SigningSubkeyAlgorithm(final KeyPairGeneratorCallback keyPairs)
	{
		this.keyPairs = keyPairs;
	}

	/**
	 * The algorithm gpg names so
	 *
	 * @param name
	 *            {@code rsa4096} or {@code ed25519}
	 * @return the algorithm
	 * @throws IllegalArgumentException
	 *             if no subkey is made with an algorithm of that name
	 */
	public static SigningSubkeyAlgorithm named(final String name)
	{
		return Arrays.stream(values()).filter(algorithm -> algorithm.gpgName().equals(name))
			.findFirst()
			.orElseThrow(() -> new IllegalArgumentException("unknown algorithm '" + name
				+ "' for a signing subkey. Use " + Arrays.stream(values())
					.map(SigningSubkeyAlgorithm::gpgName).collect(Collectors.joining(" or "))));
	}

	/**
	 * The name gpg prints for the algorithm
	 *
	 * @return for example {@code rsa4096}
	 */
	public String gpgName()
	{
		return name().toLowerCase(Locale.ROOT);
	}

	/** A new key pair of this algorithm */
	PGPKeyPair keyPairOf(final PGPKeyPairGenerator generator) throws PGPException
	{
		return keyPairs.generateFrom(generator);
	}
}
