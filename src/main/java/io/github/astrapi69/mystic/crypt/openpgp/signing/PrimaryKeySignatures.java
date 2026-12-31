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

import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPrivateKey;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey.OpenPGPSecretKey;

import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * Starts a signature a primary key makes about itself or one of its subkeys
 */
final class PrimaryKeySignatures
{

	private PrimaryKeySignatures()
	{
	}

	/**
	 * Opens the primary key and starts a signature with it
	 *
	 * @param primaryKey
	 *            the secret part of the primary key, still locked
	 * @param primary
	 *            the public part of the primary key
	 * @param signatureType
	 *            what the signature says, one of the constants of
	 *            {@link org.bouncycastle.openpgp.PGPSignature}
	 * @param passphrase
	 *            the passphrase of the primary key; it is not cleared, the copy made of it is
	 * @param implementation
	 *            the implementation of OpenPGP that signs
	 * @return the signature, to be given its subpackets and what it is about
	 * @throws PGPException
	 *             if the implementation refuses
	 */
	static PGPSignatureGenerator startedBy(final OpenPGPSecretKey primaryKey,
		final PGPPublicKey primary, final int signatureType, final char[] passphrase,
		final OpenPGPImplementation implementation) throws PGPException
	{
		try (SecretCopies copies = SecretCopies.open())
		{
			PGPPrivateKey opened = primaryKey.unlock(locked -> copies.hold(passphrase.clone()))
				.getKeyPair().getPrivateKey();
			PGPSignatureGenerator signature = new PGPSignatureGenerator(
				implementation.pgpContentSignerBuilder(primary.getAlgorithm(),
					implementation.policy().getDefaultCertificationSignatureHashAlgorithm()),
				primary);
			signature.init(signatureType, opened);
			return signature;
		}
	}
}
