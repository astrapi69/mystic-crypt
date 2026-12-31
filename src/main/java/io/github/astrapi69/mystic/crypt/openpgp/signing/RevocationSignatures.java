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

import java.util.Date;

import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPrivateKey;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey.OpenPGPSecretKey;

import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * The signature with which a primary key revokes itself or one of its subkeys
 */
final class RevocationSignatures
{

	private RevocationSignatures()
	{
	}

	/**
	 * Signs the revocation
	 *
	 * @param primaryKey
	 *            the secret part of the primary key, still locked
	 * @param primary
	 *            the public part of the primary key
	 * @param revoked
	 *            what is revoked: the public part of the primary key itself or a subkey of it
	 * @param reason
	 *            the reason, one of {@link org.bouncycastle.bcpg.sig.RevocationReasonTags}
	 * @param now
	 *            when the revocation says it was made
	 * @param passphrase
	 *            the passphrase of the primary key; it is not cleared, the copy made of it is
	 * @param implementation
	 *            the implementation of OpenPGP that signs
	 * @return the revocation (RFC 9580, 5.2.1.11 and 5.2.1.12)
	 * @throws PGPException
	 *             if the implementation refuses
	 */
	static PGPSignature signed(final OpenPGPSecretKey primaryKey, final PGPPublicKey primary,
		final PGPPublicKey revoked, final byte reason, final Date now, final char[] passphrase,
		final OpenPGPImplementation implementation) throws PGPException
	{
		try (SecretCopies copies = SecretCopies.open())
		{
			PGPPrivateKey opened = primaryKey.unlock(locked -> copies.hold(passphrase.clone()))
				.getKeyPair().getPrivateKey();
			PGPSignatureGenerator revocation = new PGPSignatureGenerator(
				implementation.pgpContentSignerBuilder(primary.getAlgorithm(),
					implementation.policy().getDefaultCertificationSignatureHashAlgorithm()),
				primary);
			boolean ofItself = revoked.isMasterKey();
			revocation.init(ofItself ? PGPSignature.KEY_REVOCATION : PGPSignature.SUBKEY_REVOCATION,
				opened);
			PGPSignatureSubpacketGenerator signedToo = new PGPSignatureSubpacketGenerator();
			signedToo.setIssuerFingerprint(false, primary);
			signedToo.setSignatureCreationTime(false, now);
			signedToo.setRevocationReason(false, reason, "");
			revocation.setHashedSubpackets(signedToo.generate());
			return ofItself
				? revocation.generateCertification(primary)
				: revocation.generateCertification(primary, revoked);
		}
	}
}
