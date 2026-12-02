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
package io.github.astrapi69.mystic.crypt.openpgp;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.HexFormat;
import java.util.Iterator;

import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.api.OpenPGPApi;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.SignatureParameters;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder;

/**
 * OpenPGP keys and detached signatures for tests, made at run time with Bouncy Castle and never
 * written anywhere but into the test's temporary directory. No key is protected by a passphrase:
 * they sign nothing but the bytes of a test.
 * <p>
 * The signatures are made packet by packet and not through the library's signing API, so that a
 * test can date one after its key expired, give it a digest the policy refuses or a type that is no
 * signature over a file - the cases a verifier exists for.
 */
public final class ThrowawayOpenPgpKeys
{

	private static final OpenPGPApi API = new BcOpenPGPApi();

	private ThrowawayOpenPgpKeys()
	{
	}

	/**
	 * A version 4 key in the shape gpg gives a new key: an Ed25519 primary key that certifies, and
	 * an Ed25519 subkey that signs. Bouncy Castle lets such a key expire five years after it was
	 * made
	 *
	 * @param userId
	 *            the user ID of the key
	 * @param created
	 *            when the key says it was made
	 * @return the key with its secret parts
	 */
	public static OpenPGPKey ed25519WithSigningSubkey(final String userId, final Instant created)
		throws PGPException
	{
		return API.generateKey(PublicKeyPacket.VERSION_4, Date.from(created))
			.withPrimaryKey(generator -> generator.generateLegacyEd25519KeyPair())
			.addSigningSubkey(generator -> generator.generateLegacyEd25519KeyPair())
			.addUserId(userId).build();
	}

	/**
	 * A version 4 RSA key that certifies and signs itself and has no subkey
	 *
	 * @param userId
	 *            the user ID of the key
	 * @param created
	 *            when the key says it was made
	 * @return the key with its secret parts
	 */
	public static OpenPGPKey rsaWithoutSubkey(final String userId, final Instant created)
		throws PGPException
	{
		return API.generateKey(PublicKeyPacket.VERSION_4, Date.from(created))
			.singletonRSAKey(3072, userId).build();
	}

	/**
	 * The key with a revocation of its primary key
	 *
	 * @param key
	 *            the key to revoke
	 * @param reason
	 *            the reason for revocation, one of
	 *            {@link org.bouncycastle.bcpg.sig.RevocationReasonTags}
	 * @param revokedAt
	 *            when the revocation says it was made
	 * @return the revoked key
	 */
	public static OpenPGPKey revoked(final OpenPGPKey key, final byte reason,
		final Instant revokedAt) throws PGPException
	{
		return API.editKey(key).revokeKey(new SignatureParameters.Callback()
		{
			@Override
			public SignatureParameters apply(final SignatureParameters parameters)
			{
				return parameters.setSignatureCreationTime(Date.from(revokedAt))
					.setHashedSubpacketsFunction(subpackets -> {
						subpackets.setRevocationReason(false, reason, "");
						return subpackets;
					});
			}
		}).done();
	}

	/**
	 * The public part of the key, armored, as a key file holds it
	 *
	 * @param key
	 *            the key
	 * @return the armored public key
	 */
	public static String publicKeyOf(final OpenPGPKey key) throws IOException
	{
		return key.toCertificate().toAsciiArmoredString();
	}

	/**
	 * The full fingerprint of the key's primary key in upper case hex
	 *
	 * @param key
	 *            the key
	 * @return the fingerprint
	 */
	public static String fingerprintOf(final OpenPGPKey key)
	{
		return HexFormat.of().withUpperCase().formatHex(key.getFingerprint());
	}

	/**
	 * The key ID of the key that {@link #sign} signs with, as sixteen upper case hex digits
	 *
	 * @param key
	 *            the key
	 * @return the key ID
	 */
	public static String signingKeyIdOf(final OpenPGPKey key)
	{
		return String.format("%016X", signingKeyOf(key).getKeyID());
	}

	/**
	 * An armored detached signature over the data: binary, with SHA-512, never expiring
	 *
	 * @param key
	 *            the key to sign with; its signing subkey signs when it has one, else its primary
	 *            key
	 * @param data
	 *            what is signed
	 * @param created
	 *            when the signature says it was made
	 * @return the armored signature
	 */
	public static String sign(final OpenPGPKey key, final byte[] data, final Instant created)
		throws PGPException, IOException
	{
		return sign(key, data, created, PGPSignature.BINARY_DOCUMENT, HashAlgorithmTags.SHA512, 0);
	}

	/**
	 * An armored detached signature over the data
	 *
	 * @param key
	 *            the key to sign with; its signing subkey signs when it has one, else its primary
	 *            key
	 * @param data
	 *            what is signed
	 * @param created
	 *            when the signature says it was made
	 * @param signatureType
	 *            the OpenPGP signature type, one of the constants of {@link PGPSignature}
	 * @param hashAlgorithm
	 *            the digest, one of {@link HashAlgorithmTags}
	 * @param expiresAfterSeconds
	 *            how long after its creation the signature expires; 0 for never
	 * @return the armored signature
	 */
	public static String sign(final OpenPGPKey key, final byte[] data, final Instant created,
		final int signatureType, final int hashAlgorithm, final long expiresAfterSeconds)
		throws PGPException, IOException
	{
		PGPSecretKey secretKey = signingKeyOf(key);
		PGPPublicKey publicKey = secretKey.getPublicKey();
		PGPSignatureGenerator generator = new PGPSignatureGenerator(
			new BcPGPContentSignerBuilder(publicKey.getAlgorithm(), hashAlgorithm), publicKey);
		generator.init(signatureType, secretKey.extractPrivateKey(null));
		PGPSignatureSubpacketGenerator hashed = new PGPSignatureSubpacketGenerator();
		hashed.setSignatureCreationTime(false, Date.from(created));
		hashed.setIssuerFingerprint(false, publicKey);
		if (expiresAfterSeconds > 0)
		{
			hashed.setSignatureExpirationTime(false, expiresAfterSeconds);
		}
		generator.setHashedSubpackets(hashed.generate());
		PGPSignatureSubpacketGenerator unhashed = new PGPSignatureSubpacketGenerator();
		unhashed.setIssuerKeyID(false, publicKey.getKeyID());
		generator.setUnhashedSubpackets(unhashed.generate());
		generator.update(data);
		return armored(generator.generate());
	}

	private static PGPSecretKey signingKeyOf(final OpenPGPKey key)
	{
		PGPSecretKeyRing ring = key.getPGPSecretKeyRing();
		for (Iterator<PGPSecretKey> secretKeys = ring.getSecretKeys(); secretKeys.hasNext();)
		{
			PGPSecretKey candidate = secretKeys.next();
			if (!candidate.isMasterKey() && candidate.isSigningKey())
			{
				return candidate;
			}
		}
		return ring.getSecretKey();
	}

	private static String armored(final PGPSignature signature) throws IOException
	{
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		try (ArmoredOutputStream armor = new ArmoredOutputStream(bytes))
		{
			signature.encode(armor);
		}
		return bytes.toString(StandardCharsets.US_ASCII);
	}
}
