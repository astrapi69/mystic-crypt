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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;

import org.bouncycastle.bcpg.ArmoredInputStream;
import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.BCPGOutputStream;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.SignaturePacket;
import org.bouncycastle.bcpg.SignatureSubpacket;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.api.OpenPGPApi;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPKeyGenerator;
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
	 * A key of a given version with an Ed25519 primary key and an Ed25519 subkey that signs, in the
	 * form RFC 9580 gives Ed25519 keys, the only one version 6 knows
	 *
	 * @param version
	 *            the version, 4 or 6
	 * @param userId
	 *            the user ID of the key
	 * @param created
	 *            when the key says it was made
	 * @return the key with its secret parts
	 */
	public static OpenPGPKey ed25519WithSigningSubkey(final int version, final String userId,
		final Instant created) throws PGPException
	{
		return API.generateKey(version, Date.from(created))
			.withPrimaryKey(generator -> generator.generateEd25519KeyPair())
			.addSigningSubkey(generator -> generator.generateEd25519KeyPair()).addUserId(userId)
			.build();
	}

	/**
	 * A key as {@link #ed25519WithSigningSubkey(String, Instant)} makes it, with a second user ID
	 * and a revocation of the first one: an address its owner has given up. Neither key of it is
	 * revoked by that
	 *
	 * @param userId
	 *            the user ID that stays
	 * @param created
	 *            when the key says it was made
	 * @param givenUpAt
	 *            when the revocation of the first user ID says it was made
	 * @return the key with its secret parts
	 */
	public static OpenPGPKey ed25519WithARevokedFirstUserId(final String userId,
		final Instant created, final Instant givenUpAt) throws PGPException
	{
		OpenPGPKey twoUserIds = API.generateKey(PublicKeyPacket.VERSION_4, Date.from(created))
			.withPrimaryKey(generator -> generator.generateLegacyEd25519KeyPair())
			.addSigningSubkey(generator -> generator.generateLegacyEd25519KeyPair())
			.addUserId("Given Up <given-up@example.org>").addUserId(userId).build();
		return API.editKey(twoUserIds).revokeIdentity(
			twoUserIds.getPrimaryKey().getUserIDs().getFirst(), new SignatureParameters.Callback()
			{
				@Override
				public SignatureParameters apply(final SignatureParameters parameters)
				{
					return parameters.setSignatureCreationTime(Date.from(givenUpAt))
						.setHashedSubpacketsFunction(subpackets -> {
							subpackets.setRevocationReason(false,
								RevocationReasonTags.USER_NO_LONGER_VALID, "");
							return subpackets;
						});
				}
			}).done();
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
	 * A key as {@link #ed25519WithSigningSubkey(String, Instant)} makes it, whose signing subkey is
	 * bound to the primary key by a signature of the given time and expires as given
	 *
	 * @param userId
	 *            the user ID of the key
	 * @param created
	 *            when the primary key and the subkey say they were made
	 * @param subkeyBound
	 *            when the binding signature of the subkey says it was made
	 * @param subkeyExpiresAfterSeconds
	 *            how long after its creation the subkey expires; 0 for never
	 * @return the key with its secret parts
	 */
	public static OpenPGPKey ed25519WithSigningSubkey(final String userId, final Instant created,
		final Instant subkeyBound, final long subkeyExpiresAfterSeconds) throws PGPException
	{
		SignatureParameters.Callback binding = new SignatureParameters.Callback()
		{
			@Override
			public SignatureParameters apply(final SignatureParameters parameters)
			{
				return parameters.setSignatureCreationTime(Date.from(subkeyBound))
					.setHashedSubpacketsFunction(subpackets -> {
						subpackets.setKeyExpirationTime(false, subkeyExpiresAfterSeconds);
						return subpackets;
					});
			}
		};
		SignatureParameters.Callback backSignature = new SignatureParameters.Callback()
		{
			@Override
			public SignatureParameters apply(final SignatureParameters parameters)
			{
				return parameters.setSignatureCreationTime(Date.from(subkeyBound));
			}
		};
		return API.generateKey(PublicKeyPacket.VERSION_4, Date.from(created))
			.withPrimaryKey(generator -> generator.generateLegacyEd25519KeyPair())
			.addSigningSubkey(generator -> generator.generateLegacyEd25519KeyPair(), binding,
				backSignature)
			.addUserId(userId).build();
	}

	/**
	 * A version 4 key with an Ed25519 primary key and Ed25519 subkeys that sign and expire as
	 * given, the secret parts protected with a passphrase
	 *
	 * @param userId
	 *            the user ID of the key
	 * @param created
	 *            when the primary key and the subkeys say they were made
	 * @param passphrase
	 *            the passphrase, which stays the caller's: Bouncy Castle overwrites the array it is
	 *            given, so it gets a copy
	 * @param subkeysExpireAfterSeconds
	 *            one number for each subkey, how long after its creation it expires; 0 for never
	 * @return the key with its secret parts
	 */
	public static OpenPGPKey ed25519WithExpiringSubkeys(final String userId, final Instant created,
		final char[] passphrase, final long... subkeysExpireAfterSeconds) throws PGPException
	{
		OpenPGPKeyGenerator.WithPrimaryKey key = API
			.generateKey(PublicKeyPacket.VERSION_4, Date.from(created))
			.withPrimaryKey(generator -> generator.generateLegacyEd25519KeyPair());
		for (long expiresAfterSeconds : subkeysExpireAfterSeconds)
		{
			key.addSigningSubkey(generator -> generator.generateLegacyEd25519KeyPair(),
				SignatureParameters.Callback.Util.modifyHashedSubpackets(subpackets -> {
					subpackets.setKeyExpirationTime(false, expiresAfterSeconds);
					return subpackets;
				}), null);
		}
		return key.addUserId(userId).build(passphrase.clone());
	}

	/**
	 * The key with a revocation of its signing subkey, its primary key untouched
	 *
	 * @param key
	 *            a key with a signing subkey
	 * @param reason
	 *            the reason for revocation, one of
	 *            {@link org.bouncycastle.bcpg.sig.RevocationReasonTags}
	 * @param revokedAt
	 *            when the revocation says it was made
	 * @return the key with the revoked subkey
	 */
	public static OpenPGPKey withRevokedSigningSubkey(final OpenPGPKey key, final byte reason,
		final Instant revokedAt) throws PGPException
	{
		OpenPGPCertificate.OpenPGPComponentKey subkey = key
			.getKey(signingKeyOf(key).getPublicKey().getKeyIdentifier());
		return API.editKey(key).revokeComponentKey(subkey, new SignatureParameters.Callback()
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
	 * The key with a revocation of its primary key that carries no reason for revocation at all
	 *
	 * @param key
	 *            the key to revoke
	 * @param revokedAt
	 *            when the revocation says it was made
	 * @return the revoked key
	 */
	public static OpenPGPKey revokedWithoutAReason(final OpenPGPKey key, final Instant revokedAt)
		throws PGPException
	{
		return API.editKey(key).revokeKey(new SignatureParameters.Callback()
		{
			@Override
			public SignatureParameters apply(final SignatureParameters parameters)
			{
				return parameters.setSignatureCreationTime(Date.from(revokedAt));
			}
		}).done();
	}

	/**
	 * The revocation certificate of a revoked key as gpg writes one: the revocation signature of
	 * its primary key alone, armored as a public key block
	 *
	 * @param revokedKey
	 *            a key made by {@link #revoked}
	 * @return the armored revocation certificate
	 */
	public static String revocationCertificateOf(final OpenPGPKey revokedKey) throws IOException
	{
		PGPSignature revocation = revokedKey.getPrimaryKey().getPGPPublicKey()
			.getSignaturesOfType(PGPSignature.KEY_REVOCATION).next();
		return armored(revocation).replace("PGP SIGNATURE", "PGP PUBLIC KEY BLOCK");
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
	 * The bytes inside an armored key or signature, as a binary key ring or a {@code .sig} file
	 * holds them
	 *
	 * @param armored
	 *            an armored block
	 * @return the bytes the armor wraps
	 */
	public static byte[] withoutArmor(final String armored) throws IOException
	{
		try (ArmoredInputStream in = new ArmoredInputStream(
			new ByteArrayInputStream(armored.getBytes(StandardCharsets.US_ASCII))))
		{
			return in.readAllBytes();
		}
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
		return armored(signature(signingKeyOf(key), data, created, signatureType, hashAlgorithm,
			expiresAfterSeconds, true));
	}

	/**
	 * An armored detached signature over the data, made with the primary key also where the key has
	 * a signing subkey: binary, with SHA-512, never expiring
	 *
	 * @param key
	 *            the key whose primary key signs
	 * @param data
	 *            what is signed
	 * @param created
	 *            when the signature says it was made
	 * @return the armored signature
	 */
	public static String signWithPrimaryKey(final OpenPGPKey key, final byte[] data,
		final Instant created) throws PGPException, IOException
	{
		return armored(signature(key.getPGPSecretKeyRing().getSecretKey(), data, created,
			PGPSignature.BINARY_DOCUMENT, HashAlgorithmTags.SHA512, 0, true));
	}

	/**
	 * An armored detached signature over the data that carries neither the fingerprint nor the key
	 * ID of the key that made it: binary, with SHA-512, never expiring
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
	public static String signWithoutNamingTheKey(final OpenPGPKey key, final byte[] data,
		final Instant created) throws PGPException, IOException
	{
		PGPSignature signature = signature(signingKeyOf(key), data, created,
			PGPSignature.BINARY_DOCUMENT, HashAlgorithmTags.SHA512, 0, false);
		// the generator puts the key ID into the unhashed subpackets when nothing names the key;
		// a signature does not cover that area, so the packet is written again without it
		SignaturePacket packet = packetOf(signature);
		return armored(new SignaturePacket(packet.getVersion(), packet.getSignatureType(), 0L,
			packet.getKeyAlgorithm(), packet.getHashAlgorithm(), packet.getHashedSubPackets(),
			new SignatureSubpacket[0], packet.getFingerPrint(), packet.getSignature()));
	}

	/**
	 * An armored detached signature over the data whose packet claims to be an RSA signature,
	 * whatever key made it: binary, with SHA-512, never expiring
	 *
	 * @param key
	 *            a key that is not an RSA key; its signing subkey signs when it has one, else its
	 *            primary key
	 * @param data
	 *            what is signed
	 * @param created
	 *            when the signature says it was made
	 * @return the armored signature
	 */
	public static String signClaimingToBeRsa(final OpenPGPKey key, final byte[] data,
		final Instant created) throws PGPException, IOException
	{
		SignaturePacket packet = packetOf(signature(signingKeyOf(key), data, created,
			PGPSignature.BINARY_DOCUMENT, HashAlgorithmTags.SHA512, 0, true));
		return armored(new SignaturePacket(packet.getVersion(), packet.getSignatureType(),
			packet.getKeyID(), PublicKeyAlgorithmTags.RSA_GENERAL, packet.getHashAlgorithm(),
			packet.getHashedSubPackets(), packet.getUnhashedSubPackets(), packet.getFingerPrint(),
			packet.getSignature()));
	}

	private static SignaturePacket packetOf(final PGPSignature signature) throws IOException
	{
		return (SignaturePacket)new BCPGInputStream(
			new ByteArrayInputStream(signature.getEncoded())).readPacket();
	}

	private static String armored(final SignaturePacket packet) throws IOException
	{
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		try (ArmoredOutputStream armor = new ArmoredOutputStream(bytes))
		{
			packet.encode(new BCPGOutputStream(armor));
		}
		return bytes.toString(StandardCharsets.US_ASCII);
	}

	/**
	 * The detached signatures over the data of both keys in one armored block, as gpg writes the
	 * signatures of several signers: binary, with SHA-512, never expiring
	 *
	 * @param first
	 *            the key whose signature comes first
	 * @param second
	 *            the key whose signature comes second
	 * @param data
	 *            what is signed
	 * @param created
	 *            when the signatures say they were made
	 * @return the armored block with the two signatures
	 */
	public static String signInOneBlock(final OpenPGPKey first, final OpenPGPKey second,
		final byte[] data, final Instant created) throws PGPException, IOException
	{
		return signInOneBlock(List.of(first, second), data, created);
	}

	/**
	 * The detached signatures over the data of every given key in one armored block, in the order
	 * given; a key that is given several times signs several times
	 *
	 * @param signers
	 *            the keys that sign
	 * @param data
	 *            what is signed
	 * @param created
	 *            when the signatures say they were made
	 * @return the armored block with one signature per given key
	 */
	public static String signInOneBlock(final List<OpenPGPKey> signers, final byte[] data,
		final Instant created) throws PGPException, IOException
	{
		PGPSignature[] signatures = new PGPSignature[signers.size()];
		for (int index = 0; index < signatures.length; index++)
		{
			signatures[index] = signature(signingKeyOf(signers.get(index)), data, created,
				PGPSignature.BINARY_DOCUMENT, HashAlgorithmTags.SHA512, 0, true);
		}
		return armored(signatures);
	}

	private static PGPSignature signature(final PGPSecretKey secretKey, final byte[] data,
		final Instant created, final int signatureType, final int hashAlgorithm,
		final long expiresAfterSeconds, final boolean namingTheKey) throws PGPException
	{
		PGPPublicKey publicKey = secretKey.getPublicKey();
		PGPSignatureGenerator generator = new PGPSignatureGenerator(
			new BcPGPContentSignerBuilder(publicKey.getAlgorithm(), hashAlgorithm), publicKey);
		generator.init(signatureType, secretKey.extractPrivateKey(null));
		PGPSignatureSubpacketGenerator hashed = new PGPSignatureSubpacketGenerator();
		hashed.setSignatureCreationTime(false, Date.from(created));
		if (expiresAfterSeconds > 0)
		{
			hashed.setSignatureExpirationTime(false, expiresAfterSeconds);
		}
		PGPSignatureSubpacketGenerator unhashed = new PGPSignatureSubpacketGenerator();
		if (namingTheKey)
		{
			hashed.setIssuerFingerprint(false, publicKey);
			unhashed.setIssuerKeyID(false, publicKey.getKeyID());
		}
		generator.setHashedSubpackets(hashed.generate());
		generator.setUnhashedSubpackets(unhashed.generate());
		generator.update(data);
		return generator.generate();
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

	private static String armored(final PGPSignature... signatures) throws IOException
	{
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		try (ArmoredOutputStream armor = new ArmoredOutputStream(bytes))
		{
			for (PGPSignature signature : signatures)
			{
				signature.encode(armor);
			}
		}
		return bytes.toString(StandardCharsets.US_ASCII);
	}
}
