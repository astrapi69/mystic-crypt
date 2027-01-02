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

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.Iterator;

import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.attr.ImageAttribute;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.PGPUserAttributeSubpacketVector;
import org.bouncycastle.openpgp.PGPUserAttributeSubpacketVectorGenerator;
import org.bouncycastle.openpgp.PGPV3SignatureGenerator;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder;

/**
 * A throwaway key in the shape gpg gives one, made signature by signature: version 4, an Ed25519
 * primary key that certifies and signs, a subkey that signs, and what the primary key says about
 * itself in the signatures over its user IDs alone. Bouncy Castle's own keys say it in a signature
 * over the key, which gpg reads and does not make for such a key
 */
public final class GpgShapedOpenPgpKey
{

	/** What a key of this kind is for that certifies and signs */
	public static final int SIGNS = KeyFlags.CERTIFY_OTHER | KeyFlags.SIGN_DATA;

	/** What a key of this kind is for that only certifies */
	public static final int CERTIFIES = KeyFlags.CERTIFY_OTHER;

	/** For a signature that does not say what the key is for */
	public static final int NOT_SAID = -1;

	private static final String REPLACED = "Replaced <replaced@example.org>";

	private final OpenPGPKey made;

	private final Date created;

	private PGPPublicKey primaryKey;

	private GpgShapedOpenPgpKey(final OpenPGPKey made)
	{
		this.made = made;
		PGPPublicKey plain = made.getPrimaryKey().getPGPPublicKey();
		this.created = plain.getCreationTime();
		for (Iterator<String> userIds = plain.getUserIDs(); userIds.hasNext();)
		{
			plain = PGPPublicKey.removeCertification(plain, userIds.next());
		}
		for (Iterator<PGPSignature> overTheKey = plain
			.getSignaturesOfType(PGPSignature.DIRECT_KEY); overTheKey.hasNext();)
		{
			plain = PGPPublicKey.removeCertification(plain, overTheKey.next());
		}
		this.primaryKey = plain;
	}

	/**
	 * A key without any user ID yet
	 *
	 * @param created
	 *            when the key says it was made
	 * @return the key
	 */
	public static GpgShapedOpenPgpKey madeAt(final Instant created) throws PGPException
	{
		return new GpgShapedOpenPgpKey(
			ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(REPLACED, created));
	}

	/**
	 * A key without any user ID yet, whose subkey expires
	 *
	 * @param created
	 *            when the key says it was made
	 * @param subkeyExpires
	 *            when its subkey expires
	 * @return the key
	 */
	public static GpgShapedOpenPgpKey madeAt(final Instant created, final Instant subkeyExpires)
		throws PGPException
	{
		return new GpgShapedOpenPgpKey(ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(REPLACED,
			created, created, Duration.between(created, subkeyExpires).toSeconds()));
	}

	/**
	 * The keys of another one, again without any user ID: another copy of it, that can say
	 * something else
	 *
	 * @param key
	 *            a key made here
	 * @return the copy
	 */
	public static GpgShapedOpenPgpKey anotherCopyOf(final OpenPGPKey key)
	{
		return new GpgShapedOpenPgpKey(key);
	}

	/**
	 * Has the primary key certify a user ID, the first time or again. A user ID that is new comes
	 * behind the ones the key has
	 *
	 * @param userId
	 *            the user ID
	 * @param certified
	 *            when the signature says it was made
	 * @param expires
	 *            when it says the key expires, null when it says nothing about that
	 * @param primary
	 *            whether it marks the user ID as the primary one
	 * @return this key
	 */
	public GpgShapedOpenPgpKey certified(final String userId, final Instant certified,
		final Instant expires, final boolean primary) throws PGPException
	{
		PGPSignatureSubpacketGenerator says = saying(SIGNS, expires);
		if (primary)
		{
			says.setPrimaryUserID(false, true);
		}
		return certified(userId, certified, says);
	}

	/**
	 * Has the primary key certify a user ID, the first time or again
	 *
	 * @param userId
	 *            the user ID
	 * @param certified
	 *            when the signature says it was made
	 * @param says
	 *            what else it says
	 * @return this key
	 */
	public GpgShapedOpenPgpKey certified(final String userId, final Instant certified,
		final PGPSignatureSubpacketGenerator says) throws PGPException
	{
		return certifiedAs(PGPSignature.POSITIVE_CERTIFICATION, userId, certified, says);
	}

	/**
	 * Has the primary key certify a user ID with one of the four kinds of certification, which
	 * count the same
	 *
	 * @param type
	 *            the type of the signature
	 * @param userId
	 *            the user ID
	 * @param certified
	 *            when the signature says it was made
	 * @param says
	 *            what else it says
	 * @return this key
	 */
	public GpgShapedOpenPgpKey certifiedAs(final int type, final String userId,
		final Instant certified, final PGPSignatureSubpacketGenerator says) throws PGPException
	{
		return signed(made, userId, type, certified, says);
	}

	/**
	 * Has the primary key certify a picture of its owner, which gpg reads as it reads a user ID
	 *
	 * @param certified
	 *            when the signature says it was made
	 * @param expires
	 *            when it says the key expires
	 * @return this key
	 */
	public GpgShapedOpenPgpKey withAPicture(final Instant certified, final Instant expires)
		throws PGPException
	{
		PGPUserAttributeSubpacketVectorGenerator picture = new PGPUserAttributeSubpacketVectorGenerator();
		picture.setImageAttribute(ImageAttribute.JPEG, new byte[] { 1, 2, 3 });
		PGPUserAttributeSubpacketVector attribute = picture.generate();
		PGPSignatureGenerator generator = generatorOf(made, PGPSignature.POSITIVE_CERTIFICATION,
			certified, saying(SIGNS, expires));
		primaryKey = PGPPublicKey.addCertification(primaryKey, attribute,
			generator.generateCertification(attribute, primaryKey));
		return this;
	}

	/**
	 * Has the primary key sign itself, over no user ID: other programs than gpg say there when the
	 * key expires, and gpg reads it
	 *
	 * @param signed
	 *            when the signature says it was made
	 * @param usage
	 *            what it says the key is for
	 * @param expires
	 *            when it says the key expires, null when it says nothing about that
	 * @return this key
	 */
	public GpgShapedOpenPgpKey signedAlone(final Instant signed, final int usage,
		final Instant expires) throws PGPException
	{
		return signedAlone(signed, saying(usage, expires));
	}

	/**
	 * Has the primary key sign itself, over no user ID
	 *
	 * @param signed
	 *            when the signature says it was made
	 * @param says
	 *            what else it says
	 * @return this key
	 */
	public GpgShapedOpenPgpKey signedAlone(final Instant signed,
		final PGPSignatureSubpacketGenerator says) throws PGPException
	{
		return signedAlone(signed, says, HashAlgorithmTags.SHA512);
	}

	/**
	 * Has the primary key sign itself, over no user ID
	 *
	 * @param signed
	 *            when the signature says it was made
	 * @param says
	 *            what else it says
	 * @param hash
	 *            the hash it is made with, one of {@link HashAlgorithmTags}
	 * @return this key
	 */
	public GpgShapedOpenPgpKey signedAlone(final Instant signed,
		final PGPSignatureSubpacketGenerator says, final int hash) throws PGPException
	{
		return with(generatorOf(made, PGPSignature.DIRECT_KEY, signed, says, hash)
			.generateCertification(primaryKey));
	}

	/**
	 * Puts a signature over the primary key behind it, whoever made it
	 *
	 * @param overTheKey
	 *            the signature
	 * @return this key
	 */
	public GpgShapedOpenPgpKey with(final PGPSignature overTheKey)
	{
		primaryKey = PGPPublicKey.addCertification(primaryKey, overTheKey);
		return this;
	}

	/**
	 * Has the primary key revoke itself
	 *
	 * @param revoked
	 *            when the signature says it was made
	 * @param reason
	 *            why, one of {@link RevocationReasonTags}
	 * @return this key
	 */
	public GpgShapedOpenPgpKey keyRevoked(final Instant revoked, final byte reason)
		throws PGPException
	{
		return with(revocationOf(primaryKey, revoked, reason, HashAlgorithmTags.SHA512));
	}

	/**
	 * A revocation by the primary key, which the key does not hold yet
	 *
	 * @param revoked
	 *            the key it revokes, the primary key itself or a subkey
	 * @param at
	 *            when the signature says it was made
	 * @param reason
	 *            why, one of {@link RevocationReasonTags}
	 * @param hash
	 *            the hash it is made with, one of {@link HashAlgorithmTags}
	 * @return the signature
	 */
	public PGPSignature revocationOf(final PGPPublicKey revoked, final Instant at,
		final byte reason, final int hash) throws PGPException
	{
		return revocationBy(made, revoked, at, reason, hash);
	}

	/**
	 * A revocation by the primary key of whoever signs it, which the key does not hold yet
	 *
	 * @param revoker
	 *            whose primary key signs it
	 * @param revoked
	 *            the key it revokes, the primary key itself or a subkey
	 * @param at
	 *            when the signature says it was made
	 * @param reason
	 *            why, one of {@link RevocationReasonTags}
	 * @param hash
	 *            the hash it is made with, one of {@link HashAlgorithmTags}
	 * @return the signature
	 */
	public PGPSignature revocationBy(final OpenPGPKey revoker, final PGPPublicKey revoked,
		final Instant at, final byte reason, final int hash) throws PGPException
	{
		PGPSignatureSubpacketGenerator says = new PGPSignatureSubpacketGenerator();
		says.setRevocationReason(false, reason, "");
		return revoked.isMasterKey()
			? generatorOf(revoker, PGPSignature.KEY_REVOCATION, at, says, hash)
				.generateCertification(primaryKey)
			: generatorOf(revoker, PGPSignature.SUBKEY_REVOCATION, at, says, hash)
				.generateCertification(primaryKey, revoked);
	}

	/**
	 * A revocation of the primary key as gpg wrote it before 2.1.16: it names the key ID of its
	 * maker, and only in the part nobody signs
	 *
	 * @param revoker
	 *            whose primary key signs it
	 * @param at
	 *            when the signature says it was made
	 * @return the signature
	 */
	public PGPSignature revocationInTheOldShapeBy(final OpenPGPKey revoker, final Instant at)
		throws PGPException
	{
		return generatorNamingNoMaker(revoker, PGPSignature.KEY_REVOCATION, at,
			new PGPSignatureSubpacketGenerator(), HashAlgorithmTags.SHA512)
				.generateCertification(primaryKey);
	}

	/**
	 * A revocation of the primary key in the format before OpenPGP, version 3, as PGP made them. It
	 * says no reason, and it is dated now
	 *
	 * @param revoker
	 *            whose primary key signs it, an RSA key
	 * @return the signature
	 */
	public PGPSignature revocationOfVersion3By(final OpenPGPKey revoker)
		throws PGPException, IOException
	{
		return revocationOfVersion3(revoker, primaryKey);
	}

	/**
	 * A revocation of a primary key of version 4 in the format of version 3
	 *
	 * @param revoker
	 *            whose primary key signs it, an RSA key
	 * @param revoked
	 *            the primary key it revokes
	 * @return the signature
	 */
	public static PGPSignature revocationOfVersion3(final OpenPGPKey revoker,
		final PGPPublicKey revoked) throws PGPException, IOException
	{
		PGPV3SignatureGenerator generator = new PGPV3SignatureGenerator(
			new BcPGPContentSignerBuilder(revoker.getPrimaryKey().getAlgorithm(),
				HashAlgorithmTags.SHA512));
		generator.init(PGPSignature.KEY_REVOCATION,
			revoker.getPrimarySecretKey().unlock().getKeyPair().getPrivateKey());
		byte[] content = revoked.getPublicKeyPacket().getEncodedContents();
		// Bouncy Castle leaves out what stands before the key in what is signed (RFC 4880, 5.2.4)
		generator
			.update(new byte[] { (byte)0x99, (byte)(content.length >> 8), (byte)content.length });
		generator.update(content);
		return generator.generate();
	}

	/**
	 * A signature that binds the subkey to the primary key once more, which the key does not hold
	 * yet
	 *
	 * @param bound
	 *            when the signature says it was made
	 * @param says
	 *            what else it says
	 * @return the signature, with the subkey's own consent in it
	 */
	public PGPSignature bindingOfTheSubkey(final Instant bound,
		final PGPSignatureSubpacketGenerator says) throws PGPException, IOException
	{
		PGPSecretKey subkey = made.getSecretKeys().values().stream()
			.map(OpenPGPKey.OpenPGPSecretKey::getPGPSecretKey)
			.filter(secretKey -> !secretKey.isMasterKey()).findFirst().orElseThrow();
		PGPSignatureSubpacketGenerator consent = new PGPSignatureSubpacketGenerator();
		consent.setSignatureCreationTime(false, Date.from(bound));
		consent.setIssuerFingerprint(false, subkey.getPublicKey());
		PGPSignatureGenerator bySubkey = new PGPSignatureGenerator(new BcPGPContentSignerBuilder(
			subkey.getPublicKey().getAlgorithm(), HashAlgorithmTags.SHA512), subkey.getPublicKey());
		bySubkey.init(PGPSignature.PRIMARYKEY_BINDING, subkey.extractPrivateKey(null));
		bySubkey.setHashedSubpackets(consent.generate());
		says.addEmbeddedSignature(false,
			bySubkey.generateCertification(primaryKey, subkey.getPublicKey()));
		return generatorOf(made, PGPSignature.SUBKEY_BINDING, bound, says)
			.generateCertification(primaryKey, subkey.getPublicKey());
	}

	/**
	 * Has the primary key revoke a user ID: an address its owner has given up
	 *
	 * @param userId
	 *            the user ID
	 * @param givenUp
	 *            when the signature says it was made
	 * @return this key
	 */
	public GpgShapedOpenPgpKey revoked(final String userId, final Instant givenUp)
		throws PGPException
	{
		return revoked(userId, givenUp, RevocationReasonTags.USER_NO_LONGER_VALID);
	}

	/**
	 * Has the primary key revoke a user ID
	 *
	 * @param userId
	 *            the user ID
	 * @param givenUp
	 *            when the signature says it was made
	 * @param reason
	 *            why, one of {@link RevocationReasonTags}
	 * @return this key
	 */
	public GpgShapedOpenPgpKey revoked(final String userId, final Instant givenUp,
		final byte reason) throws PGPException
	{
		PGPSignatureSubpacketGenerator says = new PGPSignatureSubpacketGenerator();
		says.setRevocationReason(false, reason, "");
		return signed(made, userId, PGPSignature.CERTIFICATION_REVOCATION, givenUp, says);
	}

	/**
	 * Adds a user ID that only somebody else certified, not the key itself
	 *
	 * @param userId
	 *            the user ID
	 * @param somebodyElse
	 *            whose key certifies it
	 * @param certified
	 *            when the signature says it was made
	 * @return this key
	 */
	public GpgShapedOpenPgpKey certifiedBy(final String userId, final OpenPGPKey somebodyElse,
		final Instant certified) throws PGPException
	{
		return signed(somebodyElse, userId, PGPSignature.POSITIVE_CERTIFICATION, certified,
			new PGPSignatureSubpacketGenerator());
	}

	/**
	 * Has the primary key revoke a user ID in a signature that says somebody else made it
	 *
	 * @param userId
	 *            the user ID
	 * @param givenUp
	 *            when the signature says it was made
	 * @param named
	 *            the key it names as its maker, in the signed part
	 * @return this key
	 */
	public GpgShapedOpenPgpKey revokedInTheNameOf(final String userId, final Instant givenUp,
		final PGPPublicKey named) throws PGPException
	{
		PGPSignatureSubpacketGenerator says = new PGPSignatureSubpacketGenerator();
		says.setIssuerFingerprint(false, named);
		primaryKey = PGPPublicKey.addCertification(primaryKey, userId,
			generatorNamingNoMaker(made, PGPSignature.CERTIFICATION_REVOCATION, givenUp, says,
				HashAlgorithmTags.SHA512).generateCertification(userId, primaryKey));
		return this;
	}

	/**
	 * The key as it is now
	 *
	 * @return the key with its secret parts
	 */
	public OpenPGPKey key() throws IOException, PGPException
	{
		PGPPublicKeyRing certificate = PGPPublicKeyRing.insertPublicKey(made.getPGPPublicKeyRing(),
			primaryKey);
		return new OpenPGPKey(
			PGPSecretKeyRing.replacePublicKeys(made.getPGPSecretKeyRing(), certificate));
	}

	/**
	 * What a signature of the primary key says about the key
	 *
	 * @param usage
	 *            what the key is for, {@link #NOT_SAID} when it says nothing about that
	 * @param expires
	 *            when the key expires, null when it says nothing about that
	 * @return both, for a signature to come
	 */
	public PGPSignatureSubpacketGenerator saying(final int usage, final Instant expires)
	{
		PGPSignatureSubpacketGenerator says = new PGPSignatureSubpacketGenerator();
		if (usage != NOT_SAID)
		{
			says.setKeyFlags(true, usage);
		}
		if (expires != null)
		{
			says.setKeyExpirationTime(false,
				Duration.between(created.toInstant(), expires).toSeconds());
		}
		return says;
	}

	private GpgShapedOpenPgpKey signed(final OpenPGPKey signer, final String userId, final int type,
		final Instant at, final PGPSignatureSubpacketGenerator says) throws PGPException
	{
		primaryKey = PGPPublicKey.addCertification(primaryKey, userId,
			generatorOf(signer, type, at, says).generateCertification(userId, primaryKey));
		return this;
	}

	private static PGPSignatureGenerator generatorOf(final OpenPGPKey signer, final int type,
		final Instant at, final PGPSignatureSubpacketGenerator says) throws PGPException
	{
		return generatorOf(signer, type, at, says, HashAlgorithmTags.SHA512);
	}

	private static PGPSignatureGenerator generatorOf(final OpenPGPKey signer, final int type,
		final Instant at, final PGPSignatureSubpacketGenerator says, final int hash)
		throws PGPException
	{
		says.setIssuerFingerprint(false, signer.getPrimaryKey().getPGPPublicKey());
		return generatorNamingNoMaker(signer, type, at, says, hash);
	}

	/** Bouncy Castle names the key ID of the maker then, in the part nobody signs */
	private static PGPSignatureGenerator generatorNamingNoMaker(final OpenPGPKey signer,
		final int type, final Instant at, final PGPSignatureSubpacketGenerator says, final int hash)
		throws PGPException
	{
		PGPPublicKey signingKey = signer.getPrimaryKey().getPGPPublicKey();
		says.setSignatureCreationTime(false, Date.from(at));
		PGPSignatureGenerator generator = new PGPSignatureGenerator(
			new BcPGPContentSignerBuilder(signingKey.getAlgorithm(), hash), signingKey);
		generator.init(type, signer.getPrimarySecretKey().unlock().getKeyPair().getPrivateKey());
		generator.setHashedSubpackets(says.generate());
		return generator;
	}
}
