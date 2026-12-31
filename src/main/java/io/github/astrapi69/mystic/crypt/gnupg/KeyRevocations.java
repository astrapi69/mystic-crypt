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
package io.github.astrapi69.mystic.crypt.gnupg;

import java.lang.System.Logger.Level;
import java.time.Instant;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.Optional;
import java.util.stream.Stream;

import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider;

/**
 * Says whether a key of a certificate was revoked, the way gpg judges it: by a key revocation of
 * the primary key or a subkey revocation of the subkey that verifies with the primary key, whatever
 * other signatures the key carries. The revocation of a user ID says nothing about the key, and a
 * revocation another key made, a designated revoker's among them, is not read.
 */
final class KeyRevocations
{

	private static final System.Logger LOGGER = System.getLogger(KeyRevocations.class.getName());

	private KeyRevocations()
	{
	}

	/**
	 * Since when a key does not count any more: the time of the earliest revocation of its own,
	 * else, for a subkey, that of its primary key, without which no subkey counts
	 *
	 * @param key
	 *            the primary key or the subkey
	 * @param primaryKey
	 *            the primary key of its certificate
	 * @return the time, empty when neither was revoked
	 */
	static Optional<Instant> revokedSince(final PGPPublicKey key, final PGPPublicKey primaryKey)
	{
		return ownRevocationOf(key, primaryKey).or(() -> ownRevocationOf(primaryKey, primaryKey));
	}

	/**
	 * Since when a key itself is revoked, whatever happened to its primary key
	 *
	 * @param key
	 *            the primary key or the subkey
	 * @param primaryKey
	 *            the primary key of its certificate
	 * @return the time of the earliest revocation of its own, empty when there is none
	 */
	static Optional<Instant> ownRevocationOf(final PGPPublicKey key, final PGPPublicKey primaryKey)
	{
		return ownRevocationsOf(key, primaryKey)
			.map(revocation -> revocation.getCreationTime().toInstant())
			.min(Comparator.naturalOrder());
	}

	/**
	 * Whether a key itself is revoked for everything it ever signed: because somebody else has its
	 * secret part or may have it, or without a reason, which counts the same (RFC 9580, 5.2.3.31).
	 * A key that was replaced or retired still counts for what it signed before
	 *
	 * @param key
	 *            the primary key or the subkey
	 * @param primaryKey
	 *            the primary key of its certificate
	 * @return whether one of the revocations of its own says so
	 */
	static boolean isRevokedForEverythingSigned(final PGPPublicKey key,
		final PGPPublicKey primaryKey)
	{
		return ownRevocationsOf(key, primaryKey).anyMatch(PGPSignature::isHardRevocation);
	}

	/**
	 * Whether nothing a key ever signed counts any more, by a revocation of its own or, for a
	 * subkey, by that of its primary key, without which no subkey counts
	 *
	 * @param key
	 *            the primary key or the subkey
	 * @param primaryKey
	 *            the primary key of its certificate
	 * @return whether one of the revocations says so
	 */
	static boolean nothingSignedCounts(final PGPPublicKey key, final PGPPublicKey primaryKey)
	{
		return Stream.of(key, primaryKey)
			.anyMatch(revoked -> isRevokedForEverythingSigned(revoked, primaryKey));
	}

	/** The revocations of the key itself that verify with its primary key */
	private static Stream<PGPSignature> ownRevocationsOf(final PGPPublicKey key,
		final PGPPublicKey primaryKey)
	{
		int type = key.isMasterKey() ? PGPSignature.KEY_REVOCATION : PGPSignature.SUBKEY_REVOCATION;
		Stream.Builder<PGPSignature> revocations = Stream.builder();
		for (Iterator<PGPSignature> all = key.getSignaturesOfType(type); all.hasNext();)
		{
			revocations.add(all.next());
		}
		return revocations.build().filter(revocation -> verifies(revocation, key, primaryKey));
	}

	private static boolean verifies(final PGPSignature revocation, final PGPPublicKey key,
		final PGPPublicKey primaryKey)
	{
		try
		{
			return isMadeBy(primaryKey, revocation, key);
		}
		catch (PGPException exception)
		{
			LOGGER.log(Level.WARNING, "could not check a revocation of the key "
				+ HexFormat.of().withUpperCase().formatHex(key.getFingerprint()), exception);
			return false;
		}
	}

	/**
	 * Whether the primary key made this revocation, of itself or of one of its subkeys
	 *
	 * @param primaryKey
	 *            the primary key
	 * @param revocation
	 *            a key revocation or a subkey revocation
	 * @param revoked
	 *            the key it revokes, the primary key itself or a subkey
	 * @return whether it verifies with the primary key
	 * @throws PGPException
	 *             when the signature cannot be checked, for example because of its algorithm
	 */
	static boolean isMadeBy(final PGPPublicKey primaryKey, final PGPSignature revocation,
		final PGPPublicKey revoked) throws PGPException
	{
		if (revocation.getKeyID() != primaryKey.getKeyID())
		{
			return false;
		}
		revocation.init(new BcPGPContentVerifierBuilderProvider(), primaryKey);
		return revoked.isMasterKey()
			? revocation.verifyCertification(primaryKey)
			: revocation.verifyCertification(primaryKey, revoked);
	}
}
