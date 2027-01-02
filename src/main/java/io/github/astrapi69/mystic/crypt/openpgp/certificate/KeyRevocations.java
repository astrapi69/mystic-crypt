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
package io.github.astrapi69.mystic.crypt.openpgp.certificate;

import java.lang.System.Logger.Level;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureSubpacketVector;

/**
 * Says whether the keys of a certificate were revoked: by a key revocation of the primary key or a
 * subkey revocation of the subkey that verifies with the primary key. As with gpg it counts
 * wherever it stands in the certificate, whatever hash algorithm it was made with and whatever was
 * signed after it. Which key its unsigned part names as the maker is not looked at, since anybody
 * can change that part; one whose signed part names another key is of that key. The revocation of a
 * user ID says nothing about the key.
 * <p>
 * A revocation by a designated revoker, another key the primary key says may revoke it, counts the
 * same when it verifies with that key. Whether the revoker's key was revoked or has expired itself
 * is not asked, as gpg does not. When its key is not there, nobody can say whether the key was
 * revoked ({@link #revokerNotAtHand}). A revocation by any other key is not read.
 * <p>
 * Every revocation is checked once for a key, however often it is asked about
 */
public final class KeyRevocations
{

	private static final System.Logger LOGGER = System.getLogger(KeyRevocations.class.getName());

	private final PGPPublicKey primaryKey;

	/** Every revocation that stands with one of the keys, checked or not, whoever made it */
	private final List<PGPSignature> withTheKeys;

	private final RestOfTheFile rest;

	private final DesignatedRevokers revokers;

	/** The revocations of a key that verify */
	private final Map<PGPPublicKey, List<PGPSignature>> verified = new HashMap<>();

	private boolean failureLogged;

	/**
	 * Reads the revocations of a certificate
	 *
	 * @param certificate
	 *            the keys of the certificate, the primary key first
	 */
	public KeyRevocations(final Iterable<PGPPublicKey> certificate)
	{
		this(certificate, RestOfTheFile.nothingBut(certificate));
	}

	/**
	 * Reads the revocations of a certificate that is one of several in a file
	 *
	 * @param certificate
	 *            the keys of the certificate, the primary key first
	 * @param rest
	 *            what else stands in the file. The revocations in it count when they verify as the
	 *            certificate's own, and its keys are those a designated revoker is looked for among
	 */
	KeyRevocations(final Iterable<PGPPublicKey> certificate, final RestOfTheFile rest)
	{
		this.primaryKey = certificate.iterator().next();
		this.withTheKeys = behind(certificate);
		this.rest = rest;
		this.revokers = new DesignatedRevokers(
			overThemselves(certificate, rest.signatures()).filter(DesignatedRevokers::areNamedIn)
				.filter(signature -> verifies(primaryKey, signature, primaryKey)),
			rest.keys());
	}

	/**
	 * The signatures that may be ones of the primary key over itself, wherever they stand
	 *
	 * @param certificate
	 *            the keys of the certificate
	 * @param elsewhere
	 *            signatures that stand elsewhere in the file
	 * @return those over a key alone, checked or not
	 */
	static Stream<PGPSignature> overThemselves(final Iterable<PGPPublicKey> certificate,
		final List<PGPSignature> elsewhere)
	{
		List<PGPSignature> found = new ArrayList<>();
		certificate.forEach(
			key -> key.getSignaturesOfType(PGPSignature.DIRECT_KEY).forEachRemaining(found::add));
		return Stream.concat(found.stream(), elsewhere.stream()
			.filter(signature -> signature.getSignatureType() == PGPSignature.DIRECT_KEY));
	}

	/** Every revocation of a key that stands behind one of these keys, whatever it revokes */
	static List<PGPSignature> behind(final Iterable<PGPPublicKey> keys)
	{
		List<PGPSignature> found = new ArrayList<>();
		for (PGPPublicKey key : keys)
		{
			key.getSignaturesOfType(PGPSignature.KEY_REVOCATION).forEachRemaining(found::add);
			key.getSignaturesOfType(PGPSignature.SUBKEY_REVOCATION).forEachRemaining(found::add);
		}
		return found;
	}

	/**
	 * Whether a signature says itself that another key made it. Only its signed part is asked: what
	 * the unsigned one names, anybody can add or take away
	 */
	static boolean namesAnotherMaker(final PGPSignature signature, final PGPPublicKey primaryKey)
	{
		return Optional.ofNullable(signature.getHashedSubPackets())
			.map(PGPSignatureSubpacketVector::getIssuerFingerprint)
			.filter(maker -> !Arrays.equals(maker.getFingerprint(), primaryKey.getFingerprint()))
			.isPresent();
	}

	/**
	 * Since when a key does not count any more: the time of the earliest revocation of its own,
	 * else, for a subkey, that of its primary key, without which no subkey counts
	 *
	 * @param key
	 *            the primary key or a subkey of the certificate
	 * @return the time, empty when neither was revoked
	 */
	public Optional<Instant> revokedSince(final PGPPublicKey key)
	{
		return ownRevocationOf(key).or(() -> ownRevocationOf(primaryKey));
	}

	/**
	 * Since when a key itself is revoked, whatever happened to its primary key
	 *
	 * @param key
	 *            the primary key or a subkey of the certificate
	 * @return the time of the earliest revocation of its own, empty when there is none
	 */
	public Optional<Instant> ownRevocationOf(final PGPPublicKey key)
	{
		return ownRevocationsOf(key).stream()
			.map(revocation -> revocation.getCreationTime().toInstant())
			.min(Comparator.naturalOrder());
	}

	/**
	 * Whether a key does not count at a given time, by a revocation of its own or, for a subkey, by
	 * that of its primary key. One made later counts as well when it is for everything the key ever
	 * signed
	 *
	 * @param key
	 *            the primary key or a subkey of the certificate
	 * @param at
	 *            the time to judge it at
	 * @return whether one of the revocations was in effect then
	 */
	public boolean isRevokedAt(final PGPPublicKey key, final Date at)
	{
		return Stream.of(primaryKey, key).flatMap(revoked -> ownRevocationsOf(revoked).stream())
			.anyMatch(revocation -> isInEffect(revocation, at));
	}

	private static boolean isInEffect(final PGPSignature revocation, final Date at)
	{
		return revocation.isHardRevocation() || !revocation.getCreationTime().after(at);
	}

	/**
	 * The designated revoker that says it revoked a key, and whose own public key is not there to
	 * check it with: the key may be revoked. gpg warns with these words and takes the key. Whoever
	 * checks a signature can add the revoker's key to the file and should refuse the key until then
	 *
	 * @param key
	 *            the primary key or a subkey of the certificate
	 * @param at
	 *            the time to judge the key at, as in {@link #isRevokedAt}
	 * @return the fingerprint of the revoker, upper case hex, empty when every revocation of the
	 *         key itself could be checked
	 */
	public Optional<String> revokerNotAtHand(final PGPPublicKey key, final Date at)
	{
		return ofItsKind(key).filter(revocation -> isInEffect(revocation, at))
			.flatMap(revocation -> revokers.missingMakerOf(revocation)
				.filter(missing -> new SignatureOverAKey(revocation, primaryKey, key).canBeOverIt())
				.stream())
			.findFirst();
	}

	/**
	 * Whether a key itself is revoked for everything it ever signed: because somebody else has its
	 * secret part or may have it, or without a reason, which counts the same (RFC 9580, 5.2.3.31).
	 * A key that was replaced or retired still counts for what it signed before
	 *
	 * @param key
	 *            the primary key or a subkey of the certificate
	 * @return whether one of the revocations of its own says so
	 */
	public boolean isRevokedForEverythingSigned(final PGPPublicKey key)
	{
		return ownRevocationsOf(key).stream().anyMatch(PGPSignature::isHardRevocation);
	}

	/**
	 * Whether nothing a key ever signed counts any more, by a revocation of its own or, for a
	 * subkey, by that of its primary key, without which no subkey counts
	 *
	 * @param key
	 *            the primary key or a subkey of the certificate
	 * @return whether one of the revocations says so
	 */
	public boolean nothingSignedCounts(final PGPPublicKey key)
	{
		return Stream.of(key, primaryKey).anyMatch(this::isRevokedForEverythingSigned);
	}

	/** The revocations of the key itself that verify with a key that may revoke it */
	private List<PGPSignature> ownRevocationsOf(final PGPPublicKey key)
	{
		return verified.computeIfAbsent(key,
			revoked -> ofItsKind(revoked).filter(revocation -> possibleMakersOf(revocation)
				.anyMatch(maker -> verifies(maker, revocation, revoked))).toList());
	}

	/** The revocations of a primary key or those of a subkey, whichever the key is */
	private Stream<PGPSignature> ofItsKind(final PGPPublicKey key)
	{
		int type = key.isMasterKey() ? PGPSignature.KEY_REVOCATION : PGPSignature.SUBKEY_REVOCATION;
		return Stream.concat(withTheKeys.stream(), rest.signatures().stream())
			.filter(signature -> signature.getSignatureType() == type).distinct();
	}

	/** The primary key, unless another one says it was the maker, and the revokers it may name */
	private Stream<PGPPublicKey> possibleMakersOf(final PGPSignature revocation)
	{
		return Stream.concat(
			Stream.of(primaryKey).filter(itself -> !namesAnotherMaker(revocation, itself)),
			revokers.thatMayHaveMade(revocation));
	}

	private boolean verifies(final PGPPublicKey maker, final PGPSignature signature,
		final PGPPublicKey key)
	{
		try
		{
			return new SignatureOverAKey(signature, primaryKey, key).isMadeBy(maker);
		}
		catch (PGPException exception)
		{
			logFirst(exception, key);
			return false;
		}
	}

	/** Only the first one: anybody can put thousands of them into a file */
	private void logFirst(final PGPException exception, final PGPPublicKey key)
	{
		if (!failureLogged)
		{
			failureLogged = true;
			LOGGER.log(Level.WARNING, "could not check a revocation of the key "
				+ RestOfTheFile.fingerprintOf(key.getFingerprint()), exception);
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
	 *             when the signature cannot be checked, for example because of its hash algorithm
	 */
	public static boolean isMadeBy(final PGPPublicKey primaryKey, final PGPSignature revocation,
		final PGPPublicKey revoked) throws PGPException
	{
		return new SignatureOverAKey(revocation, primaryKey, revoked).isMadeBy(primaryKey);
	}
}
