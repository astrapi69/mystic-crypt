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

import java.time.Instant;
import java.util.Collection;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.stream.Stream;

import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.PublicKeyUtils;
import org.bouncycastle.bcpg.SignatureSubpacketTags;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureException;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPCertificateComponent;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentSignature;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPIdentityComponent;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPUserAttribute;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPUserId;

/**
 * What the signatures a primary key made about itself and its subkeys say of them, read as gpg
 * reads them. Every signature is verified by Bouncy Castle and has to pass its policy, except for
 * the {@link KeyRevocations revocation of a key}, which counts whatever hash algorithm it was made
 * with. Which of them has the last word is decided here, as gpg decides it: every user ID that
 * counts is asked, the one certified last first, and a signature over the key alone before them.
 * <p>
 * Everything is judged at a given time: a signature made later is not seen yet, except for a
 * revocation that counts for all time.
 * <p>
 * A signature is verified once, however often and for however many times the certificate is asked:
 * anybody can put thousands of broken ones into a file
 */
public final class KeySelfSignatures
{

	private final OpenPGPCertificate certificate;

	private final KeyRevocations revocations;

	private final RestOfTheFile rest;

	/** The user IDs and pictures of the certificate, each once */
	private final Collection<OpenPGPIdentityComponent> identities;

	/** The signatures the primary key made over a key, a user ID or a picture */
	private final Map<Object, List<OpenPGPComponentSignature>> verified = new HashMap<>();

	/**
	 * Reads what a certificate says of its keys when nothing else is there: a revocation by a
	 * designated revoker cannot be checked then and does not count
	 *
	 * @param certificate
	 *            the certificate, which holds every key that is asked about
	 */
	public KeySelfSignatures(final OpenPGPCertificate certificate)
	{
		this(certificate, RestOfTheFile.nothingBut(certificate.getPGPPublicKeyRing()));
	}

	/**
	 * Reads what a certificate says of its keys that is one of several in a file
	 *
	 * @param certificate
	 *            the certificate, which holds every key that is asked about
	 * @param rest
	 *            what else stands in the file. Its signatures over a key alone, a revocation for
	 *            example, count when they verify as the certificate's own
	 */
	KeySelfSignatures(final OpenPGPCertificate certificate, final RestOfTheFile rest)
	{
		this.certificate = certificate;
		this.rest = rest;
		this.revocations = new KeyRevocations(certificate.getPGPPublicKeyRing(), rest);
		Map<Object, OpenPGPIdentityComponent> everyOneOnce = new LinkedHashMap<>();
		certificate.getIdentities()
			.forEach(identity -> everyOneOnce.putIfAbsent(contentOf(identity), identity));
		this.identities = everyOneOnce.values();
	}

	/**
	 * What revokes the keys of the certificate
	 *
	 * @return its revocations
	 */
	public KeyRevocations revocations()
	{
		return revocations;
	}

	/**
	 * Whether the key itself is revoked, whatever happened to a user ID. No later signature takes
	 * that back
	 *
	 * @param key
	 *            a primary key or a subkey
	 * @param at
	 *            the time to judge it at
	 * @return whether a revocation of the key is in effect then; for a subkey also one of its
	 *         primary key, without which no subkey counts
	 */
	public boolean isRevoked(final OpenPGPComponentKey key, final Date at)
	{
		return revocations.isRevokedAt(key.getPGPPublicKey(), at);
	}

	/**
	 * Why nobody can say whether the key is revoked
	 *
	 * @param key
	 *            a primary key or a subkey
	 * @param at
	 *            the time to judge it at
	 * @return the reason, to be read behind the name of the key, empty when every revocation of the
	 *         key itself could be checked
	 */
	public Optional<String> whyItMayBeRevoked(final OpenPGPComponentKey key, final Date at)
	{
		return revocations.revokerNotAtHand(key.getPGPPublicKey(), at)
			.map(revoker -> " may be revoked: a revocation of it names its designated revoker "
				+ revoker + ", whose public key is not there to check it with");
	}

	/**
	 * Whether the key counts: its primary key vouches for it, and neither of the two is revoked or
	 * has expired. One that {@link #whyItMayBeRevoked may be revoked} counts here
	 *
	 * @param key
	 *            a primary key or a subkey
	 * @param at
	 *            the time to judge it at
	 * @return whether what it signs then is worth something
	 */
	public boolean counts(final OpenPGPComponentKey key, final Date at)
	{
		return Stream.of(certificate.getPrimaryKey(), key).allMatch(judged -> !isRevoked(judged, at)
			&& isVouchedFor(judged, at) && expirationBefore(judged, at).isEmpty());
	}

	/**
	 * Whether the key is for signing files, by its algorithm and by what its primary key says it is
	 * for. A key that nothing is said about is not
	 *
	 * @param key
	 *            a primary key or a subkey
	 * @param at
	 *            the time to judge it at
	 * @return whether it is marked for signing
	 */
	public boolean isForSigning(final OpenPGPComponentKey key, final Date at)
	{
		return PublicKeyUtils.isSigningAlgorithm(key.getAlgorithm()) && usageOf(key, at)
			.filter(usage -> (usage.getFlags() & KeyFlags.SIGN_DATA) != 0).isPresent();
	}

	/**
	 * What the key is for
	 *
	 * @param key
	 *            a primary key or a subkey
	 * @param at
	 *            the time to judge it at
	 * @return its uses, empty when no signature that counts then names them
	 */
	public Optional<KeyFlags> usageOf(final OpenPGPComponentKey key, final Date at)
	{
		return namedLast(KeySelfSignatures::usageNamedBy, key, at);
	}

	/**
	 * When the key expires. A user ID that was revoked says nothing about it: gpg does not certify
	 * it again when the key is extended
	 *
	 * @param key
	 *            a primary key or a subkey
	 * @param at
	 *            the time to judge it at
	 * @return the expiration, empty when no signature that counts then names one
	 */
	public Optional<Instant> expirationOf(final OpenPGPComponentKey key, final Date at)
	{
		return namedLast(signature -> Optional.ofNullable(signature.getKeyExpirationTime()), key,
			at).map(Date::toInstant);
	}

	/**
	 * The expiration of the key when it has passed
	 *
	 * @param key
	 *            a primary key or a subkey
	 * @param at
	 *            the time to judge it at
	 * @return the expiration before the given time, empty when the key had not expired then. In its
	 *         last second it had not
	 */
	public Optional<Instant> expirationBefore(final OpenPGPComponentKey key, final Date at)
	{
		return expirationOf(key, at).filter(expiration -> expiration.isBefore(at.toInstant()));
	}

	/**
	 * The user IDs of the certificate that count: certified by the primary key, and not revoked
	 * since
	 *
	 * @param at
	 *            the time to judge them at
	 * @return the user IDs in the order of the certificate, whether its primary key counts or not
	 */
	public List<OpenPGPUserId> userIdsThatCount(final Date at)
	{
		return identities.stream().filter(OpenPGPUserId.class::isInstance)
			.map(OpenPGPUserId.class::cast)
			.filter(userId -> certificationOf(userId, at).isPresent()).toList();
	}

	/**
	 * Whether a signature binds the key: a subkey to its primary key, a primary key to a user ID, a
	 * picture or itself. One of version 6 has to have signed itself (RFC 9580, 5.2.3.10). A key
	 * that was revoked or has expired since is bound all the same
	 *
	 * @param key
	 *            a primary key or a subkey
	 * @param at
	 *            the time to judge it at
	 * @return whether its primary key says that it is one of its keys
	 */
	public boolean isVouchedFor(final OpenPGPComponentKey key, final Date at)
	{
		boolean onlyByTheKeyAlone = !key.isPrimaryKey()
			|| key.getVersion() == PublicKeyPacket.VERSION_6;
		return overTheKeyAlone(key, at).isPresent()
			|| !onlyByTheKeyAlone && overItsIdentities(key, at).findAny().isPresent();
	}

	/**
	 * The last word on something not every signature names: that of the signature over the key
	 * alone, else for a primary key that of the latest over a user ID or a picture
	 */
	private <T> Optional<T> namedLast(
		final Function<OpenPGPComponentSignature, Optional<T>> namedBy,
		final OpenPGPComponentKey key, final Date at)
	{
		return overTheKeyAlone(key, at).flatMap(namedBy)
			.or(() -> overItsIdentities(key, at)
				.filter(signature -> namedBy.apply(signature).isPresent())
				.max(Comparator.comparing(OpenPGPComponentSignature::getCreationTime))
				.flatMap(namedBy));
	}

	/**
	 * The signature that says something about the key and nothing else: the latest one of a primary
	 * key over itself that has not expired, or the one that binds a subkey
	 *
	 * @param key
	 *            a primary key or a subkey
	 * @param at
	 *            the time to judge it at
	 * @return the signature, empty when there is none that counts then
	 */
	public Optional<OpenPGPComponentSignature> overTheKeyAlone(final OpenPGPComponentKey key,
		final Date at)
	{
		Predicate<OpenPGPComponentSignature> holdsThen = signature -> signature.isEffectiveAt(at);
		return key.isPrimaryKey()
			? latest(verifiedOver(key).filter(holdsThen))
			: latest(verifiedOver(key).filter(signature -> !signature.getCreationTime().after(at)))
				.filter(holdsThen);
	}

	/** For a primary key the certification of every user ID and picture that counts */
	private Stream<OpenPGPComponentSignature> overItsIdentities(final OpenPGPComponentKey key,
		final Date at)
	{
		return key.isPrimaryKey()
			? identities.stream().flatMap(identity -> certificationOf(identity, at).stream())
			: Stream.empty();
	}

	/**
	 * The certification of a user ID or a picture, empty when the last word on it is a revocation
	 * or has expired itself: gpg goes back to no earlier one then
	 */
	private Optional<OpenPGPComponentSignature> certificationOf(
		final OpenPGPIdentityComponent identity, final Date at)
	{
		return latest(verifiedOver(identity).filter(
			signature -> signature.isHardRevocation() || !signature.getCreationTime().after(at)))
				.filter(signature -> !signature.isRevocation() && signature.isEffectiveAt(at));
	}

	/** The signature made last, of several made in one second the one that comes last in the key */
	private static Optional<OpenPGPComponentSignature> latest(
		final Stream<OpenPGPComponentSignature> signatures)
	{
		return signatures.reduce((earlier,
			later) -> later.getCreationTime().before(earlier.getCreationTime()) ? earlier : later);
	}

	/** What the primary key signed about a key, a user ID or a picture, in the order of the file */
	private Stream<OpenPGPComponentSignature> verifiedOver(final OpenPGPCertificateComponent signed)
	{
		return verified.computeIfAbsent(contentOf(signed), notVerifiedYet -> signaturesOver(signed)
			.filter(signature -> !KeyRevocations.namesAnotherMaker(signature,
				certificate.getPrimaryKey().getPGPPublicKey()))
			.map(signature -> new OpenPGPComponentSignature(signature, certificate.getPrimaryKey(),
				signed))
			.filter(KeySelfSignatures::verifies).toList()).stream();
	}

	/** Two copies of a picture are not equal for Bouncy Castle, but what is in them is */
	private static Object contentOf(final OpenPGPCertificateComponent component)
	{
		return component instanceof OpenPGPUserAttribute picture
			? picture.getUserAttribute()
			: component;
	}

	/**
	 * The signatures that may say something about a key, a user ID or a picture. One of the primary
	 * key over itself is found wherever it stands, the others behind what they are about
	 */
	private Stream<PGPSignature> signaturesOver(final OpenPGPCertificateComponent component)
	{
		PGPPublicKey primaryKey = certificate.getPrimaryKey().getPGPPublicKey();
		return switch (component)
		{
			case OpenPGPComponentKey key when key.isPrimaryKey() -> KeyRevocations
				.overThemselves(certificate.getPGPPublicKeyRing(), rest.signatures());
			case OpenPGPComponentKey subkey -> streamOf(
				subkey.getPGPPublicKey().getSignaturesOfType(PGPSignature.SUBKEY_BINDING));
			case OpenPGPUserId userId -> aboutAnIdentity(
				primaryKey.getSignaturesForID(userId.getUserId()));
			default -> aboutAnIdentity(primaryKey.getSignaturesForUserAttribute(
				((OpenPGPUserAttribute)component).getUserAttribute()));
		};
	}

	/**
	 * The certifications and their revocations: a signature over the key can stand there as well
	 */
	private static Stream<PGPSignature> aboutAnIdentity(final Iterator<PGPSignature> signatures)
	{
		return streamOf(signatures).filter(signature -> signature.isCertification()
			|| signature.getSignatureType() == PGPSignature.CERTIFICATION_REVOCATION);
	}

	private static Stream<PGPSignature> streamOf(final Iterator<PGPSignature> signatures)
	{
		Stream.Builder<PGPSignature> streamed = Stream.builder();
		signatures.forEachRemaining(streamed);
		return streamed.build();
	}

	private static boolean verifies(final OpenPGPComponentSignature signature)
	{
		try
		{
			signature.verify();
			return true;
		}
		catch (PGPSignatureException | RuntimeException refused)
		{
			// broken, of another algorithm than the key's or not accepted by the policy: a
			// signature that says nothing
			return false;
		}
	}

	/** What a signature says the key is for; one of version 3 has no place to say it */
	private static Optional<KeyFlags> usageNamedBy(final OpenPGPComponentSignature signature)
	{
		return Optional.ofNullable(signature.getSignature().getHashedSubPackets())
			.map(says -> (KeyFlags)says.getSubpacket(SignatureSubpacketTags.KEY_FLAGS));
	}
}
