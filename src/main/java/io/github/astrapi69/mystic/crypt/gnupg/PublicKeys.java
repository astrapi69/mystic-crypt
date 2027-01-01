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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.InvalidKeyException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Predicate;

import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPUserId;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKeyReader;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;

import io.github.astrapi69.mystic.crypt.openpgp.certificate.ImportedKeys;
import io.github.astrapi69.mystic.crypt.openpgp.certificate.KeySelfSignatures;

/**
 * The public key of a release key on its way to others: in the form a file or a key server takes,
 * and compared with the copy a key server hands out. Whoever checks a signature has only that copy,
 * so a new subkey, a longer expiry and a revocation count for them once it holds them.
 * <p>
 * Nothing here talks to a key server, and nothing secret is read.
 */
public final class PublicKeys
{

	/**
	 * The most bytes that are read as a public key, which is what keys.openpgp.org takes at most
	 */
	static final int MAXIMUM_SIZE = 1024 * 1024;

	private PublicKeys()
	{
	}

	/**
	 * A public key in ASCII armor, as {@code gpg --armor --export} writes it, without a line that
	 * says which program wrote it
	 *
	 * @param certificate
	 *            the encoded public key, for example from {@link GnuPgHome#certificateOf}
	 * @return the armored key
	 * @throws IOException
	 *             if it cannot be encoded
	 */
	public static byte[] armored(final byte[] certificate) throws IOException
	{
		ByteArrayOutputStream armored = new ByteArrayOutputStream();
		try (ArmoredOutputStream armor = ArmoredOutputStream.builder().build(armored))
		{
			armor.write(certificate);
		}
		return armored.toByteArray();
	}

	/**
	 * Compares a public key with the copy somebody else hands out: every key of it, with its expiry
	 * and its revocation, and the user IDs. A key that is not validly bound does not count as one
	 * on either side, so a subkey somebody appended is not reported. The signatures of others, the
	 * revocation of a user ID and a revocation by a designated revoker whose own key is not there
	 * are not compared
	 *
	 * @param certificate
	 *            the public key as it should be, armored or binary, for example from
	 *            {@link GnuPgHome#certificateOf}
	 * @param published
	 *            the copy, armored or binary, for example the answer of a key server
	 * @return what differs
	 * @throws IOException
	 *             if one of the two holds no public key that can be read
	 * @throws InvalidKeyException
	 *             if the copy is one of another key
	 */
	public static PublicKeyComparison compare(final byte[] certificate, final byte[] published)
		throws IOException, InvalidKeyException
	{
		return compare(certificate, published, Instant.now());
	}

	/** Compares as {@link #compare(byte[], byte[])} does, at the given time */
	static PublicKeyComparison compare(final byte[] certificate, final byte[] published,
		final Instant time) throws IOException, InvalidKeyException
	{
		ImportedKeys ourKeys = parsed(certificate, "the public key");
		ImportedKeys publishedKeys = parsed(published, "the published copy");
		OpenPGPCertificate here = ourKeys.certificates().getFirst();
		OpenPGPCertificate there = publishedKeys.certificates().stream()
			.filter(copy -> Arrays.equals(copy.getFingerprint(), here.getFingerprint())).findFirst()
			.orElseThrow(() -> new InvalidKeyException("the published copy holds no key with the "
				+ "fingerprint " + fingerprintOf(here.getPrimaryKey())));
		Date now = Date.from(time);
		Copy ours = new Copy(ourKeys.selfSignaturesOf(here), here, now);
		Copy theirs = new Copy(publishedKeys.selfSignaturesOf(there), there, now);
		List<String> publishedUserIds = theirs.userIds();
		return new PublicKeyComparison(fingerprintOf(here.getPrimaryKey()),
			differencesBetween(ours, theirs), publishedUserIds,
			ours.userIds().stream().filter(Predicate.not(publishedUserIds::contains)).toList());
	}

	private static ImportedKeys parsed(final byte[] keys, final String what) throws IOException
	{
		if (keys.length > MAXIMUM_SIZE)
		{
			throw new IOException(what + " has " + keys.length
				+ " bytes, more than a public key is read with (" + MAXIMUM_SIZE + ")");
		}
		OpenPGPImplementation implementation = new BcOpenPGPImplementation();
		ImportedKeys read;
		try
		{
			read = new ImportedKeys(new OpenPGPKeyReader(implementation, implementation.policy())
				.parseKeysOrCertificates(keys), List.of(), implementation);
		}
		catch (IOException | RuntimeException unreadable)
		{
			// the parser meets bytes somebody else sent: whatever it throws on them, the answer is
			// that no key could be read
			throw new IOException(what + " cannot be read: "
				+ Objects.toString(unreadable.getMessage(), unreadable.getClass().getSimpleName()),
				unreadable);
		}
		if (read.certificates().isEmpty())
		{
			throw new IOException(what + " holds no OpenPGP key");
		}
		return read;
	}

	private static List<KeyDifference> differencesBetween(final Copy here, final Copy there)
	{
		List<OpenPGPComponentKey> keys = here.keys();
		List<OpenPGPComponentKey> copies = there.keys();
		List<KeyDifference> differences = new ArrayList<>();
		keys.stream()
			.map(key -> sameKeyIn(copies, key).map(copy -> difference(key, here, copy, there))
				.orElseGet(() -> Optional.of(different(key, KeyDifferenceKind.NOT_PUBLISHED))))
			.flatMap(Optional::stream).forEach(differences::add);
		copies.stream().filter(copy -> sameKeyIn(keys, copy).isEmpty())
			.map(copy -> different(copy, KeyDifferenceKind.NOT_KNOWN_HERE))
			.forEach(differences::add);
		return differences;
	}

	private static Optional<OpenPGPComponentKey> sameKeyIn(final List<OpenPGPComponentKey> keys,
		final OpenPGPComponentKey wanted)
	{
		return keys.stream().filter(key -> fingerprintOf(key).equals(fingerprintOf(wanted)))
			.findFirst();
	}

	/** What differs between a key and its copy: the first thing that matters to a reader */
	private static Optional<KeyDifference> difference(final OpenPGPComponentKey key,
		final Copy here, final OpenPGPComponentKey copy, final Copy there)
	{
		Instant revoked = here.revocationOf(key);
		Instant copyRevoked = there.revocationOf(copy);
		if (revoked != null || copyRevoked != null)
		{
			return differenceOfRevocations(key, revoked, here.isRevokedForEverythingSigned(key),
				copyRevoked, there.isRevokedForEverythingSigned(copy));
		}
		if (isWithoutUserId(copy))
		{
			// a key server that hands out no user ID leaves out the signatures behind them too,
			// and with them what a primary key says about its own expiry
			return Optional.empty();
		}
		Instant expires = here.expiryOf(key);
		Instant copyExpires = there.expiryOf(copy);
		return Objects.equals(expires, copyExpires)
			? Optional.empty()
			: Optional.of(different(key, KeyDifferenceKind.ANOTHER_EXPIRY, expires, copyExpires));
	}

	private static Optional<KeyDifference> differenceOfRevocations(final OpenPGPComponentKey key,
		final Instant revoked, final boolean everything, final Instant copyRevoked,
		final boolean everythingThere)
	{
		if (copyRevoked == null)
		{
			return Optional
				.of(different(key, KeyDifferenceKind.REVOCATION_NOT_PUBLISHED, revoked, null));
		}
		if (revoked == null)
		{
			return Optional
				.of(different(key, KeyDifferenceKind.REVOKED_ONLY_THERE, null, copyRevoked));
		}
		if (everything == everythingThere)
		{
			return Optional.empty();
		}
		return Optional.of(different(key,
			everything
				? KeyDifferenceKind.WIDER_REVOCATION_NOT_PUBLISHED
				: KeyDifferenceKind.WIDER_REVOCATION_ONLY_THERE,
			revoked, copyRevoked));
	}

	private static boolean isWithoutUserId(final OpenPGPComponentKey key)
	{
		return key.isPrimaryKey() && key.getCertificate().getAllUserIds().isEmpty();
	}

	private static KeyDifference different(final OpenPGPComponentKey key,
		final KeyDifferenceKind kind)
	{
		return different(key, kind, null, null);
	}

	private static KeyDifference different(final OpenPGPComponentKey key,
		final KeyDifferenceKind kind, final Instant here, final Instant there)
	{
		return new KeyDifference(fingerprintOf(key), key.isPrimaryKey(), kind, here, there);
	}

	private static String fingerprintOf(final OpenPGPComponentKey key)
	{
		return HexFormat.of().withUpperCase().formatHex(key.getPGPPublicKey().getFingerprint());
	}

	/** One of the two that are compared, and what it says of itself at that time */
	private record Copy(KeySelfSignatures selfSignatures, OpenPGPCertificate certificate,
		Date now) {

		List<String> userIds()
		{
			return selfSignatures.userIdsThatCount(now).stream().map(OpenPGPUserId::getUserId)
				.toList();
		}

		/**
		 * The primary key and every subkey it signed as its own, an expired or a revoked one too.
		 * Anybody can append another subkey to a public key, and such a one does not count
		 */
		List<OpenPGPComponentKey> keys()
		{
			return certificate.getKeys().stream()
				.filter(key -> key.isPrimaryKey() || selfSignatures.isVouchedFor(key, now))
				.toList();
		}

		Instant expiryOf(final OpenPGPComponentKey key)
		{
			return selfSignatures.expirationOf(key, now).orElse(null);
		}

		/** Since when the key itself is revoked, null when only its primary key is, or nothing */
		Instant revocationOf(final OpenPGPComponentKey key)
		{
			return selfSignatures.revocations().ownRevocationOf(key.getPGPPublicKey()).orElse(null);
		}

		boolean isRevokedForEverythingSigned(final OpenPGPComponentKey key)
		{
			return selfSignatures.revocations().isRevokedForEverythingSigned(key.getPGPPublicKey());
		}
	}
}
