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
import java.util.Comparator;
import java.util.Date;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Predicate;
import java.util.stream.StreamSupport;

import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPSignatureChain;

/**
 * What the signatures a primary key made about a key of its certificate say of it. Bouncy Castle
 * 1.87 reads those about the first user ID of a primary key as if they were about the key itself
 * ({@link OpenPGPComponentKey#getSignatureChains()}), so the revocation of an address that was
 * given up comes back as one of the key
 */
public final class KeySelfSignatures
{

	private KeySelfSignatures()
	{
	}

	/**
	 * Whether the key itself is revoked, whatever happened to a user ID
	 *
	 * @param key
	 *            a primary key or a subkey
	 * @param at
	 *            the time to judge it at
	 * @return whether a revocation of the key is in effect then; for a subkey also one of its
	 *         primary key, without which no subkey counts
	 */
	public static boolean isRevoked(final OpenPGPComponentKey key, final Date at)
	{
		return Objects.nonNull(key.isPrimaryKey()
			? key.getCertificate().getPrimaryKey().getLatestKeyRevocationSelfSignature(at)
			: key.getRevocation(at));
	}

	/**
	 * The latest expiration at or before the given time that a self-signature in effect then gives
	 * the key. It only words an answer the implementation has given: a key that is not bound at
	 * that time, is not revoked and has such an expiration has expired
	 *
	 * @param key
	 *            a primary key or a subkey
	 * @param at
	 *            the time to judge it at
	 * @return the expiration, empty when no self-signature gives one that has passed
	 */
	public static Optional<Instant> expirationBefore(final OpenPGPComponentKey key, final Date at)
	{
		Iterable<OpenPGPSignatureChain> selfSignatures = key.getSignatureChains()
			.fromOrigin(key.getCertificate().getPrimaryKey()).getChainsAt(at).getCertifications();
		return StreamSupport.stream(selfSignatures.spliterator(), false)
			.map(selfSignature -> selfSignature.getSignature().getKeyExpirationTime())
			.filter(Objects::nonNull).filter(Predicate.not(at::before))
			.max(Comparator.naturalOrder()).map(Date::toInstant);
	}
}
