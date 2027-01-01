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

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

import org.bouncycastle.bcpg.KeyIdentifier;
import org.bouncycastle.bcpg.SignatureSubpacket;
import org.bouncycastle.bcpg.SignatureSubpacketTags;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignature;

/**
 * The keys that may revoke another one because it says so: its designated revokers, which a primary
 * key names in a signature over itself (RFC 9580, 5.2.3.23). The RFC deprecates them, and gpg still
 * makes them. As with gpg every such signature counts, also one that has expired or was followed by
 * another that names nobody.
 * <p>
 * Where gpg asks more of a revoker than is asked here, its revocation counts here and not there: a
 * revoker whose own key is only for certifying, has no user ID or stands there as a subkey, a
 * revocation dated before the key it is of or before the revoker's, one made with MD5 or with a
 * critical subpacket nobody knows, one that names the revoker only in its unsigned part and another
 * maker in the signed one, a signature that names the revoker and is dated before the key
 */
final class DesignatedRevokers
{

	/** The bit of the first byte without which the subpacket names nobody */
	private static final int NAMES_A_REVOKER = 0x80;

	/** What kind of revoker it is, and the algorithm of its key */
	private static final int BEFORE_THE_FINGERPRINT = 2;

	/** The fingerprint has 20 bytes, or 32 since version 5 */
	private static final Set<Integer> LENGTHS = Set.of(BEFORE_THE_FINGERPRINT + 20,
		BEFORE_THE_FINGERPRINT + 32);

	/** By their key ID those whose public key is there, each once, by its fingerprint */
	private final Map<Long, Map<String, PGPPublicKey>> atHand = new HashMap<>();

	/** By its key ID the fingerprint of one whose public key is not there */
	private final Map<Long, String> missing = new HashMap<>();

	/**
	 * Reads who may revoke a key
	 *
	 * @param selfSignatures
	 *            signatures the primary key made over itself, each of them verified
	 * @param keys
	 *            the public keys that are there, by {@link RestOfTheFile#fingerprintOf fingerprint}
	 */
	DesignatedRevokers(final Stream<PGPSignature> selfSignatures,
		final Map<String, PGPPublicKey> keys)
	{
		selfSignatures.flatMap(DesignatedRevokers::namedIn).forEach(fingerprint -> {
			long keyId = new KeyIdentifier(fingerprint).getKeyId();
			String revoker = RestOfTheFile.fingerprintOf(fingerprint);
			PGPPublicKey key = keys.get(revoker);
			if (key == null)
			{
				missing.put(keyId, revoker);
			}
			else
			{
				atHand.computeIfAbsent(keyId, another -> new HashMap<>()).put(revoker, key);
			}
		});
	}

	/** Whether a signature names a revoker, if it is one that may */
	static boolean areNamedIn(final PGPSignature signature)
	{
		return namedIn(signature).findAny().isPresent();
	}

	/**
	 * The fingerprints the signed part of a signature names; one of version 3 has no such part
	 */
	private static Stream<byte[]> namedIn(final PGPSignature signature)
	{
		return Stream.ofNullable(signature.getHashedSubPackets())
			.flatMap(
				says -> Arrays.stream(says.getSubpackets(SignatureSubpacketTags.REVOCATION_KEY)))
			.map(SignatureSubpacket::getData).filter(content -> LENGTHS.contains(content.length))
			.filter(content -> (content[0] & NAMES_A_REVOKER) != 0)
			.map(content -> Arrays.copyOfRange(content, BEFORE_THE_FINGERPRINT, content.length));
	}

	/**
	 * Those that may have made a signature and whose public keys are there: whether one of them did
	 * is for the signature to show
	 *
	 * @param signature
	 *            a revocation
	 * @return the public keys of the designated revokers it names
	 */
	Stream<PGPPublicKey> thatMayHaveMade(final PGPSignature signature)
	{
		return makersNamedIn(signature).map(atHand::get).filter(Objects::nonNull)
			.flatMap(revokers -> revokers.values().stream());
	}

	/**
	 * One that may have made a signature and whose public key is not there
	 *
	 * @param signature
	 *            a revocation
	 * @return the fingerprint of the designated revoker it names, upper case hex, empty when it
	 *         names none or the keys of all of them are there
	 */
	Optional<String> missingMakerOf(final PGPSignature signature)
	{
		return makersNamedIn(signature).map(missing::get).filter(Objects::nonNull).findFirst();
	}

	/**
	 * The key IDs of whom a signature names as its maker, in its signed part or, when it is an old
	 * one, only in the other, which anybody can change
	 */
	private static Stream<Long> makersNamedIn(final PGPSignature signature)
	{
		return signature.getKeyIdentifiers().stream().map(KeyIdentifier::getKeyId).distinct();
	}
}
