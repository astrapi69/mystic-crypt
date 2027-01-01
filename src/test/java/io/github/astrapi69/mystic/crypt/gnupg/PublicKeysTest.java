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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Date;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;

import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPApi;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import io.github.astrapi69.mystic.crypt.openpgp.GpgShapedOpenPgpKey;
import io.github.astrapi69.mystic.crypt.openpgp.KeyPackets;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;

/**
 * {@link PublicKeys#compare} and {@link PublicKeys#armored} with keys Bouncy Castle makes, whose
 * copies are changed in ways a key server or somebody on the way could change them
 */
class PublicKeysTest
{

	private static final OpenPGPApi API = new BcOpenPGPApi();

	private static final Instant NOW = Instant.now().truncatedTo(ChronoUnit.SECONDS);

	private static final Instant MADE = NOW.minus(30, ChronoUnit.DAYS);

	private static final String OWNER = "Release Signer <release@example.org>";

	private static final byte SUPERSEDED = RevocationReasonTags.KEY_SUPERSEDED;

	private static OpenPGPKey key;

	private static OpenPGPKey other;

	@BeforeAll
	static void makeTheKeys() throws Exception
	{
		key = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE);
		other = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey("Other <other@example.org>", MADE);
	}

	private static PGPPublicKeyRing ringOf(final OpenPGPKey one)
	{
		return one.toCertificate().getPGPPublicKeyRing();
	}

	private static byte[] encoded(final OpenPGPKey one) throws IOException
	{
		return ringOf(one).getEncoded();
	}

	private static PGPPublicKey subkeyOf(final PGPPublicKeyRing ring)
	{
		PGPPublicKey last = null;
		for (PGPPublicKey each : ring)
		{
			last = each;
		}
		return last;
	}

	private static String fingerprintOf(final PGPPublicKey one)
	{
		return HexFormat.of().withUpperCase().formatHex(one.getFingerprint());
	}

	/** The ring as a key server hands it out that shows no user ID */
	private static PGPPublicKeyRing withoutUserIds(final PGPPublicKeyRing ring)
	{
		PGPPublicKey primary = ring.getPublicKey();
		for (Iterator<String> userIds = ring.getPublicKey().getUserIDs(); userIds.hasNext();)
		{
			primary = PGPPublicKey.removeCertification(primary, userIds.next());
		}
		return PGPPublicKeyRing.insertPublicKey(ring, primary);
	}

	private static PublicKeyComparison compared(final byte[] certificate, final byte[] published)
		throws Exception
	{
		return PublicKeys.compare(certificate, published);
	}

	@Test
	@DisplayName("a copy that is the same is up to date, armored or not")
	void theSameKey_isUpToDate() throws Exception
	{
		PublicKeyComparison binary = compared(encoded(key), encoded(key));
		PublicKeyComparison armored = compared(PublicKeys.armored(encoded(key)),
			PublicKeys.armored(encoded(key)));

		assertEquals(new PublicKeyComparison(fingerprintOf(ringOf(key).getPublicKey()), List.of(),
			List.of(OWNER), List.of()), binary);
		assertTrue(binary.isUpToDate());
		assertEquals(binary, armored);
	}

	@Test
	@DisplayName("a subkey is named that the copy does not hold, and the one only the copy holds")
	void aSubkeyOnOneSideOnly_isNamed() throws Exception
	{
		PGPPublicKeyRing ring = ringOf(key);
		PGPPublicKey subkey = subkeyOf(ring);
		byte[] older = PGPPublicKeyRing.removePublicKey(ring, subkey).getEncoded();

		PublicKeyComparison toBePublished = compared(encoded(key), older);
		PublicKeyComparison unknownHere = compared(older, encoded(key));

		assertEquals(List.of(new KeyDifference(fingerprintOf(subkey), false,
			KeyDifferenceKind.NOT_PUBLISHED, null, null)), toBePublished.differences());
		assertFalse(toBePublished.isUpToDate());
		assertEquals(List.of(new KeyDifference(fingerprintOf(subkey), false,
			KeyDifferenceKind.NOT_KNOWN_HERE, null, null)), unknownHere.differences());
		assertFalse(unknownHere.isUpToDate());
	}

	@Test
	@DisplayName("a subkey without the signature that binds it counts on neither side")
	void anUnboundSubkey_doesNotCount() throws Exception
	{
		PGPPublicKeyRing ring = ringOf(key);
		PGPPublicKey subkey = subkeyOf(ring);
		PGPPublicKey unbound = subkey;
		for (Iterator<PGPSignature> bindings = subkey.getSignatures(); bindings.hasNext();)
		{
			unbound = PGPPublicKey.removeCertification(unbound, bindings.next());
		}
		byte[] withoutBinding = PGPPublicKeyRing.insertPublicKey(ring, unbound).getEncoded();
		byte[] withAnothersSubkey = PGPPublicKeyRing.insertPublicKey(ring, subkeyOf(ringOf(other)))
			.getEncoded();

		assertEquals(List.of(new KeyDifference(fingerprintOf(subkey), false,
			KeyDifferenceKind.NOT_PUBLISHED, null, null)),
			compared(encoded(key), withoutBinding).differences());
		assertEquals(
			List.of(new KeyDifference(fingerprintOf(subkey), false,
				KeyDifferenceKind.NOT_KNOWN_HERE, null, null)),
			compared(withoutBinding, encoded(key)).differences());
		assertEquals(List.of(), compared(encoded(key), withAnothersSubkey).differences());
		assertEquals(List.of(), compared(withAnothersSubkey, encoded(key)).differences());
	}

	@Test
	@DisplayName("an expired subkey is the same as its expired copy")
	void anExpiredSubkey_isNoDifference() throws Exception
	{
		byte[] expired = encoded(
			ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE, MADE, 60));

		assertTrue(compared(expired, expired).isUpToDate());
	}

	@Test
	@DisplayName("a revocation the copy does not hold is named, and one only the copy holds, with its time")
	void aRevocationOnOneSideOnly_isNamed() throws Exception
	{
		Instant since = NOW.minus(3, ChronoUnit.DAYS);
		byte[] revoked = encoded(
			ThrowawayOpenPgpKeys.withRevokedSigningSubkey(key, SUPERSEDED, since));
		String subkey = fingerprintOf(subkeyOf(ringOf(key)));

		assertEquals(List.of(new KeyDifference(subkey, false,
			KeyDifferenceKind.REVOCATION_NOT_PUBLISHED, since, null)),
			compared(revoked, encoded(key)).differences());
		assertEquals(List.of(
			new KeyDifference(subkey, false, KeyDifferenceKind.REVOKED_ONLY_THERE, null, since)),
			compared(encoded(key), revoked).differences());
		assertTrue(compared(revoked, revoked).isUpToDate());
	}

	@Test
	@DisplayName("a copy that knows a subkey as replaced only is named once somebody else may have the subkey, and the other way round")
	void aWiderRevocationOnOneSideOnly_isNamed() throws Exception
	{
		Instant replaced = NOW.minus(3, ChronoUnit.DAYS);
		OpenPGPKey knownAsReplaced = ThrowawayOpenPgpKeys.withRevokedSigningSubkey(key, SUPERSEDED,
			replaced);
		byte[] here = encoded(ThrowawayOpenPgpKeys.withRevokedSigningSubkey(knownAsReplaced,
			RevocationReasonTags.KEY_COMPROMISED, NOW.minus(1, ChronoUnit.DAYS)));
		byte[] there = encoded(knownAsReplaced);
		String subkey = fingerprintOf(subkeyOf(ringOf(key)));

		assertEquals(
			List.of(new KeyDifference(subkey, false,
				KeyDifferenceKind.WIDER_REVOCATION_NOT_PUBLISHED, replaced, replaced)),
			compared(here, there).differences());
		assertEquals(List.of(new KeyDifference(subkey, false,
			KeyDifferenceKind.WIDER_REVOCATION_ONLY_THERE, replaced, replaced)),
			compared(there, here).differences());
		assertTrue(compared(here, here).isUpToDate());
	}

	@Test
	@DisplayName("a revoked primary key is named once, not once more for each of its subkeys")
	void aRevokedPrimaryKey_isNamedOnce() throws Exception
	{
		Instant since = NOW.minus(3, ChronoUnit.DAYS);
		byte[] revoked = encoded(ThrowawayOpenPgpKeys.revoked(key, SUPERSEDED, since));

		assertEquals(
			List.of(new KeyDifference(fingerprintOf(ringOf(key).getPublicKey()), true,
				KeyDifferenceKind.REVOCATION_NOT_PUBLISHED, since, null)),
			compared(revoked, encoded(key)).differences());
	}

	@Test
	@DisplayName("a copy without any user ID holds the keys, and is not up to date")
	void aCopyWithoutAUserId_isNotUpToDate() throws Exception
	{
		PublicKeyComparison comparison = compared(encoded(key),
			withoutUserIds(ringOf(key)).getEncoded());

		assertEquals(List.of(), comparison.differences());
		assertEquals(List.of(), comparison.publishedUserIds());
		assertEquals(List.of(OWNER), comparison.userIdsNotPublished());
		assertFalse(comparison.isUpToDate());
	}

	@Test
	@DisplayName("a copy without any user ID does not say when the primary key expires, and still when a subkey does")
	void aCopyWithoutAUserId_isComparedByTheExpiryOfItsSubkeys() throws Exception
	{
		Instant later = NOW.plus(20, ChronoUnit.DAYS);
		GpgShapedOpenPgpKey history = GpgShapedOpenPgpKey.madeAt(MADE).certified(OWNER, MADE,
			NOW.plus(10, ChronoUnit.DAYS), false);
		OpenPGPKey expiring = history.key();
		PGPPublicKeyRing published = withoutUserIds(ringOf(expiring));
		byte[] boundAgain = history.bindingOfTheSubkey(NOW.minus(1, ChronoUnit.DAYS),
			history.saying(KeyFlags.SIGN_DATA, later)).getEncoded();

		assertEquals(List.of(), compared(encoded(expiring), published.getEncoded()).differences());
		assertEquals(
			List.of(new KeyDifference(fingerprintOf(subkeyOf(published)), false,
				KeyDifferenceKind.ANOTHER_EXPIRY, null, later)),
			compared(encoded(expiring), KeyPackets.joined(published.getEncoded(), boundAgain))
				.differences());
	}

	@Test
	@DisplayName("a copy that holds back one of two user IDs is up to date and names it")
	void aCopyWithOneOfTwoUserIds_isUpToDate() throws Exception
	{
		String unconfirmed = "Release Signer <new@example.org>";
		PGPPublicKeyRing both = ringOf(API.generateKey(PublicKeyPacket.VERSION_4, Date.from(MADE))
			.withPrimaryKey(generator -> generator.generateLegacyEd25519KeyPair()).addUserId(OWNER)
			.addUserId(unconfirmed).build());
		byte[] one = PGPPublicKeyRing.insertPublicKey(both,
			PGPPublicKey.removeCertification(both.getPublicKey(), unconfirmed)).getEncoded();

		PublicKeyComparison comparison = compared(both.getEncoded(), one);

		assertEquals(List.of(OWNER), comparison.publishedUserIds());
		assertEquals(List.of(unconfirmed), comparison.userIdsNotPublished());
		assertTrue(comparison.isUpToDate());
	}

	@Test
	@DisplayName("a key without a user ID on either side is up to date")
	void withoutAUserIdOnEitherSide_nothingIsMissing()
	{
		assertTrue(new PublicKeyComparison("0123", List.of(), List.of(), List.of()).isUpToDate());
	}

	@Test
	@DisplayName("of several keys in the answer the one with the same fingerprint is compared")
	void severalKeysInTheAnswer_theRightOneIsCompared() throws Exception
	{
		ByteArrayOutputStream answer = new ByteArrayOutputStream();
		answer.write(encoded(other));
		answer.write(encoded(key));

		assertTrue(compared(encoded(key), answer.toByteArray()).isUpToDate());
	}

	@Test
	@DisplayName("the copy of another key is refused and names the key that was asked for")
	void anotherKey_isRefused()
	{
		InvalidKeyException refusal = assertThrows(InvalidKeyException.class,
			() -> compared(encoded(key), encoded(other)));

		assertEquals("the published copy holds no key with the fingerprint "
			+ fingerprintOf(ringOf(key).getPublicKey()), refusal.getMessage());
	}

	@Test
	@DisplayName("what is no key is refused, on whichever side it is")
	void whatIsNoKey_isRefused()
	{
		byte[] page = "<html><body>not found</body></html>".getBytes(StandardCharsets.US_ASCII);

		assertTrue(assertThrows(IOException.class, () -> compared(encoded(key), page)).getMessage()
			.startsWith("the published copy "));
		assertTrue(assertThrows(IOException.class, () -> compared(page, encoded(key))).getMessage()
			.startsWith("the public key "));
		assertEquals("the published copy holds no OpenPGP key",
			assertThrows(IOException.class, () -> compared(encoded(key), new byte[0]))
				.getMessage());
	}

	@Test
	@DisplayName("a signature in place of a key and a key that was cut off are refused with the reason")
	void whatCannotBeRead_isRefusedWithTheReason() throws Exception
	{
		byte[] signature = subkeyOf(ringOf(key)).getSignatures().next().getEncoded();
		byte[] cutOff = Arrays.copyOf(encoded(key), 40);

		for (byte[] unreadable : List.of(signature, cutOff))
		{
			IOException refusal = assertThrows(IOException.class,
				() -> compared(encoded(key), unreadable));

			assertTrue(refusal.getMessage().startsWith("the published copy cannot be read: "),
				refusal.getMessage());
			assertNotNull(refusal.getCause());
		}
	}

	@Test
	@DisplayName("an answer larger than a public key can be is not parsed")
	void aHugeAnswer_isNotParsed()
	{
		assertEquals(
			"the published copy has 1048577 bytes, more than a public key is read with "
				+ "(1048576)",
			assertThrows(IOException.class,
				() -> compared(encoded(key), new byte[PublicKeys.MAXIMUM_SIZE + 1])).getMessage());
		assertFalse(assertThrows(IOException.class,
			() -> compared(encoded(key), new byte[PublicKeys.MAXIMUM_SIZE])).getMessage()
				.contains("more than"));
	}

	@Test
	@DisplayName("the armored key is a public key block with the same bytes and no line about a program")
	void armored_isAPublicKeyBlock() throws Exception
	{
		String armored = new String(PublicKeys.armored(encoded(key)), StandardCharsets.US_ASCII);

		List<String> lines = armored.lines().toList();
		assertEquals("-----BEGIN PGP PUBLIC KEY BLOCK-----", lines.getFirst());
		assertEquals("", lines.get(1));
		assertEquals("-----END PGP PUBLIC KEY BLOCK-----", lines.getLast());
		assertArrayEquals(encoded(key), ThrowawayOpenPgpKeys.withoutArmor(armored));
	}
}
