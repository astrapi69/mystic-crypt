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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPObjectFactory;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureList;
import org.bouncycastle.openpgp.api.OpenPGPApi;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;

/**
 * {@link KeyRevocations} on keys made at run time, among them signatures gpg would never write into
 * a certificate. That it agrees with gpg is measured in {@code RevokedKeysOfAGnuPgHomeTest}
 */
class KeyRevocationsTest
{

	private static final OpenPGPApi API = new BcOpenPGPApi();

	private static final Instant NOW = Instant.now().truncatedTo(ChronoUnit.SECONDS);

	private static final Instant MADE = NOW.minus(30, ChronoUnit.DAYS);

	private static final String OWNER = "Release Signer <release@example.org>";

	private static final byte SUPERSEDED = RevocationReasonTags.KEY_SUPERSEDED;

	private static OpenPGPKey key;

	@BeforeAll
	static void makeTheKey() throws Exception
	{
		key = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE);
	}

	private static Instant daysAgo(final int days)
	{
		return NOW.minus(days, ChronoUnit.DAYS);
	}

	/** The primary key first, then the subkeys */
	private static List<PGPPublicKey> publicKeysOf(final OpenPGPKey one)
	{
		List<PGPPublicKey> keys = new ArrayList<>();
		one.toCertificate().getPGPPublicKeyRing().forEach(keys::add);
		return keys;
	}

	/** Since when the primary key and each subkey is revoked */
	private static List<Optional<Instant>> revokedSince(final OpenPGPKey one)
	{
		List<PGPPublicKey> keys = publicKeysOf(one);
		return keys.stream()
			.map(publicKey -> KeyRevocations.revokedSince(publicKey, keys.getFirst())).toList();
	}

	@Test
	@DisplayName("neither key of a certificate without a revocation is revoked")
	void withoutARevocation_nothingIsRevoked()
	{
		assertEquals(List.of(Optional.empty(), Optional.empty()), revokedSince(key));
	}

	@Test
	@DisplayName("a revoked subkey is revoked since its revocation was made, and its primary key is not")
	void aRevokedSubkey_leavesThePrimaryKeyAsItIs() throws Exception
	{
		OpenPGPKey revoked = ThrowawayOpenPgpKeys.withRevokedSigningSubkey(key, SUPERSEDED,
			daysAgo(3));

		assertEquals(List.of(Optional.empty(), Optional.of(daysAgo(3))), revokedSince(revoked));
	}

	@Test
	@DisplayName("no subkey of a revoked primary key counts any more")
	void aRevokedPrimaryKey_takesItsSubkeyAlong() throws Exception
	{
		OpenPGPKey revoked = ThrowawayOpenPgpKeys.revoked(key, SUPERSEDED, daysAgo(3));

		assertEquals(List.of(Optional.of(daysAgo(3)), Optional.of(daysAgo(3))),
			revokedSince(revoked));
	}

	@Test
	@DisplayName("a subkey with a revocation of its own is revoked since then, whatever its primary key says")
	void theSubkeysOwnRevocation_comesFirst() throws Exception
	{
		OpenPGPKey revoked = ThrowawayOpenPgpKeys.revoked(
			ThrowawayOpenPgpKeys.withRevokedSigningSubkey(key, SUPERSEDED, daysAgo(2)), SUPERSEDED,
			daysAgo(5));

		assertEquals(List.of(Optional.of(daysAgo(5)), Optional.of(daysAgo(2))),
			revokedSince(revoked));
	}

	@ParameterizedTest(name = "revoked {0} and {1} days ago")
	@CsvSource({ "7, 2", "2, 7" })
	@DisplayName("of two revocations the earlier one says since when, in whichever order they stand")
	void ofTwoRevocations_theEarlierOneCounts(final int first, final int second) throws Exception
	{
		PGPPublicKey primary = publicKeysOf(key).getFirst();
		PGPPublicKey subkey = publicKeysOf(key).getLast();
		for (int days : new int[] { first, second })
		{
			subkey = PGPPublicKey.addCertification(subkey, revocationOfTheSubkey(
				ThrowawayOpenPgpKeys.withRevokedSigningSubkey(key, SUPERSEDED, daysAgo(days))));
		}

		assertEquals(Optional.of(daysAgo(7)), KeyRevocations.revokedSince(subkey, primary));
	}

	@ParameterizedTest(name = "code {0}: {1}")
	@CsvSource({ "0, true", "1, false", "2, true", "3, false" })
	@DisplayName("only a replaced or retired subkey counts for what it signed before its revocation")
	void theReason_saysWhetherAnythingSignedStillCounts(final byte code, final boolean nothing)
		throws Exception
	{
		List<PGPPublicKey> keys = publicKeysOf(
			ThrowawayOpenPgpKeys.withRevokedSigningSubkey(key, code, daysAgo(3)));

		assertEquals(nothing,
			KeyRevocations.isRevokedForEverythingSigned(keys.getLast(), keys.getFirst()));
		assertFalse(KeyRevocations.isRevokedForEverythingSigned(keys.getFirst(), keys.getFirst()),
			"the primary key has no revocation of its own");
	}

	@ParameterizedTest(name = "code {0}: {1}")
	@CsvSource({ "0, true", "1, false", "2, true", "3, false" })
	@DisplayName("what a subkey signed falls with its primary key, unless that was only replaced or retired")
	void theReasonOfThePrimaryKey_countsForItsSubkeyToo(final byte code, final boolean nothing)
		throws Exception
	{
		List<PGPPublicKey> keys = publicKeysOf(ThrowawayOpenPgpKeys.revoked(key, code, daysAgo(3)));

		assertEquals(List.of(nothing, nothing),
			keys.stream()
				.map(publicKey -> KeyRevocations.nothingSignedCounts(publicKey, keys.getFirst()))
				.toList());
	}

	@Test
	@DisplayName("a primary key counts on when only its subkey is in other hands, and both do without a revocation")
	void aSubkeyInOtherHands_leavesThePrimaryKeyAsItIs() throws Exception
	{
		List<PGPPublicKey> keys = publicKeysOf(ThrowawayOpenPgpKeys.withRevokedSigningSubkey(key,
			RevocationReasonTags.KEY_COMPROMISED, daysAgo(3)));
		List<PGPPublicKey> untouched = publicKeysOf(key);

		assertTrue(KeyRevocations.nothingSignedCounts(keys.getLast(), keys.getFirst()));
		assertFalse(KeyRevocations.nothingSignedCounts(keys.getFirst(), keys.getFirst()));
		assertFalse(KeyRevocations.nothingSignedCounts(untouched.getLast(), untouched.getFirst()));
	}

	@Test
	@DisplayName("a revoked user ID is no revocation of the key, though Bouncy Castle names it as one")
	void aRevokedUserId_isNoRevocationOfTheKey() throws Exception
	{
		OpenPGPKey twoUserIds = API.generateKey(PublicKeyPacket.VERSION_4, Date.from(MADE))
			.withPrimaryKey(generator -> generator.generateLegacyEd25519KeyPair()).addUserId(OWNER)
			.addUserId("Release Signer <new@example.org>").build();
		OpenPGPKey revoked = API.editKey(twoUserIds)
			.revokeIdentity(twoUserIds.getPrimaryKey().getUserIDs().getFirst()).done();

		assertNotNull(revoked.getPrimaryKey().getRevocation());
		assertEquals(List.of(Optional.empty()), revokedSince(revoked));
	}

	@Test
	@DisplayName("a revocation another primary key made does not count, of whichever algorithm, and is not checked")
	void anotherKeysRevocation_doesNotCount() throws Exception
	{
		PGPPublicKey primary = publicKeysOf(key).getFirst();
		PGPPublicKey subkey = publicKeysOf(key).getLast();
		OpenPGPKey otherWithSubkey = ThrowawayOpenPgpKeys
			.ed25519WithSigningSubkey("Other <other@example.org>", MADE);
		PGPSignature ofItsSubkey = revocationOfTheSubkey(
			ThrowawayOpenPgpKeys.withRevokedSigningSubkey(otherWithSubkey, SUPERSEDED, daysAgo(1)));
		PGPSignature ofAnRsaKey = publicKeysOf(ThrowawayOpenPgpKeys.revoked(
			ThrowawayOpenPgpKeys.rsaWithoutSubkey("Rsa <rsa@example.org>", MADE), SUPERSEDED,
			daysAgo(1))).getFirst().getSignaturesOfType(PGPSignature.KEY_REVOCATION).next();

		try (LoggedRecords logged = LoggedRecords.of(KeyRevocations.class))
		{
			assertEquals(Optional.empty(), KeyRevocations
				.revokedSince(PGPPublicKey.addCertification(subkey, ofItsSubkey), primary));
			assertEquals(Optional.empty(), KeyRevocations
				.revokedSince(PGPPublicKey.addCertification(primary, ofAnRsaKey), primary));
			assertEquals(List.of(), logged.lines());
		}
	}

	@Test
	@DisplayName("the revocation of one subkey does not revoke the other one it was put on")
	void theRevocationOfAnotherSubkey_doesNotCount() throws Exception
	{
		OpenPGPKey twoSubkeys = API.generateKey(PublicKeyPacket.VERSION_4, Date.from(MADE))
			.withPrimaryKey(generator -> generator.generateLegacyEd25519KeyPair())
			.addSigningSubkey(generator -> generator.generateLegacyEd25519KeyPair())
			.addSigningSubkey(generator -> generator.generateLegacyEd25519KeyPair())
			.addUserId(OWNER).build();
		List<PGPPublicKey> revoked = publicKeysOf(
			ThrowawayOpenPgpKeys.withRevokedSigningSubkey(twoSubkeys, SUPERSEDED, daysAgo(1)));
		PGPPublicKey theRevoked = revoked.stream().skip(1)
			.filter(one -> one.getSignaturesOfType(PGPSignature.SUBKEY_REVOCATION).hasNext())
			.findFirst().orElseThrow();
		PGPPublicKey theOther = revoked.stream().skip(1)
			.filter(one -> one.getKeyID() != theRevoked.getKeyID()).findFirst().orElseThrow();
		PGPSignature moved = theRevoked.getSignaturesOfType(PGPSignature.SUBKEY_REVOCATION).next();

		assertEquals(Optional.of(daysAgo(1)),
			KeyRevocations.revokedSince(theRevoked, revoked.getFirst()));
		assertEquals(Optional.empty(), KeyRevocations
			.revokedSince(PGPPublicKey.addCertification(theOther, moved), revoked.getFirst()));
	}

	@Test
	@DisplayName("a revocation that cannot be checked does not count, and the log says so")
	void aRevocationOfAnUnknownDigest_isLoggedAndDoesNotCount() throws Exception
	{
		PGPPublicKey primary = publicKeysOf(key).getFirst();
		PGPPublicKey subkey = publicKeysOf(key).getLast();
		PGPSignature unknown = withAnUnknownDigest(revocationOfTheSubkey(
			ThrowawayOpenPgpKeys.withRevokedSigningSubkey(key, SUPERSEDED, daysAgo(1))));

		try (LoggedRecords logged = LoggedRecords.of(KeyRevocations.class))
		{
			assertEquals(Optional.empty(), KeyRevocations
				.revokedSince(PGPPublicKey.addCertification(subkey, unknown), primary));
			assertEquals(
				List.of("WARNING could not check a revocation of the key "
					+ HexFormat.of().withUpperCase().formatHex(subkey.getFingerprint())),
				logged.lines());
		}
	}

	private static PGPSignature revocationOfTheSubkey(final OpenPGPKey revoked)
	{
		return publicKeysOf(revoked).getLast().getSignaturesOfType(PGPSignature.SUBKEY_REVOCATION)
			.next();
	}

	/**
	 * The signature with a digest algorithm nobody has assigned a number to. The body of a version
	 * 4 signature packet begins with the version, the type, the algorithm of the key and that of
	 * the digest (RFC 9580, 5.2.3)
	 */
	private static PGPSignature withAnUnknownDigest(final PGPSignature signature) throws IOException
	{
		byte[] encoded = signature.getEncoded();
		int body = 2;
		assertEquals(4, encoded[body], "a packet header of two octets, then a version 4 signature");
		assertEquals(PGPSignature.SUBKEY_REVOCATION, encoded[body + 1]);
		encoded[body + 3] = 99;
		return ((PGPSignatureList)new PGPObjectFactory(encoded, new BcKeyFingerprintCalculator())
			.nextObject()).get(0);
	}
}
