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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeout;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Date;
import java.util.List;

import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPUserId;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.junit.jupiter.api.Test;

import io.github.astrapi69.mystic.crypt.openpgp.GpgShapedOpenPgpKey;
import io.github.astrapi69.mystic.crypt.openpgp.KeyPackets;
import io.github.astrapi69.mystic.crypt.openpgp.KeyPackets.Place;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;

/**
 * What a key says of itself is asked for once, however often the key repeats it. What it says is
 * tested against gpg in the tests of the package {@code gnupg}
 */
class KeySelfSignaturesTest
{

	private static final Instant MADE = Instant.now().minus(400, ChronoUnit.DAYS)
		.truncatedTo(ChronoUnit.SECONDS);

	private static final Date NOW = new Date();

	private static final String OWNER = "Release <release@example.org>";

	private static Instant daysAgo(final int days)
	{
		return NOW.toInstant().minus(days, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);
	}

	/** What a signature says that holds for twenty days itself */
	private static PGPSignatureSubpacketGenerator forTwentyDays(
		final PGPSignatureSubpacketGenerator says)
	{
		says.setSignatureExpirationTime(false, Duration.ofDays(20).toSeconds());
		return says;
	}

	private static List<String> userIdsThatCount(final OpenPGPKey key)
	{
		return new KeySelfSignatures(key.toCertificate()).userIdsThatCount(NOW).stream()
			.map(OpenPGPUserId::getUserId).toList();
	}

	/**
	 * A picture that stands in the key many times is asked once. Asked each time, with the
	 * signatures of all its copies, this takes seconds
	 */
	@Test
	void aPictureThatStandsManyTimes_isCheckedOnce() throws Exception
	{
		GpgShapedOpenPgpKey history = GpgShapedOpenPgpKey.madeAt(MADE)
			.certified("Release <release@example.org>", MADE, null, false);
		int without = history.key().getPrimaryKey().getPGPPublicKey().getEncoded().length;
		OpenPGPKey key = history.withAPicture(MADE, null).key();
		byte[] primaryKey = key.getPrimaryKey().getPGPPublicKey().getEncoded();
		byte[] picture = Arrays.copyOfRange(primaryKey, without, primaryKey.length);
		ByteArrayOutputStream many = new ByteArrayOutputStream();
		for (int number = 0; number < 150; number++)
		{
			many.writeBytes(picture);
		}
		OpenPGPCertificate certificate = KeyPackets
			.keyWith(key, many.toByteArray(), Place.BEHIND_THE_USER_IDS).toCertificate();
		KeySelfSignatures selfSignatures = new KeySelfSignatures(certificate);

		assertTrue(assertTimeout(Duration.ofSeconds(1),
			() -> selfSignatures.counts(certificate.getPrimaryKey(), new Date())));
	}

	/** The earlier one, which has not run out, says what the key is for */
	@Test
	void aSignatureOverTheKeyThatHeldForTwentyDays_isPassedOverAfterwards() throws Exception
	{
		GpgShapedOpenPgpKey history = GpgShapedOpenPgpKey.madeAt(MADE);
		OpenPGPCertificate certificate = history
			.certified(OWNER, MADE, history.saying(GpgShapedOpenPgpKey.NOT_SAID, null))
			.signedAlone(MADE, GpgShapedOpenPgpKey.SIGNS, null)
			.signedAlone(daysAgo(60),
				forTwentyDays(history.saying(GpgShapedOpenPgpKey.CERTIFIES, null)))
			.key().toCertificate();
		KeySelfSignatures selfSignatures = new KeySelfSignatures(certificate);

		assertTrue(selfSignatures.isForSigning(certificate.getPrimaryKey(), NOW));
	}

	/** What it signed in between was signed by a subkey that was bound */
	@Test
	void aSubkeyThatWasBoundAgain_wasBoundBefore() throws Exception
	{
		GpgShapedOpenPgpKey history = GpgShapedOpenPgpKey.madeAt(MADE).certified(OWNER, MADE, null,
			false);
		OpenPGPKey key = history.key();
		byte[] again = history
			.bindingOfTheSubkey(daysAgo(10), history.saying(KeyFlags.SIGN_DATA, null)).getEncoded();
		OpenPGPCertificate certificate = KeyPackets.keyWith(key, again, Place.AT_THE_END)
			.toCertificate();

		assertTrue(new KeySelfSignatures(certificate).isVouchedFor(
			certificate.getSubkeys().values().iterator().next(), Date.from(daysAgo(60))));
	}

	/** A signature counts for the key it names, and the user ID was not given up by that one */
	@Test
	void aUserIdRevokedInTheNameOfAnotherKey_counts() throws Exception
	{
		OpenPGPKey another = ThrowawayOpenPgpKeys
			.ed25519WithSigningSubkey("Other <other@example.org>", MADE);

		assertEquals(List.of(OWNER),
			userIdsThatCount(GpgShapedOpenPgpKey.madeAt(MADE).certified(OWNER, MADE, null, false)
				.revokedInTheNameOf(OWNER, daysAgo(60), another.getPrimaryKey().getPGPPublicKey())
				.key()));
	}

	@Test
	void aUserIdBeforeASignatureOverTheKeyThatHasRunOut_counts() throws Exception
	{
		GpgShapedOpenPgpKey history = GpgShapedOpenPgpKey.madeAt(MADE).certified(OWNER, MADE, null,
			false);
		OpenPGPKey key = history.key();
		PGPSignature overTheKey = history
			.signedAlone(daysAgo(60),
				forTwentyDays(history.saying(GpgShapedOpenPgpKey.SIGNS, null)))
			.key().getPrimaryKey().getPGPPublicKey().getSignaturesOfType(PGPSignature.DIRECT_KEY)
			.next();

		assertEquals(List.of(OWNER), userIdsThatCount(
			KeyPackets.keyWith(key, overTheKey.getEncoded(), Place.BEHIND_THE_USER_IDS)));
	}
}
