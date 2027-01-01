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

import static org.junit.jupiter.api.Assertions.assertTimeout;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Date;

import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.junit.jupiter.api.Test;

import io.github.astrapi69.mystic.crypt.openpgp.GpgShapedOpenPgpKey;
import io.github.astrapi69.mystic.crypt.openpgp.KeyPackets;
import io.github.astrapi69.mystic.crypt.openpgp.KeyPackets.Place;

/**
 * What a key says of itself is asked for once, however often the key repeats it. What it says is
 * tested against gpg in the tests of the package {@code gnupg}
 */
class KeySelfSignaturesTest
{

	private static final Instant MADE = Instant.now().minus(400, ChronoUnit.DAYS)
		.truncatedTo(ChronoUnit.SECONDS);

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
}
