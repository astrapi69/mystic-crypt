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
package io.github.astrapi69.mystic.crypt.openpgp.signing;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import org.bouncycastle.bcpg.S2K;
import org.bouncycastle.bcpg.SecretKeyPacket;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;

/**
 * {@link GnuPgKeyFile#stubOf}: the secret key without its secret part that stands for a primary key
 * taken offline. That gpg imports a file with such a stub is measured in
 * {@code SigningSubkeysMadeHereAcceptedByGpgTest}.
 */
class GnuPgKeyFileStubTest
{

	private static PGPPublicKey primaryKey;

	@BeforeAll
	static void makeTheKey() throws PGPException
	{
		primaryKey = ThrowawayOpenPgpKeys
			.ed25519WithSigningSubkey("Release Signer <release@example.org>",
				Instant.now().truncatedTo(ChronoUnit.SECONDS).minus(30, ChronoUnit.DAYS))
			.getPGPSecretKeyRing().getPublicKey();
	}

	@Test
	void stubOf_namesTheUsageThatIsNotDeprecated()
	{
		assertEquals(SecretKeyPacket.USAGE_SHA1, GnuPgKeyFile.stubOf(primaryKey).getS2KUsage());
	}

	@Test
	void stubOf_isStillAStub_whenWrittenAndReadBack() throws IOException, PGPException
	{
		byte[] written = new PGPSecretKeyRing(List.of(GnuPgKeyFile.stubOf(primaryKey)))
			.getEncoded();

		PGPSecretKey readBack = new PGPSecretKeyRing(written, new BcKeyFingerprintCalculator())
			.getSecretKey();

		assertTrue(readBack.isPrivateKeyEmpty());
		assertEquals(S2K.GNU_DUMMY_S2K, readBack.getS2K().getType());
		assertEquals(S2K.GNU_PROTECTION_MODE_NO_PRIVATE_KEY, readBack.getS2K().getProtectionMode());
		assertArrayEquals(primaryKey.getFingerprint(), readBack.getPublicKey().getFingerprint());
	}
}
