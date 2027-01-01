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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Date;
import java.util.List;

import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.sig.RevocationKey;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import io.github.astrapi69.mystic.crypt.openpgp.GpgShapedOpenPgpKey;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;

/**
 * Who is a designated revoker, and by whose word. What a revocation by one does is tested against
 * gpg in the tests of the package {@code gnupg}
 */
// Bouncy Castle has deprecated RevocationKey as the RFC has: a test needs the keys that still have
// it
@SuppressWarnings("deprecation")
class DesignatedRevokersTest
{

	private static final Date NOW = new Date();

	private static final Instant MADE = NOW.toInstant().minus(400, ChronoUnit.DAYS)
		.truncatedTo(ChronoUnit.SECONDS);

	private static final Instant REVOKED = MADE.plus(300, ChronoUnit.DAYS);

	private static final byte NAMES_A_REVOKER = (byte)0x80;

	private GpgShapedOpenPgpKey history;

	private OpenPGPKey revoker;

	@BeforeEach
	void makeTheKeys() throws Exception
	{
		history = newKey();
		revoker = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey("Revoker <revoker@example.org>",
			MADE);
	}

	private static GpgShapedOpenPgpKey newKey() throws Exception
	{
		return GpgShapedOpenPgpKey.madeAt(MADE).certified("Release <release@example.org>", MADE,
			null, false);
	}

	private static PGPPublicKey primaryKeyOf(final OpenPGPKey key)
	{
		return key.getPrimaryKey().getPGPPublicKey();
	}

	private static PGPSignature overItself(final OpenPGPKey key)
	{
		return primaryKeyOf(key).getSignaturesOfType(PGPSignature.DIRECT_KEY).next();
	}

	private PGPSignatureSubpacketGenerator namingTheRevoker()
	{
		PGPSignatureSubpacketGenerator says = new PGPSignatureSubpacketGenerator();
		says.addCustomSubpacket(new RevocationKey(false, NAMES_A_REVOKER,
			revoker.getPrimaryKey().getAlgorithm(), primaryKeyOf(revoker).getFingerprint()));
		return says;
	}

	/** Whether the revoker can revoke the key that has this history */
	private boolean isRevokedByTheRevoker() throws Exception
	{
		PGPPublicKeyRing certificate = history
			.with(history.revocationBy(revoker, primaryKeyOf(history.key()), REVOKED,
				RevocationReasonTags.KEY_SUPERSEDED, HashAlgorithmTags.SHA512))
			.key().getPGPPublicKeyRing();
		return new KeyRevocations(certificate,
			new RestOfTheFile(List.of(),
				RestOfTheFile.byFingerprint(List.of(certificate, revoker.getPGPPublicKeyRing()))))
					.isRevokedAt(certificate.getPublicKey(), NOW);
	}

	/** Two bytes stand before the fingerprint, which has 20 bytes or 32 */
	@ParameterizedTest(name = "{0} bytes: {1}")
	@CsvSource({ "2, false", "21, false", "22, true", "23, false", "33, false", "34, true",
			"35, false" })
	void aRevoker_isNamedByAWholeFingerprint(final int length, final boolean named) throws Exception
	{
		byte[] content = new byte[length];
		Arrays.fill(content, NAMES_A_REVOKER);
		PGPSignatureSubpacketGenerator says = new PGPSignatureSubpacketGenerator();
		says.addCustomSubpacket(new RevocationKey(false, false, content));

		assertEquals(named,
			DesignatedRevokers.areNamedIn(overItself(history.signedAlone(MADE, says).key())));
	}

	/** Anybody can put a signature another key made over itself behind this one */
	@Test
	void onlyTheKeyItself_namesItsRevoker() throws Exception
	{
		history.with(overItself(newKey().signedAlone(MADE, namingTheRevoker()).key()));
		assertFalse(isRevokedByTheRevoker());

		history.signedAlone(MADE, namingTheRevoker());
		assertTrue(isRevokedByTheRevoker());
	}

	/** A revocation is over the key too, but says nothing else about it */
	@Test
	void aRevocation_isNoSignatureOfTheKeyOverItself() throws Exception
	{
		OpenPGPKey key = history.signedAlone(MADE, namingTheRevoker()).key();
		PGPSignature revocation = history.revocationOf(primaryKeyOf(key), REVOKED,
			RevocationReasonTags.KEY_SUPERSEDED, HashAlgorithmTags.SHA512);

		assertEquals(List.of(overItself(key)),
			KeyRevocations.overThemselves(key.getPGPPublicKeyRing(), List.of(revocation)).toList());
	}
}
