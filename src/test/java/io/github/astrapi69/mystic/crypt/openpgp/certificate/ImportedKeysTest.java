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
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.time.Instant;
import java.util.List;

import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPUserId;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;
import org.junit.jupiter.api.Test;

import io.github.astrapi69.mystic.crypt.openpgp.GpgShapedOpenPgpKey;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;

/**
 * What the keys of a file say is read once. How a file is read is tested against gpg in the tests
 * of the package {@code gnupg}
 */
class ImportedKeysTest
{

	private static OpenPGPCertificate newCertificate() throws Exception
	{
		OpenPGPKey key = ThrowawayOpenPgpKeys
			.ed25519WithSigningSubkey("Release <release@example.org>", Instant.now());
		return key.toCertificate();
	}

	/** Every signature of a file asks the same key, whose signatures are verified once */
	@Test
	void aKeyThatIsAskedAgain_givesTheAnswerItGave() throws Exception
	{
		ImportedKeys keys = new ImportedKeys(List.of(newCertificate(), newCertificate()), List.of(),
			new BcOpenPGPImplementation());
		OpenPGPCertificate first = keys.certificates().getFirst();

		assertSame(keys.selfSignaturesOf(first), keys.selfSignaturesOf(first));
		assertNotSame(keys.selfSignaturesOf(first),
			keys.selfSignaturesOf(keys.certificates().getLast()));
	}

	/** Made again it would say the same, and for a large one that takes long */
	@Test
	void aKeyThatStandsInTheFileOnce_isTheOneThatWasRead() throws Exception
	{
		OpenPGPCertificate read = newCertificate();

		assertSame(read, new ImportedKeys(List.of(read), List.of(), new BcOpenPGPImplementation())
			.certificates().getFirst());
	}

	@Test
	void twoCopiesOfAKey_areOneWithTheUserIdsOfBoth() throws Exception
	{
		Instant made = Instant.now();
		String first = "Release <release@example.org>";
		String second = "Release <release@example.com>";
		OpenPGPKey one = GpgShapedOpenPgpKey.madeAt(made).certified(first, made, null, false).key();
		OpenPGPKey another = GpgShapedOpenPgpKey.anotherCopyOf(one)
			.certified(second, made, null, false).key();

		List<OpenPGPCertificate> keys = new ImportedKeys(
			List.of(one.toCertificate(), another.toCertificate()), List.of(),
			new BcOpenPGPImplementation()).certificates();

		assertEquals(1, keys.size());
		assertEquals(List.of(first, second),
			keys.getFirst().getAllUserIds().stream().map(OpenPGPUserId::getUserId).toList());
	}
}
