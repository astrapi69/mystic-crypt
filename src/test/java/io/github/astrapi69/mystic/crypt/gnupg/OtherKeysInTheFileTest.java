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

import static io.github.astrapi69.mystic.crypt.gnupg.KeyOnDisk.fingerprintOf;
import static io.github.astrapi69.mystic.crypt.gnupg.KeyOnDisk.signaturesOf;
import static io.github.astrapi69.mystic.crypt.gnupg.KeyOnDisk.subkeyOf;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeout;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collections;
import java.util.List;

import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import io.github.astrapi69.mystic.crypt.openpgp.GpgShapedOpenPgpKey;
import io.github.astrapi69.mystic.crypt.openpgp.KeyPackets;
import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatureCheck;

/**
 * A key that is one of several in a file: what stands with another one and is about it counts, and
 * a key nobody can use takes nothing from it
 */
class OtherKeysInTheFileTest
{

	private static final Instant NOW = Instant.now().truncatedTo(ChronoUnit.SECONDS);

	private static final Instant MADE = NOW.minus(400, ChronoUnit.DAYS);

	private static final Instant REVOKED = NOW.minus(100, ChronoUnit.DAYS);

	private static final String OWNER = "Release Signer <release@example.org>";

	/** Far more than a key ever has, and still no large file */
	private static final int MANY = 3000;

	@TempDir
	Path directory;

	private GpgShapedOpenPgpKey history;

	private OpenPGPKey key;

	private byte[] publicKey;

	private KeyOnDisk files;

	/** Keys the verifier can do nothing with, and which stand in a file beside the good one */
	enum OfNoUse
	{
		/** A primary key that can only encrypt certified nothing, itself included */
		ONLY_FOR_ENCRYPTING_AND_THERE_TWICE {
			@Override
			byte[] packets() throws IOException
			{
				byte[] once = KeyPackets.primaryKeyOnlyForEncrypting(MADE);
				return KeyPackets.joined(once, once);
			}
		},

		ONLY_FOR_ENCRYPTING_AND_ITS_OWN_SUBKEY {
			@Override
			byte[] packets() throws IOException
			{
				byte[] primaryKey = KeyPackets.primaryKeyOnlyForEncrypting(MADE);
				return KeyPackets.joined(primaryKey, KeyPackets.asSubkey(primaryKey));
			}
		},

		/** The fingerprint of version 3 does not say where the modulus ends */
		TWO_OF_VERSION_3_WITH_ONE_FINGERPRINT {
			@Override
			byte[] packets() throws IOException
			{
				return KeyPackets.twoOfVersion3WithOneFingerprint(MADE);
			}
		};

		abstract byte[] packets() throws IOException;
	}

	@BeforeEach
	void makeTheKey() throws Exception
	{
		history = newKey();
		key = history.key();
		publicKey = key.getPGPPublicKeyRing().getEncoded();
		files = new KeyOnDisk(directory, key);
	}

	private static GpgShapedOpenPgpKey newKey() throws PGPException
	{
		return GpgShapedOpenPgpKey.madeAt(MADE).certified(OWNER, MADE, null, false);
	}

	private Path fileOf(final byte[]... parts) throws IOException
	{
		return Files.write(directory.resolve("public.gpg"), KeyPackets.joined(parts));
	}

	private String whatGpgSays(final Path publicKeys, final String signature) throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome
			.create(Files.createTempDirectory(directory, "home")))
		{
			home.importKeys(Files.readAllBytes(publicKeys));
			return home.verify(files.release(), files.signatureFile(signature));
		}
	}

	private void assertGood(final Path publicKeys) throws Exception
	{
		for (String signature : signaturesOf(key, NOW.minusSeconds(60)))
		{
			String status = whatGpgSays(publicKeys, signature);
			assertTrue(status.contains("[GNUPG:] GOODSIG "), status);

			OpenPgpSignatureCheck check = files.check(signature, publicKeys);

			assertEquals("", check.reason());
			assertTrue(check.valid());
		}
	}

	/** Whichever of the two comes first, for the check of a signature and for the comparison */
	@ParameterizedTest(name = "{0}")
	@EnumSource
	void aKeyOfNoUse_takesNothingFromTheGoodOne(final OfNoUse another) throws Exception
	{
		byte[] ofNoUse = another.packets();

		assertGood(fileOf(ofNoUse, publicKey));
		assertGood(fileOf(publicKey, ofNoUse));
		assertEquals(List.of(),
			PublicKeys.compare(publicKey, KeyPackets.joined(ofNoUse, publicKey)).differences());
		assertEquals(List.of(),
			PublicKeys.compare(KeyPackets.joined(publicKey, ofNoUse), publicKey).differences());
	}

	/** The key ID of version 3 is a part of the modulus, which the maker of the key chooses */
	@Test
	void aKeyOfVersion3WithTheSameKeyId_isAnotherKey() throws Exception
	{
		byte[] another = KeyPackets
			.version3WithKeyId(key.getPrimaryKey().getPGPPublicKey().getKeyID(), MADE);

		assertGood(fileOf(publicKey, another));
		assertEquals(List.of(),
			PublicKeys.compare(publicKey, KeyPackets.joined(another, publicKey)).differences());
	}

	/** The key that is compared is the first one of the file, whatever follows it */
	@Test
	void ofSeveralKeys_theFirstOneIsCompared() throws Exception
	{
		byte[] several = publicKey;
		for (int number = 0; number < 8; number++)
		{
			several = KeyPackets.joined(several, newKey().key().getPGPPublicKeyRing().getEncoded());
		}

		PublicKeyComparison comparison = PublicKeys.compare(several, publicKey);

		assertEquals(fingerprintOf(key.getPrimaryKey()), comparison.fingerprint());
		assertEquals(List.of(), comparison.differences());
	}

	/** On either side of the comparison */
	@Test
	void aRevocationBehindTheNextKeyOfTheFile_countsWhenTheKeyIsCompared() throws Exception
	{
		byte[] revoked = KeyPackets.joined(publicKey,
			newKey().key().getPGPPublicKeyRing().getEncoded(),
			revocationOf(history, key).getEncoded());
		String fingerprint = fingerprintOf(key.getPrimaryKey());

		assertEquals(List.of(new KeyDifference(fingerprint, true,
			KeyDifferenceKind.REVOKED_ONLY_THERE, null, REVOKED)),
			PublicKeys.compare(publicKey, revoked).differences());
		assertEquals(List.of(new KeyDifference(fingerprint, true,
			KeyDifferenceKind.REVOCATION_NOT_PUBLISHED, REVOKED, null)),
			PublicKeys.compare(revoked, publicKey).differences());
	}

	private static PGPSignature revocationOf(final GpgShapedOpenPgpKey history,
		final OpenPGPKey revoked) throws PGPException
	{
		return history.revocationOf(revoked.getPrimaryKey().getPGPPublicKey(), REVOKED,
			RevocationReasonTags.KEY_SUPERSEDED, HashAlgorithmTags.SHA512);
	}

	/** A revocation certificate appended to a file of keys names the second one of them */
	@Test
	void aRevocationInABlockOfItsOwn_countsForEveryKeyOfTheFile() throws Exception
	{
		byte[] revocation = new String(PublicKeys.armored(revocationOf(history, key).getEncoded()),
			StandardCharsets.US_ASCII).replace("PGP SIGNATURE", "PGP PUBLIC KEY BLOCK")
				.getBytes(StandardCharsets.US_ASCII);
		Path publicKeys = fileOf(
			PublicKeys.armored(newKey().key().getPGPPublicKeyRing().getEncoded()),
			PublicKeys.armored(publicKey), revocation);

		for (String signature : signaturesOf(key, NOW.minusSeconds(60)))
		{
			String status = whatGpgSays(publicKeys, signature);
			assertTrue(status.contains("[GNUPG:] REVKEYSIG "), status);
			assertEquals("the signer's primary key is revoked",
				files.check(signature, publicKeys).reason());
		}
	}

	/** Nobody can use the keys before it, and it counts all the same */
	@ParameterizedTest(name = "{0}")
	@EnumSource
	void aRevocationBehindKeysOfNoUse_counts(final OfNoUse another) throws Exception
	{
		Path publicKeys = fileOf(publicKey, another.packets(),
			revocationOf(history, key).getEncoded());

		for (String signature : signaturesOf(key, NOW.minusSeconds(60)))
		{
			assertEquals("the signer's primary key is revoked",
				files.check(signature, publicKeys).reason());
		}
	}

	/**
	 * Thousands of copies of a subkey behind one with thousands of broken signatures: put together
	 * one after the other they take a minute
	 */
	@Test
	void thousandsOfCopiesOfASubkey_arePutTogetherInTime() throws Exception
	{
		byte[] subkey = subkeyOf(key).getPGPPublicKey().getPublicKeyPacket().getEncoded();
		byte[] binding = history
			.bindingOfTheSubkey(REVOKED, history.saying(KeyFlags.SIGN_DATA, null)).getEncoded();
		Path publicKeys = fileOf(publicKey, KeyPackets.manyBroken(binding, MANY),
			KeyPackets.joined(Collections.nCopies(MANY, subkey).toArray(new byte[0][])));
		String signature = signaturesOf(key, NOW.minusSeconds(60)).getLast();

		OpenPgpSignatureCheck check = assertTimeout(Duration.ofSeconds(10),
			() -> files.check(signature, publicKeys));

		assertEquals("", check.reason());
	}
}
