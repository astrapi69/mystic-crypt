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

import static io.github.astrapi69.mystic.crypt.gnupg.KeyOnDisk.RELEASE;
import static io.github.astrapi69.mystic.crypt.gnupg.KeyOnDisk.fingerprintOf;
import static io.github.astrapi69.mystic.crypt.gnupg.KeyOnDisk.signaturesOf;
import static io.github.astrapi69.mystic.crypt.gnupg.KeyOnDisk.subkeyOf;
import static io.github.astrapi69.mystic.crypt.openpgp.GpgShapedOpenPgpKey.SIGNS;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeout;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;

import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.UserIDPacket;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.mystic.crypt.openpgp.GpgShapedOpenPgpKey;
import io.github.astrapi69.mystic.crypt.openpgp.KeyPackets;
import io.github.astrapi69.mystic.crypt.openpgp.KeyPackets.Place;
import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatureCheck;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;

/**
 * Keys that got one more signature after they were made, by their owner or by somebody else: a
 * public key is no secret, and anybody can put packets into a copy of it, move them or change the
 * part of a signature that is not signed. gpg itself says what is right
 */
class SignaturesAddedToAKeyTest
{

	private static final Instant NOW = Instant.now().truncatedTo(ChronoUnit.SECONDS);

	private static final Instant MADE = daysAgo(400);

	private static final Instant REVOKED = daysAgo(100);

	/** An expiry that has passed */
	private static final Instant PASSED = daysAgo(30);

	/** An expiry still to come */
	private static final Instant TO_COME = daysAgo(-365);

	/** Early enough to be extended */
	private static final Instant SUBKEY_EXPIRES = daysAgo(-100);

	private static final String FIRST = "Release Signer <first@example.org>";

	private static final String SECOND = "Release Signer <second@example.org>";

	/** Far more than a key ever has, and still no large file */
	private static final int MANY = 2000;

	@TempDir
	Path directory;

	private static Instant daysAgo(final int days)
	{
		return NOW.minus(days, ChronoUnit.DAYS);
	}

	/** Which of the two keys a revocation is about */
	enum Revoked
	{
		PRIMARY_KEY("the signer's primary key is revoked"),

		SUBKEY("the subkey that signed is revoked");

		private final String reason;

		Revoked(final String reason)
		{
			this.reason = reason;
		}

		OpenPGPComponentKey of(final OpenPGPKey key)
		{
			return this == PRIMARY_KEY ? key.getPrimaryKey() : subkeyOf(key);
		}

		/** The keys that do not count any more, a subkey not without its primary key */
		List<OpenPGPComponentKey> takesAlong(final OpenPGPKey key)
		{
			return this == PRIMARY_KEY
				? List.of(key.getPrimaryKey(), subkeyOf(key))
				: List.of(subkeyOf(key));
		}
	}

	/** A key whose user ID says everything, and the second one since the time of a revocation */
	private static GpgShapedOpenPgpKey certifiedSince() throws PGPException
	{
		return GpgShapedOpenPgpKey.madeAt(MADE, SUBKEY_EXPIRES).certified(FIRST, MADE, null, false)
			.certified(SECOND, daysAgo(60), null, false);
	}

	private static String signatureOf(final OpenPGPKey key, final OpenPGPComponentKey signer,
		final Instant made) throws Exception
	{
		return signaturesOf(key, made).get(signer.isPrimaryKey() ? 0 : 1);
	}

	private Path fileOf(final byte[] publicKeys) throws IOException
	{
		return Files.write(directory.resolve("public.gpg"), publicKeys);
	}

	private static void assertRefused(final String reason, final Executable use)
	{
		assertEquals(reason, assertThrows(InvalidKeyException.class, use).getMessage());
	}

	/** Has gpg read the keys and check the signature */
	private String whatGpgSays(final KeyOnDisk files, final Path publicKeys, final String signature)
		throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome
			.create(Files.createTempDirectory(directory, "home")))
		{
			try
			{
				home.importKeys(Files.readAllBytes(publicKeys));
			}
			catch (IOException aBadSignature)
			{
				// gpg leaves it out, takes the key and ends with an error all the same: whether it
				// has the key is what the check says
				assertTrue(aBadSignature.getMessage().contains("bad signature"),
					aBadSignature.getMessage());
			}
			return home.verify(files.release(), files.signatureFile(signature));
		}
	}

	/** Nothing the revoked key signed since counts, for gpg and here */
	private void assertRevoked(final OpenPGPKey key, final Revoked revoked, final Path publicKeys)
		throws Exception
	{
		KeyOnDisk files = new KeyOnDisk(directory, key);
		for (OpenPGPComponentKey signer : revoked.takesAlong(key))
		{
			String signature = signatureOf(key, signer, NOW.minusSeconds(60));
			String status = whatGpgSays(files, publicKeys, signature);
			assertTrue(status.contains("[GNUPG:] REVKEYSIG "), status);

			OpenPgpSignatureCheck check = files.check(signature, publicKeys);

			assertEquals(revoked.reason, check.reason());
			assertFalse(check.valid());
		}
	}

	/**
	 * A key that was revoked, and one of its user IDs certified since: that takes nothing back
	 *
	 * @param revoked
	 *            which key was revoked
	 * @param place
	 *            where the revocation stands. {@code gpg --dearmor} of a revocation certificate,
	 *            appended to the file of a key, puts it behind the last packet
	 * @param reason
	 *            why it was revoked
	 * @param hash
	 *            the hash of the revocation. gpg makes one with SHA-1 no more, but the revocation
	 *            certificates it once wrote stay good
	 */
	@ParameterizedTest(name = "{0}, {1}, reason {2}, hash {3}")
	@CsvSource({ "PRIMARY_KEY, BEHIND_THE_PRIMARY_KEY, 1, 10",
			"PRIMARY_KEY, BEHIND_THE_PRIMARY_KEY, 2, 10",
			"PRIMARY_KEY, BEHIND_THE_PRIMARY_KEY, 3, 10",
			"PRIMARY_KEY, BEHIND_THE_PRIMARY_KEY, 2, 2",
			"PRIMARY_KEY, BEHIND_THE_PRIMARY_KEY, 3, 2", "PRIMARY_KEY, BEHIND_THE_USER_IDS, 2, 10",
			"PRIMARY_KEY, BEHIND_THE_USER_IDS, 3, 10", "PRIMARY_KEY, AT_THE_END, 2, 10",
			"PRIMARY_KEY, AT_THE_END, 3, 10", "SUBKEY, AT_THE_END, 1, 10",
			"SUBKEY, AT_THE_END, 2, 10", "SUBKEY, AT_THE_END, 2, 2", "SUBKEY, AT_THE_END, 3, 2" })
	void aRevokedKey_staysRevoked_whateverWasSignedSince(final Revoked revoked, final Place place,
		final byte reason, final int hash) throws Exception
	{
		GpgShapedOpenPgpKey history = certifiedSince();
		OpenPGPKey key = history.key();
		byte[] revocation = history
			.revocationOf(revoked.of(key).getPGPPublicKey(), REVOKED, reason, hash).getEncoded();

		assertRevoked(key, revoked, fileOf(KeyPackets.publicKeyWith(key, revocation, place)));
		assertItsOwnerCannotUseIt(KeyPackets.keyWith(key, revocation, place), revoked, reason, key);
	}

	/** Neither signing nor making, extending or revoking a subkey: every one of them asks first */
	private void assertItsOwnerCannotUseIt(final OpenPGPKey key, final Revoked revoked,
		final byte reason, final OpenPGPKey before) throws Exception
	{
		String forGood = reason == RevocationReasonTags.KEY_COMPROMISED
			? ", and nothing it ever signed counts any more"
			: "";
		KeyOnDisk files = new KeyOnDisk(directory, key);
		Path written = directory.resolve("written.asc");
		String primaryKey = "the primary key " + fingerprintOf(key.getPrimaryKey()) + " is revoked";
		String subkey = "the subkey " + fingerprintOf(subkeyOf(key)) + " is revoked";
		boolean everything = revoked == Revoked.PRIMARY_KEY;

		for (OpenPGPComponentKey signer : revoked.takesAlong(key))
		{
			assertRefused(everything ? primaryKey : subkey, () -> files.sign(signer, written));
		}
		if (everything)
		{
			assertRefused(primaryKey, () -> files.addSubkey(written));
		}
		assertRefused(subkey + ": it does not count, whatever its expiry says",
			() -> files.extendTheSubkey(written));
		assertRefused(everything ? primaryKey : subkey + " already" + forGood,
			() -> files.revokeTheSubkey(written));
		assertTrue(Files.notExists(written));
		assertEquals(
			List.of(new KeyDifference(fingerprintOf(revoked.of(key)), everything,
				KeyDifferenceKind.REVOKED_ONLY_THERE, null, REVOKED)),
			PublicKeys
				.compare(before.toCertificate().getEncoded(), key.toCertificate().getEncoded())
				.differences());
	}

	/** What a signature names in its unsigned part anybody can change, and nothing depends on it */
	@ParameterizedTest(name = "{0}, reason {1}")
	@CsvSource({ "PRIMARY_KEY, 2", "PRIMARY_KEY, 3", "SUBKEY, 2", "SUBKEY, 3" })
	void aRevocationWhoseUnsignedPartNamesAnotherMaker_counts(final Revoked revoked,
		final byte reason) throws Exception
	{
		GpgShapedOpenPgpKey history = certifiedSince();
		OpenPGPKey key = history.key();
		Place place = revoked == Revoked.PRIMARY_KEY
			? Place.BEHIND_THE_PRIMARY_KEY
			: Place.AT_THE_END;
		PGPSignature revocation = history.revocationOf(revoked.of(key).getPGPPublicKey(), REVOKED,
			reason, HashAlgorithmTags.SHA512);
		byte[] changed = KeyPackets.namingAnotherMaker(revocation);

		assertRevoked(key, revoked, fileOf(KeyPackets.publicKeyWith(key, changed, place)));
		assertItsOwnerCannotUseIt(KeyPackets.keyWith(key, changed, place), revoked, reason, key);

		ByteArrayOutputStream both = new ByteArrayOutputStream();
		both.writeBytes(KeyPackets.publicKeyWith(key, changed, place));
		both.writeBytes(KeyPackets.publicKeyWith(key, revocation.getEncoded(), place));
		assertRevoked(key, revoked, fileOf(both.toByteArray()));
	}

	/**
	 * A revocation anybody can make: it says the key made it, and it is of an algorithm the key is
	 * not for. The key counts on, for its owner too
	 */
	@ParameterizedTest(name = "{0}")
	@EnumSource
	void aForgedRevocationOfAnotherAlgorithm_isNone(final Revoked revoked) throws Exception
	{
		OpenPGPKey key = certifiedSince().key();
		byte[] forged = KeyPackets.forgedRevocation(key, revoked.of(key).getPGPPublicKey(),
			REVOKED);
		Path publicKeys = fileOf(KeyPackets.publicKeyWith(key, forged, Place.AT_THE_END));
		KeyOnDisk files = new KeyOnDisk(directory,
			KeyPackets.keyWith(key, forged, Place.AT_THE_END));

		for (String signature : signaturesOf(key, NOW.minusSeconds(60)))
		{
			String status = whatGpgSays(files, publicKeys, signature);
			assertTrue(status.contains("[GNUPG:] GOODSIG "), status);
			assertEquals("", files.check(signature, publicKeys).reason());
		}
		for (OpenPGPComponentKey signer : List.of(key.getPrimaryKey(), subkeyOf(key)))
		{
			Path signature = directory.resolve(fingerprintOf(signer) + ".asc");
			files.sign(signer, signature);
			assertEquals("", files.check(Files.readString(signature), publicKeys).reason());
		}
		files.addSubkey(directory.resolve("subkey.asc"));
		files.extendTheSubkey(directory.resolve("extended.asc"));
		files.revokeTheSubkey(directory.resolve("revoked.asc"));
		assertEquals(List.of(),
			PublicKeys
				.compare(key.toCertificate().getEncoded(), files.key().toCertificate().getEncoded())
				.differences());
	}

	/** Signed in the second of the revocation is not signed before it */
	@Test
	void whatAKeySignedBeforeItWasReplaced_counts_andInTheVerySecondNoMore() throws Exception
	{
		GpgShapedOpenPgpKey history = certifiedSince();
		OpenPGPKey key = history.keyRevoked(REVOKED, RevocationReasonTags.KEY_SUPERSEDED).key();
		KeyOnDisk files = new KeyOnDisk(directory, key);

		for (String signature : signaturesOf(key, REVOKED.minusSeconds(1)))
		{
			assertEquals("", files.check(signature).reason());
		}
		for (String signature : signaturesOf(key, REVOKED))
		{
			assertEquals(Revoked.PRIMARY_KEY.reason, files.check(signature).reason());
		}
	}

	/** Two subkeys, and the revocation of the one stands behind the other */
	@ParameterizedTest(name = "reason {0}")
	@CsvSource({ "2", "3" })
	void theRevocationOfASubkeyBehindAnotherOne_counts(final byte reason) throws Exception
	{
		GpgShapedOpenPgpKey history = GpgShapedOpenPgpKey
			.anotherCopyOf(
				new BcOpenPGPApi().generateKey(PublicKeyPacket.VERSION_4, Date.from(MADE))
					.withPrimaryKey(generator -> generator.generateLegacyEd25519KeyPair())
					.addSigningSubkey(generator -> generator.generateLegacyEd25519KeyPair())
					.addSigningSubkey(generator -> generator.generateLegacyEd25519KeyPair())
					.addUserId("Replaced <replaced@example.org>").build())
			.certified(FIRST, MADE, null, false);
		OpenPGPKey key = history.key();
		OpenPGPComponentKey first = subkeyOf(key);
		assertEquals(2, key.getSubkeys().size());

		assertRevoked(key, Revoked.SUBKEY,
			fileOf(KeyPackets.publicKeyWith(key, history
				.revocationOf(first.getPGPPublicKey(), REVOKED, reason, HashAlgorithmTags.SHA512)
				.getEncoded(), Place.AT_THE_END)));
	}

	/**
	 * A file that holds the subkey a second time, with fewer signatures behind it: what the first
	 * one says still counts
	 */
	@ParameterizedTest(name = "with its first binding: {0}")
	@ValueSource(booleans = { true, false })
	void aSubkeyThatStandsTwice_isReadAsOne(final boolean withItsBinding) throws Exception
	{
		GpgShapedOpenPgpKey history = certifiedSince();
		OpenPGPKey key = history.key();
		PGPPublicKey subkey = subkeyOf(key).getPGPPublicKey();
		byte[] again = withItsBinding
			? subkey.getEncoded()
			: subkey.getPublicKeyPacket().getEncoded();
		byte[] shortened = history
			.bindingOfTheSubkey(REVOKED, history.saying(KeyFlags.SIGN_DATA, PASSED)).getEncoded();
		KeyOnDisk files = new KeyOnDisk(directory, key);
		String bySubkey = signatureOf(key, subkeyOf(key), NOW.minusSeconds(60));

		Path unchanged = fileOf(KeyPackets.publicKeyWith(key, again, Place.AT_THE_END));
		String goodStatus = whatGpgSays(files, unchanged, bySubkey);
		assertTrue(goodStatus.contains("[GNUPG:] GOODSIG "), goodStatus);
		assertEquals("", files.check(bySubkey, unchanged).reason());

		Path expired = fileOf(
			KeyPackets.publicKeyWith(key, KeyPackets.joined(shortened, again), Place.AT_THE_END));
		String expiredStatus = whatGpgSays(files, expired, bySubkey);
		assertTrue(expiredStatus.contains("[GNUPG:] EXPKEYSIG "), expiredStatus);
		assertEquals(
			"the subkey that signed had expired on " + PASSED + ", before the signature was made",
			files.check(bySubkey, expired).reason());
	}

	/** Two copies of a key, and the second holds the revoked subkey twice */
	@ParameterizedTest(name = "reason {0}")
	@CsvSource({ "2", "3" })
	void aRevocationBehindTheSecondOfTwoEqualSubkeys_countsInTheSecondCopy(final byte reason)
		throws Exception
	{
		GpgShapedOpenPgpKey history = certifiedSince();
		OpenPGPKey key = history.key();
		PGPPublicKey subkey = subkeyOf(key).getPGPPublicKey();
		byte[] revocation = history.revocationOf(subkey, REVOKED, reason, HashAlgorithmTags.SHA512)
			.getEncoded();

		assertRevoked(key, Revoked.SUBKEY, fileOf(
			KeyPackets.joined(key.getPGPPublicKeyRing().getEncoded(), KeyPackets.publicKeyWith(key,
				KeyPackets.joined(subkey.getEncoded(), revocation), Place.AT_THE_END))));
	}

	/** {@code gpg --dearmor} of a revocation certificate, appended to a file of several keys */
	@ParameterizedTest(name = "{0}, reason {1}")
	@CsvSource({ "PRIMARY_KEY, 2", "PRIMARY_KEY, 3" })
	void aRevocationBehindTheNextKeyOfTheFile_counts(final Revoked revoked, final byte reason)
		throws Exception
	{
		GpgShapedOpenPgpKey history = certifiedSince();
		OpenPGPKey key = history.key();
		OpenPGPKey next = certifiedSince().key();
		byte[] revocation = history.revocationOf(revoked.of(key).getPGPPublicKey(), REVOKED, reason,
			HashAlgorithmTags.SHA512).getEncoded();
		Path publicKeys = fileOf(KeyPackets.joined(key.getPGPPublicKeyRing().getEncoded(),
			next.getPGPPublicKeyRing().getEncoded(), revocation));

		assertRevoked(key, revoked, publicKeys);
		for (String signature : signaturesOf(next, NOW.minusSeconds(60)))
		{
			assertEquals("", new KeyOnDisk(directory, next).check(signature, publicKeys).reason());
		}
	}

	/** One that names no key of the file says nothing, and one of a subkey counts for it */
	@Test
	void theRevocationOfASubkeyInABlockOfItsOwn_endsNoCheck() throws Exception
	{
		GpgShapedOpenPgpKey history = certifiedSince();
		OpenPGPKey key = history.key();
		GpgShapedOpenPgpKey anotherOne = certifiedSince();
		KeyOnDisk files = new KeyOnDisk(directory, key);
		String byPrimaryKey = signatureOf(key, key.getPrimaryKey(), NOW.minusSeconds(60));
		String bySubkey = signatureOf(key, subkeyOf(key), NOW.minusSeconds(60));

		Path withAnother = fileWithTheBlock(files,
			anotherOne.revocationOf(subkeyOf(anotherOne.key()).getPGPPublicKey(), REVOKED,
				RevocationReasonTags.KEY_COMPROMISED, HashAlgorithmTags.SHA512));
		assertEquals("", files.check(byPrimaryKey, withAnother).reason());
		assertEquals("", files.check(bySubkey, withAnother).reason());

		Path withItsOwn = fileWithTheBlock(files,
			history.revocationOf(subkeyOf(key).getPGPPublicKey(), REVOKED,
				RevocationReasonTags.KEY_COMPROMISED, HashAlgorithmTags.SHA512));
		assertEquals("", files.check(byPrimaryKey, withItsOwn).reason());
		assertEquals(Revoked.SUBKEY.reason, files.check(bySubkey, withItsOwn).reason());
	}

	/** A key somebody put its own primary key into as a subkey, and a block that holds no key */
	@Test
	void aPrimaryKeyAmongItsOwnSubkeys_endsNoCheck() throws Exception
	{
		GpgShapedOpenPgpKey history = certifiedSince();
		OpenPGPKey key = history.key();
		KeyOnDisk files = new KeyOnDisk(directory, key);
		byte[] primaryKey = key.getPrimaryKey().getPGPPublicKey().getPublicKeyPacket().getEncoded();
		byte[] changed = KeyPackets.publicKeyWith(key, KeyPackets.asSubkey(primaryKey),
			Place.AT_THE_END);
		PGPSignature revocation = history.revocationOf(key.getPrimaryKey().getPGPPublicKey(),
			REVOKED, RevocationReasonTags.KEY_SUPERSEDED, HashAlgorithmTags.SHA512);
		Path publicKeys = Files.write(directory.resolve("public.asc"),
			KeyPackets.joined(PublicKeys.armored(changed), blockOf(revocation)));

		for (String signature : signaturesOf(key, REVOKED.minusSeconds(1)))
		{
			assertEquals("", files.check(signature, publicKeys).reason());
		}
		for (String signature : signaturesOf(key, NOW.minusSeconds(60)))
		{
			assertEquals(Revoked.PRIMARY_KEY.reason, files.check(signature, publicKeys).reason());
		}
	}

	/** The copy a key server hands out, once as it was and once revoked */
	@Test
	void aPublishedFileThatHoldsTheKeyTwice_isReadAsOne() throws Exception
	{
		GpgShapedOpenPgpKey history = certifiedSince();
		OpenPGPKey key = history.key();
		byte[] asItWas = key.getPGPPublicKeyRing().getEncoded();
		byte[] revoked = history.keyRevoked(REVOKED, RevocationReasonTags.KEY_SUPERSEDED).key()
			.getPGPPublicKeyRing().getEncoded();

		assertEquals(
			List.of(new KeyDifference(fingerprintOf(key.getPrimaryKey()), true,
				KeyDifferenceKind.REVOKED_ONLY_THERE, null, REVOKED)),
			PublicKeys.compare(asItWas, KeyPackets.joined(asItWas, revoked)).differences());
	}

	/** The public key, and a block that holds a signature only, as gpg writes a revocation */
	private static Path fileWithTheBlock(final KeyOnDisk files, final PGPSignature signature)
		throws IOException
	{
		Path publicKeys = files.publicKeyFile();
		return Files.write(publicKeys,
			KeyPackets.joined(Files.readAllBytes(publicKeys), blockOf(signature)));
	}

	/** gpg calls the block of a revocation certificate one of a public key */
	private static byte[] blockOf(final PGPSignature signature) throws IOException
	{
		return new String(PublicKeys.armored(signature.getEncoded()), StandardCharsets.US_ASCII)
			.replace("PGP SIGNATURE", "PGP PUBLIC KEY BLOCK").getBytes(StandardCharsets.US_ASCII);
	}

	/** gpg goes back to no earlier binding, and does not know the subkey then */
	@Test
	void aSubkeyWhoseLastBindingHeldForTenDays_doesNotCount() throws Exception
	{
		GpgShapedOpenPgpKey history = certifiedSince();
		OpenPGPKey key = history.key();
		PGPSignatureSubpacketGenerator says = history.saying(KeyFlags.SIGN_DATA, null);
		says.setSignatureExpirationTime(false, Duration.ofDays(10).toSeconds());
		Path publicKeys = fileOf(KeyPackets.publicKeyWith(key,
			history.bindingOfTheSubkey(REVOKED, says).getEncoded(), Place.AT_THE_END));
		KeyOnDisk files = new KeyOnDisk(directory, key);
		String byTheSubkey = signatureOf(key, subkeyOf(key), NOW.minusSeconds(60));

		assertThrows(IOException.class, () -> whatGpgSays(files, publicKeys, byTheSubkey));
		assertEquals("the subkey that signed was not validly bound when the signature was made",
			files.check(byTheSubkey, publicKeys).reason());
		assertEquals("", files.check(byTheSubkey).reason());
		assertEquals("", files
			.check(signatureOf(key, subkeyOf(key), REVOKED.plus(9, ChronoUnit.DAYS)), publicKeys)
			.reason());
		assertEquals("",
			files.check(signatureOf(key, key.getPrimaryKey(), NOW.minusSeconds(60)), publicKeys)
				.reason());
	}

	/** gpg reads a signature over the key wherever it stands, and so is it read here */
	@Test
	void aSignatureOverTheKeyBehindTheSubkey_saysWhenTheKeyExpires() throws Exception
	{
		GpgShapedOpenPgpKey history = certifiedSince();
		OpenPGPKey key = history.key();
		PGPSignature overTheKey = GpgShapedOpenPgpKey.anotherCopyOf(key)
			.signedAlone(REVOKED, SIGNS, PASSED).key().getPrimaryKey().getPGPPublicKey()
			.getSignaturesOfType(PGPSignature.DIRECT_KEY).next();

		assertExpired(key,
			fileOf(KeyPackets.publicKeyWith(key, overTheKey.getEncoded(), Place.AT_THE_END)));
	}

	/** The last word on a user ID, with another maker in its unsigned part */
	@Test
	void aCertificationWhoseUnsignedPartNamesAnotherMaker_saysWhenTheKeyExpires() throws Exception
	{
		GpgShapedOpenPgpKey history = GpgShapedOpenPgpKey.madeAt(MADE).certified(FIRST, MADE, null,
			false);
		OpenPGPKey key = history.key();
		PGPSignature shortened = Collections.max(
			signaturesOverTheFirstUserId(history.certified(FIRST, REVOKED, PASSED, false).key()),
			(one, other) -> one.getCreationTime().compareTo(other.getCreationTime()));

		assertExpired(key, fileOf(KeyPackets.publicKeyWith(key,
			KeyPackets.namingAnotherMaker(shortened), Place.BEHIND_THE_USER_IDS)));
	}

	private static List<PGPSignature> signaturesOverTheFirstUserId(final OpenPGPKey key)
	{
		List<PGPSignature> signatures = new ArrayList<>();
		key.getPrimaryKey().getPGPPublicKey().getSignaturesForID(FIRST)
			.forEachRemaining(signatures::add);
		return signatures;
	}

	/** What the key says of itself counts in a block of its own too, as gpg reads the file */
	@Test
	void theSignatureOverTheKeyInABlockOfItsOwn_namesTheExpiry() throws Exception
	{
		OpenPGPKey key = certifiedSince().key();
		PGPPublicKey later = GpgShapedOpenPgpKey.anotherCopyOf(key)
			.signedAlone(REVOKED, SIGNS, PASSED).key().getPrimaryKey().getPGPPublicKey();
		PGPSignature overTheKey = later.getSignaturesOfType(PGPSignature.DIRECT_KEY).next();

		assertExpired(key, fileWithTheBlock(new KeyOnDisk(directory, key), overTheKey));
	}

	private void assertExpired(final OpenPGPKey key, final Path publicKeys) throws Exception
	{
		KeyOnDisk files = new KeyOnDisk(directory, key);
		for (String signature : signaturesOf(key, NOW.minusSeconds(60)))
		{
			String status = whatGpgSays(files, publicKeys, signature);
			assertTrue(status.contains("[GNUPG:] EXPKEYSIG "), status);
			assertEquals(
				"the signer's primary key had expired on " + PASSED
					+ ", before the signature was made",
				files.check(signature, publicKeys).reason());
		}
	}

	/**
	 * A signature the key made over itself, copied behind an address it never certified: anybody
	 * can do that with the public key of somebody else. gpg does not take the address in
	 */
	@Test
	void anAddressTheKeyNeverCertified_isNotNamed() throws Exception
	{
		OpenPGPKey key = GpgShapedOpenPgpKey.madeAt(MADE).signedAlone(MADE, SIGNS, null)
			.certified(FIRST, MADE, null, false).key();
		PGPPublicKey primaryKey = key.getPrimaryKey().getPGPPublicKey();
		ByteArrayOutputStream address = new ByteArrayOutputStream();
		address.write(new UserIDPacket("Somebody Else <else@example.org>").getEncoded());
		address.write(primaryKey.getSignaturesOfType(PGPSignature.DIRECT_KEY).next().getEncoded());

		OpenPgpSignatureCheck check = new KeyOnDisk(directory, key)
			.check(ThrowawayOpenPgpKeys.sign(key, RELEASE, NOW.minusSeconds(60)), fileOf(
				KeyPackets.publicKeyWith(key, address.toByteArray(), Place.BEHIND_THE_USER_IDS)));

		assertTrue(check.valid(), check.reason());
		assertEquals(List.of(FIRST), check.userIds());
	}

	/** A key put together from several copies can hold its user IDs more than once */
	@Test
	void aKeyThatHoldsItsUserIdsTwice_isReadAsOneThatHoldsThemOnce() throws Exception
	{
		OpenPGPKey key = GpgShapedOpenPgpKey.madeAt(MADE).certified(FIRST, MADE, PASSED, false)
			.certified(SECOND, daysAgo(60), TO_COME, false).key();
		byte[] primaryKey = key.getPrimaryKey().getPGPPublicKey().getEncoded();
		int userIdsBegin = key.getPrimaryKey().getPGPPublicKey().getPublicKeyPacket()
			.getEncoded().length;
		byte[] userIds = Arrays.copyOfRange(primaryKey, userIdsBegin, primaryKey.length);
		Path publicKeys = fileOf(KeyPackets.publicKeyWith(key, userIds, Place.BEHIND_THE_USER_IDS));

		for (String signature : signaturesOf(key, NOW.minusSeconds(60)))
		{
			OpenPgpSignatureCheck check = new KeyOnDisk(directory, key).check(signature,
				publicKeys);

			assertTrue(check.valid(), check.reason());
			assertEquals(List.of(FIRST, SECOND), check.userIds());
		}
	}

	/**
	 * Every signature in a file asks the same key, and a key can hold thousands of broken
	 * signatures of its own: each is checked once, not once for every signature. Checked again each
	 * time this takes the better part of a minute
	 */
	@ParameterizedTest(name = "revocations: {0}")
	@ValueSource(booleans = { true, false })
	void thousandsOfBrokenSignatures_areCheckedOnceForAll(final boolean revocations)
		throws Exception
	{
		GpgShapedOpenPgpKey history = certifiedSince();
		OpenPGPKey key = history.key();
		PGPSignature one = revocations
			? history.revocationOf(key.getPrimaryKey().getPGPPublicKey(), REVOKED,
				RevocationReasonTags.KEY_COMPROMISED, HashAlgorithmTags.SHA512)
			: signaturesOverTheFirstUserId(key).getFirst();
		Path publicKeys = fileOf(
			KeyPackets.publicKeyWith(key, KeyPackets.manyBroken(one.getEncoded(), MANY),
				revocations ? Place.BEHIND_THE_PRIMARY_KEY : Place.BEHIND_THE_USER_IDS));
		String signatures = ThrowawayOpenPgpKeys.signInOneBlock(Collections.nCopies(32, key),
			RELEASE, NOW.minusSeconds(60));

		OpenPgpSignatureCheck check = assertTimeout(Duration.ofSeconds(20),
			() -> new KeyOnDisk(directory, key).check(signatures, publicKeys));

		assertTrue(check.valid(), check.reason());
	}
}
