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
import static io.github.astrapi69.mystic.crypt.openpgp.GpgShapedOpenPgpKey.CERTIFIES;
import static io.github.astrapi69.mystic.crypt.openpgp.GpgShapedOpenPgpKey.NOT_SAID;
import static io.github.astrapi69.mystic.crypt.openpgp.GpgShapedOpenPgpKey.SIGNS;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;
import java.util.stream.Stream;

import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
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
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.mystic.crypt.openpgp.GpgShapedOpenPgpKey;
import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatureCheck;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;

/**
 * A primary key says when it expires and what it is for in the signatures over its user IDs, each
 * for itself, and a user ID that was given up is not certified again. gpg replaces the signature
 * over a user ID when it extends a key; the keys here ({@link GpgShapedOpenPgpKey}) still hold the
 * earlier ones, as a key put together from several copies does. gpg itself says what is right: it
 * lists the expiry, and it verifies a signature of the key and one of its subkey
 */
class PrimaryKeyReadAsGpgReadsItTest
{

	private static final Instant NOW = Instant.now().truncatedTo(ChronoUnit.SECONDS);

	private static final Instant MADE = daysAgo(400);

	/** An expiry the key once had, or has */
	private static final Instant PASSED = daysAgo(30);

	/** An expiry still to come */
	private static final Instant TO_COME = daysAgo(-365);

	private static final Instant SUBKEY_EXPIRES = daysAgo(-100);

	private static final String FIRST = "Release Signer <first@example.org>";

	private static final String SECOND = "Release Signer <second@example.org>";

	@TempDir
	Path directory;

	private static Instant daysAgo(final int days)
	{
		return NOW.minus(days, ChronoUnit.DAYS);
	}

	/** What is certified and revoked on a key that has no user ID yet */
	@FunctionalInterface
	interface History
	{
		GpgShapedOpenPgpKey of(GpgShapedOpenPgpKey key) throws Exception;
	}

	/**
	 * A key as its owner left it
	 *
	 * @param name
	 *            what happened to it
	 * @param history
	 *            the signatures that say so
	 * @param expires
	 *            when gpg says it expires, null for never
	 * @param userIds
	 *            the user IDs that count
	 */
	record State(String name, History history, Instant expires, List<String> userIds) {

		OpenPGPKey key() throws Exception
		{
			return history.of(GpgShapedOpenPgpKey.madeAt(MADE, SUBKEY_EXPIRES)).key();
		}

		boolean expired()
		{
			return expires != null && expires.isBefore(NOW);
		}

		@Override
		public String toString()
		{
			return name;
		}
	}

	static Stream<State> states()
	{
		return Stream.concat(statesOverTheUserIds(), statesOverTheKeyAlone());
	}

	/** Keys that also carry a signature over the key alone, as other programs than gpg make them */
	static Stream<State> statesOverTheKeyAlone()
	{
		return Stream.of(
			new State("the signature over the key names the expiry, the later user ID names none",
				key -> key.signedAlone(MADE, SIGNS, PASSED).certified(FIRST, daysAgo(60), null,
					false),
				PASSED, List.of(FIRST)),
			new State("the signature over the key names the expiry, the later user ID another",
				key -> key.signedAlone(MADE, SIGNS, PASSED).certified(FIRST, daysAgo(60), TO_COME,
					false),
				PASSED, List.of(FIRST)),
			new State("the signature over the key names none, an earlier user ID names it",
				key -> key.certified(FIRST, MADE, PASSED, false).signedAlone(daysAgo(60), SIGNS,
					null),
				PASSED, List.of(FIRST)),
			new State("the signature over the key and the user ID name the same",
				key -> key.signedAlone(MADE, SIGNS, TO_COME).certified(FIRST, MADE, TO_COME, false),
				TO_COME, List.of(FIRST)),
			new State("the signature over the key names a later expiry than the user ID",
				key -> key.certified(FIRST, MADE, PASSED, false).signedAlone(daysAgo(60), SIGNS,
					TO_COME),
				TO_COME, List.of(FIRST)),
			new State(
				"the signature over the key held for twenty days, the user ID names the expiry",
				key -> key.certified(FIRST, MADE, PASSED, false).signedAlone(daysAgo(60),
					holdingFor(20, key.saying(SIGNS, TO_COME))),
				PASSED, List.of(FIRST)),
			new State("the last of two signatures over the key held for twenty days",
				key -> key.signedAlone(MADE, SIGNS, PASSED)
					.signedAlone(daysAgo(60), holdingFor(20, key.saying(SIGNS, null)))
					.certified(FIRST, MADE, null, false),
				PASSED, List.of(FIRST)));
	}

	static Stream<State> statesOverTheUserIds()
	{
		return Stream.of(
			new State("one user ID, extended",
				key -> key.certified(FIRST, MADE, PASSED, false).certified(FIRST, daysAgo(60),
					TO_COME, false),
				TO_COME, List.of(FIRST)),
			new State("two user IDs, extended",
				key -> key.certified(FIRST, MADE, PASSED, false)
					.certified(SECOND, daysAgo(200), PASSED, false)
					.certified(FIRST, daysAgo(60), TO_COME, false)
					.certified(SECOND, daysAgo(60), TO_COME, false),
				TO_COME, List.of(FIRST, SECOND)),
			new State("the first user ID given up, then extended",
				key -> key.certified(FIRST, MADE, PASSED, false)
					.certified(SECOND, daysAgo(200), PASSED, false).revoked(FIRST, daysAgo(100))
					.certified(SECOND, daysAgo(60), TO_COME, false),
				TO_COME, List.of(SECOND)),
			new State("the first user ID given up, then shortened, the second the primary one",
				key -> key.certified(FIRST, MADE, null, false)
					.certified(SECOND, daysAgo(200), null, true).revoked(FIRST, daysAgo(100))
					.certified(SECOND, daysAgo(60), PASSED, true),
				PASSED, List.of(SECOND)),
			new State("the first user ID given up, then shortened, none the primary one",
				key -> key.certified(FIRST, MADE, null, false)
					.certified(SECOND, daysAgo(200), null, false).revoked(FIRST, daysAgo(100))
					.certified(SECOND, daysAgo(60), PASSED, false),
				PASSED, List.of(SECOND)),
			new State("only the later user ID names an expiry",
				key -> key.certified(FIRST, MADE, null, false).certified(SECOND, daysAgo(60),
					PASSED, false),
				PASSED, List.of(FIRST, SECOND)),
			new State("only the earlier user ID names an expiry",
				key -> key.certified(SECOND, daysAgo(60), null, false).certified(FIRST, MADE,
					PASSED, false),
				PASSED, List.of(FIRST, SECOND)),
			new State("only a picture names an expiry",
				key -> key.certified(FIRST, MADE, null, false).withAPicture(daysAgo(60), PASSED),
				PASSED, List.of(FIRST)),
			new State("a picture is certified last",
				key -> key.certified(FIRST, MADE, PASSED, false).withAPicture(daysAgo(60), TO_COME),
				TO_COME, List.of(FIRST)),
			new State("the user ID certified twice in one second",
				key -> key.certified(FIRST, MADE, TO_COME, false).certified(FIRST, MADE, PASSED,
					false),
				PASSED, List.of(FIRST)),
			new State("two user IDs certified in one second",
				key -> key.certified(FIRST, MADE, PASSED, false).certified(SECOND, MADE, TO_COME,
					false),
				PASSED, List.of(FIRST, SECOND)),
			new State("the user ID given up and certified again",
				key -> key.certified(FIRST, MADE, TO_COME, false).revoked(FIRST, daysAgo(100))
					.certified(FIRST, daysAgo(60), PASSED, false),
				PASSED, List.of(FIRST)),
			new State("the last certification of the first user ID held for fifty days", key -> key
				.certified(SECOND, daysAgo(200), PASSED, false)
				.certified(FIRST, daysAgo(100), TO_COME, false).certified(FIRST, daysAgo(60),
					holdingFor(50, key.saying(SIGNS, null))),
				PASSED, List.of(SECOND)),
			new State("the first user ID certified by somebody else only",
				key -> key.certifiedBy(FIRST,
					ThrowawayOpenPgpKeys.rsaWithoutSubkey("Other <other@example.org>",
						daysAgo(500)),
					daysAgo(390)).certified(SECOND, MADE, PASSED, false),
				PASSED, List.of(SECOND)),
			new State("the oldest user ID given up, the first in the key",
				key -> key.certified(FIRST, MADE, TO_COME, false)
					.certified(SECOND, daysAgo(200), TO_COME, false).revoked(FIRST, daysAgo(100)),
				TO_COME, List.of(SECOND)),
			new State("the oldest user ID given up, the second in the key",
				key -> key.certified(SECOND, daysAgo(200), TO_COME, false)
					.certified(FIRST, MADE, TO_COME, false).revoked(FIRST, daysAgo(100)),
				TO_COME, List.of(SECOND)),
			new State("the oldest user ID given up, the second the primary one",
				key -> key.certified(FIRST, MADE, TO_COME, false)
					.certified(SECOND, daysAgo(200), TO_COME, true).revoked(FIRST, daysAgo(100)),
				TO_COME, List.of(SECOND)));
	}

	/** Limits a signature, not the key it is about */
	private static PGPSignatureSubpacketGenerator holdingFor(final int days,
		final PGPSignatureSubpacketGenerator says)
	{
		says.setSignatureExpirationTime(false, ChronoUnit.DAYS.getDuration().toSeconds() * days);
		return says;
	}

	static Stream<State> statesThatHoldNow()
	{
		return states().filter(state -> !state.expired());
	}

	static Stream<State> statesThatExpired()
	{
		return states().filter(State::expired);
	}

	private static String hasExpired(final OpenPGPKey key)
	{
		return "the primary key " + fingerprintOf(key.getPrimaryKey()) + " has expired on "
			+ PASSED;
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("states")
	void whenTheKeyExpires_isWhatGpgLists(final State state) throws Exception
	{
		OpenPGPKey key = state.key();
		byte[] exported = ThrowawayOpenPgpKeys.publicKeyOf(key).getBytes(StandardCharsets.US_ASCII);
		String fingerprint = fingerprintOf(key.getPrimaryKey());
		Path medium = Files.createDirectory(directory.resolve("medium"));
		Files.write(medium.resolve(fingerprint.substring(24) + "-public.asc"), exported);

		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			home.importKeys(exported);

			assertEquals(state.expires(),
				home.listKeys().stream().filter(ThrowawayGnuPgHome.ListedKey::primary)
					.map(ThrowawayGnuPgHome.ListedKey::expires).toList().getFirst(),
				"what gpg lists");
			KeyState read = GnuPgHome.read(home.directory()).getFirst().keys().getFirst();
			assertEquals(state.expires(), read.expires(), "in the home");
			assertEquals("SC", read.usage());
		}
		assertEquals(state.expires(), OfflineMedium.read(medium).keys().getFirst().expires(),
			"on the medium");
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("statesOverTheUserIds")
	void aCopyThatExpiresAtAnotherTime_isReportedWithTheExpiryOfTheKey(final State state)
		throws Exception
	{
		assertTheExpiryDiffers(state,
			copy -> copy.certified(SECOND, daysAgo(1), daysAgo(-10), false));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("statesOverTheKeyAlone")
	void aCopyWhoseSignatureOverTheKeyNamesAnotherExpiry_isReportedWithTheExpiryOfTheKey(
		final State state) throws Exception
	{
		assertTheExpiryDiffers(state, copy -> copy.signedAlone(daysAgo(1), SIGNS, daysAgo(-10)));
	}

	/** Compares a key with a copy of it that says it expires in ten days */
	private static void assertTheExpiryDiffers(final State state, final History change)
		throws Exception
	{
		OpenPGPKey key = state.key();
		OpenPGPKey copy = change.of(state.history().of(GpgShapedOpenPgpKey.anotherCopyOf(key)))
			.key();

		PublicKeyComparison comparison = PublicKeys.compare(key.toCertificate().getEncoded(),
			copy.toCertificate().getEncoded());

		assertEquals(
			List.of(new KeyDifference(fingerprintOf(key.getPrimaryKey()), true,
				KeyDifferenceKind.ANOTHER_EXPIRY, state.expires(), daysAgo(-10))),
			comparison.differences());
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("states")
	void aSignature_isValidWhereGpgCallsTheKeyGood(final State state) throws Exception
	{
		OpenPGPKey key = state.key();
		KeyOnDisk files = new KeyOnDisk(directory, key);
		String verdict = state.expired() ? "EXPKEYSIG" : "GOODSIG";

		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			home.importKeys(Files.readAllBytes(files.publicKeyFile()));
			for (String signature : signaturesOf(key, NOW.minusSeconds(60)))
			{
				String status = home.verify(files.release(), files.signatureFile(signature));
				assertTrue(status.contains("[GNUPG:] " + verdict + " "), status);

				OpenPgpSignatureCheck check = files.check(signature);

				assertEquals(!state.expired(), check.valid(), check.reason());
				assertEquals(state.expired()
					? "the signer's primary key had expired on " + PASSED
						+ ", before the signature was made"
					: "", check.reason());
				if (check.valid())
				{
					assertEquals(state.userIds(), check.userIds());
				}
			}
		}
	}

	/** In the second a key expires it still counts, for gpg too */
	@ParameterizedTest(name = "{0}")
	@MethodSource("statesThatExpired")
	void aSignatureMadeBeforeTheKeyExpired_isValid(final State state) throws Exception
	{
		OpenPGPKey key = state.key();

		for (String signature : signaturesOf(key, PASSED))
		{
			OpenPgpSignatureCheck check = new KeyOnDisk(directory, key).check(signature);

			assertTrue(check.valid(), check.reason());
		}
		for (String signature : signaturesOf(key, PASSED.plusSeconds(1)))
		{
			assertEquals(
				"the signer's primary key had expired on " + PASSED
					+ ", before the signature was made",
				new KeyOnDisk(directory, key).check(signature).reason());
		}
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("statesThatHoldNow")
	void aKeyThatHolds_signs_andGetsASubkey_andExtendsOne(final State state) throws Exception
	{
		OpenPGPKey key = state.key();
		KeyOnDisk files = new KeyOnDisk(directory, key);

		for (OpenPGPComponentKey signer : List.of(key.getPrimaryKey(), subkeyOf(key)))
		{
			Path signature = directory.resolve(fingerprintOf(signer) + ".asc");
			files.sign(signer, signature);

			OpenPgpSignatureCheck check = files.check(Files.readString(signature));
			assertTrue(check.valid(), check.reason());
			assertEquals(fingerprintOf(signer), check.signingKeyFingerprint());
		}
		Path subkey = directory.resolve("subkey.asc");
		files.addSubkey(subkey);
		assertTrue(Files.isRegularFile(subkey));
		Path extended = directory.resolve("extended.asc");
		files.extendTheSubkey(extended);
		assertTrue(Files.isRegularFile(extended));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("statesThatExpired")
	void aKeyThatExpired_neitherSigns_norGetsASubkey_norExtendsOne(final State state)
		throws Exception
	{
		OpenPGPKey key = state.key();
		KeyOnDisk files = new KeyOnDisk(directory, key);
		Path written = directory.resolve("written.asc");

		for (OpenPGPComponentKey signer : List.of(key.getPrimaryKey(), subkeyOf(key)))
		{
			assertRefused(hasExpired(key), () -> files.sign(signer, written));
		}
		assertRefused(hasExpired(key), () -> files.addSubkey(written));
		assertRefused(hasExpired(key), () -> files.extendTheSubkey(written));
		assertTrue(Files.notExists(written));
	}

	private static void assertRefused(final String reason, final Executable use)
	{
		assertEquals(reason, assertThrows(InvalidKeyException.class, use).getMessage());
	}

	/**
	 * gpg still takes the signature of such a key for good. Here it is refused, and nobody can use
	 * the key by mistake: with no user ID that counts nothing says what it is for or when it
	 * expires
	 */
	@Test
	void aKeyAllOfWhoseUserIdsWereGivenUp_doesNotCount() throws Exception
	{
		OpenPGPKey key = GpgShapedOpenPgpKey.madeAt(MADE).certified(FIRST, MADE, TO_COME, false)
			.certified(SECOND, daysAgo(200), TO_COME, false).revoked(FIRST, daysAgo(100))
			.revoked(SECOND, daysAgo(100)).key();

		for (String signature : signaturesOf(key, NOW.minusSeconds(60)))
		{
			assertEquals(
				"the signer's primary key was not validly bound when the signature was made",
				new KeyOnDisk(directory, key).check(signature).reason());
		}
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			KeyOnDisk files = new KeyOnDisk(directory, key);
			home.importKeys(Files.readAllBytes(files.publicKeyFile()));
			String status = home.verify(files.release(), directory.resolve("release.bin.asc"));
			assertTrue(status.contains("[GNUPG:] GOODSIG "), status);
			KeyState read = GnuPgHome.read(home.directory()).getFirst().keys().getFirst();
			assertNull(read.expires());
			assertEquals("", read.usage());
		}
	}

	/**
	 * What a signature that was made while an address still counted says of it once it was given
	 * up: a reason that is about the time since leaves it, none takes it away for all time (RFC
	 * 9580, 5.2.3.31)
	 */
	@ParameterizedTest(name = "reason {0}, signed {1} days ago")
	@CsvSource({ "32, 20, true", "32, 5, false", "0, 20, false", "0, 5, false" })
	void anAddressGivenUp_isNamedForWhatWasSignedBefore_unlessNoReasonWasGiven(final byte reason,
		final int signedDaysAgo, final boolean named) throws Exception
	{
		OpenPGPKey key = GpgShapedOpenPgpKey.madeAt(MADE).certified(FIRST, MADE, null, false)
			.certified(SECOND, MADE, null, false).revoked(FIRST, daysAgo(10), reason).key();

		for (String signature : signaturesOf(key, daysAgo(signedDaysAgo)))
		{
			OpenPgpSignatureCheck check = new KeyOnDisk(directory, key).check(signature);

			assertTrue(check.valid(), check.reason());
			assertEquals(named ? List.of(FIRST, SECOND) : List.of(SECOND), check.userIds());
		}
	}

	/** A key of version 6 has to have signed itself, not only its user IDs (RFC 9580, 5.2.3.10) */
	@Test
	void aKeyOfVersion6_countsOnlyWithTheSignatureOverItself() throws Exception
	{
		OpenPGPKey key = new BcOpenPGPApi().generateKey(PublicKeyPacket.VERSION_6, Date.from(MADE))
			.ed25519x25519Key(FIRST).build();
		String signature = ThrowawayOpenPgpKeys.sign(key, RELEASE, NOW.minusSeconds(60));
		PGPPublicKey primaryKey = key.getPrimaryKey().getPGPPublicKey();
		PGPPublicKey withoutIt = PGPPublicKey.removeCertification(primaryKey,
			primaryKey.getSignaturesOfType(PGPSignature.DIRECT_KEY).next());
		Path keys = Files.write(directory.resolve("without.gpg"),
			PGPPublicKeyRing.insertPublicKey(key.getPGPPublicKeyRing(), withoutIt).getEncoded());

		KeyOnDisk files = new KeyOnDisk(directory, key);

		OpenPgpSignatureCheck check = files.check(signature, keys);

		assertEquals("", files.check(signature).reason());
		assertEquals("the signer's primary key was not validly bound when the signature was made",
			check.reason());
	}

	/**
	 * A key whose uses were changed
	 *
	 * @param name
	 *            what happened to it
	 * @param history
	 *            the signatures that say so
	 * @param signs
	 *            whether the primary key signs since
	 */
	record ChangedUse(String name, History history, boolean signs) {

		@Override
		public String toString()
		{
			return name;
		}
	}

	static Stream<ChangedUse> changedUses()
	{
		return Stream.of(
			new ChangedUse("it only certifies since",
				key -> key.certified(FIRST, MADE, null, false)
					.certified(SECOND, daysAgo(200), null, true).revoked(FIRST, daysAgo(100))
					.certified(SECOND, daysAgo(60), key.saying(CERTIFIES, null)),
				false),
			new ChangedUse("the user ID added last says that it signs",
				key -> key.certified(FIRST, MADE, key.saying(CERTIFIES, null)).certified(SECOND,
					daysAgo(60), null, false),
				true),
			new ChangedUse("it signs since",
				key -> key.certified(FIRST, MADE, key.saying(CERTIFIES, null))
					.certified(SECOND, daysAgo(200), key.saying(CERTIFIES, null))
					.revoked(FIRST, daysAgo(100)).certified(SECOND, daysAgo(60), null, true),
				true),
			new ChangedUse("the user ID added last does not say what it is for",
				key -> key.certified(FIRST, MADE, null, false).certified(SECOND, daysAgo(60),
					key.saying(NOT_SAID, null)),
				true),
			new ChangedUse("the signature over the key says that it only certifies",
				key -> key.signedAlone(MADE, CERTIFIES, null).certified(FIRST, daysAgo(60), null,
					false),
				false),
			new ChangedUse("the signature over the key says that it signs",
				key -> key.signedAlone(MADE, SIGNS, null).certified(FIRST, daysAgo(60),
					key.saying(CERTIFIES, null)),
				true));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("changedUses")
	void whatTheKeyIsFor_isReadAsGpgReadsIt(final ChangedUse change) throws Exception
	{
		OpenPGPKey key = change.history().of(GpgShapedOpenPgpKey.madeAt(MADE)).key();
		String signature = ThrowawayOpenPgpKeys.signWithPrimaryKey(key, RELEASE,
			NOW.minusSeconds(60));
		KeyOnDisk files = new KeyOnDisk(directory, key);

		OpenPgpSignatureCheck check = files.check(signature);

		assertEquals(change.signs() ? "" : "the key that signed is not marked for signing",
			check.reason());
		assertEquals(change.signs(), check.valid());
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			home.importKeys(Files.readAllBytes(files.publicKeyFile()));
			if (change.signs())
			{
				assertDoesNotThrow(
					() -> home.verify(files.release(), files.signatureFile(signature)));
			}
			else
			{
				assertThrows(IOException.class,
					() -> home.verify(files.release(), files.signatureFile(signature)));
			}
			assertEquals(change.signs() ? "SC" : "C",
				GnuPgHome.read(home.directory()).getFirst().keys().getFirst().usage());
		}
	}

	/** Four kinds of certification say how well the owner was checked, and none of them more */
	@ParameterizedTest(name = "type {0}")
	@ValueSource(ints = { PGPSignature.DEFAULT_CERTIFICATION, PGPSignature.NO_CERTIFICATION,
			PGPSignature.CASUAL_CERTIFICATION, PGPSignature.POSITIVE_CERTIFICATION })
	void aCertificationOfAnyKind_counts(final int type) throws Exception
	{
		GpgShapedOpenPgpKey history = GpgShapedOpenPgpKey.madeAt(MADE);
		OpenPGPKey key = history.certifiedAs(type, FIRST, MADE, history.saying(SIGNS, TO_COME))
			.key();
		KeyOnDisk files = new KeyOnDisk(directory, key);

		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			home.importKeys(Files.readAllBytes(files.publicKeyFile()));
			for (String signature : signaturesOf(key, NOW.minusSeconds(60)))
			{
				String status = home.verify(files.release(), files.signatureFile(signature));
				assertTrue(status.contains("[GNUPG:] GOODSIG "), status);

				OpenPgpSignatureCheck check = files.check(signature);

				assertEquals("", check.reason());
				assertEquals(List.of(FIRST), check.userIds());
			}
			assertEquals(TO_COME,
				GnuPgHome.read(home.directory()).getFirst().keys().getFirst().expires());
		}
	}

	/** A key whose addresses were all given up, and a picture still says that it is one */
	@Test
	void aKeyWithNothingButAPicture_counts_andNamesNobody() throws Exception
	{
		OpenPGPKey key = GpgShapedOpenPgpKey.madeAt(MADE).certified(FIRST, MADE, null, false)
			.withAPicture(daysAgo(200), TO_COME).revoked(FIRST, daysAgo(100)).key();
		KeyOnDisk files = new KeyOnDisk(directory, key);

		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			home.importKeys(Files.readAllBytes(files.publicKeyFile()));
			for (String signature : signaturesOf(key, NOW.minusSeconds(60)))
			{
				String status = home.verify(files.release(), files.signatureFile(signature));
				assertTrue(status.contains("[GNUPG:] GOODSIG "), status);

				OpenPgpSignatureCheck check = files.check(signature);

				assertEquals("", check.reason());
				assertEquals(List.of(), check.userIds());
			}
		}
	}

	/** gpg takes such a key for everything its algorithm can do. Here it has to be said */
	@Test
	void aKeyThatDoesNotSayWhatItIsFor_isNotForSigning() throws Exception
	{
		GpgShapedOpenPgpKey history = GpgShapedOpenPgpKey.madeAt(MADE);
		OpenPGPKey key = history.certified(FIRST, MADE, history.saying(NOT_SAID, null)).key();

		assertEquals("the key that signed is not marked for signing",
			new KeyOnDisk(directory, key)
				.check(ThrowawayOpenPgpKeys.signWithPrimaryKey(key, RELEASE, NOW.minusSeconds(60)))
				.reason());
	}
}
