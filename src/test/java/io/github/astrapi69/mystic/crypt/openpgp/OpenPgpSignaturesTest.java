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
package io.github.astrapi69.mystic.crypt.openpgp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.Stream;

import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * {@link OpenPgpSignatures#verifyDetached} against keys and signatures made for the run: what a
 * valid signature answers, and each way a signature is not valid. The exception is kept for a check
 * that could not be made.
 */
class OpenPgpSignaturesTest
{

	private static final Instant NOW = Instant.now().truncatedTo(ChronoUnit.SECONDS);

	private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

	private static final Instant KEY_MADE = NOW.minus(30, ChronoUnit.DAYS);

	private static final Instant SIGNED = NOW.minus(1, ChronoUnit.DAYS);

	/** When the revoked keys of the tests were revoked: after {@link #SIGNED}, before now */
	private static final Instant REVOKED = NOW.minus(1, ChronoUnit.HOURS);

	private static final String ALICE = "Alice <alice@example.org>";

	private static final String BOB = "Bob <bob@example.org>";

	private static final byte[] RELEASE = "the bytes of a release\nin two lines\n"
		.getBytes(StandardCharsets.UTF_8);

	private static OpenPGPKey alice;

	private static OpenPGPKey bob;

	@TempDir
	Path directory;

	@BeforeAll
	static void makeTheKeys() throws Exception
	{
		alice = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(ALICE, KEY_MADE);
		bob = ThrowawayOpenPgpKeys.rsaWithoutSubkey(BOB, KEY_MADE);
	}

	private Path file(final String name, final byte[] content) throws IOException
	{
		return Files.write(directory.resolve(name), content);
	}

	private Path file(final String name, final String content) throws IOException
	{
		return Files.writeString(directory.resolve(name), content);
	}

	private OpenPgpSignatureCheck verify(final byte[] signed, final String signature,
		final String keys) throws IOException
	{
		return OpenPgpSignatures.verifyDetached(file("release.bin", signed),
			file("release.bin.asc", signature), file("keys.asc", keys), CLOCK);
	}

	@Test
	void aSignatureByASigningSubkey_isValid_andNamesThePrimaryKeyAndTheSubkey() throws Exception
	{
		OpenPgpSignatureCheck check = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED),
			ThrowawayOpenPgpKeys.publicKeyOf(alice));

		assertTrue(check.valid(), check.reason());
		assertEquals("", check.reason());
		assertEquals(ThrowawayOpenPgpKeys.fingerprintOf(alice), check.primaryKeyFingerprint());
		assertTrue(check.signedBySubkey(), "the signing subkey signed, not the primary key");
		assertTrue(
			check.signingKeyFingerprint().endsWith(ThrowawayOpenPgpKeys.signingKeyIdOf(alice)),
			"the fingerprint of a version 4 key ends with its key ID");
		assertEquals(List.of(ALICE), check.userIds());
		assertEquals(SIGNED, check.created());
		assertEquals(OpenPgpSignatureKind.BINARY, check.kind());
	}

	@Test
	void aSignatureByAnRsaPrimaryKey_isValid_andNamesNoSubkey() throws Exception
	{
		OpenPgpSignatureCheck check = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(bob, RELEASE, SIGNED), ThrowawayOpenPgpKeys.publicKeyOf(bob));

		assertTrue(check.valid(), check.reason());
		assertEquals(ThrowawayOpenPgpKeys.fingerprintOf(bob), check.primaryKeyFingerprint());
		assertEquals(check.primaryKeyFingerprint(), check.signingKeyFingerprint());
		assertFalse(check.signedBySubkey());
		assertEquals(List.of(BOB), check.userIds());
	}

	@Test
	void theSystemClockJudgesWhenNoClockIsGiven() throws Exception
	{
		OpenPgpSignatureCheck check = OpenPgpSignatures.verifyDetached(file("release.bin", RELEASE),
			file("release.bin.asc", ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED)),
			file("keys.asc", ThrowawayOpenPgpKeys.publicKeyOf(alice)));

		assertTrue(check.valid(), check.reason());
	}

	@Test
	void aTextSignature_isValidOverTheFileItWasMadeOver() throws Exception
	{
		String signature = ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED,
			PGPSignature.CANONICAL_TEXT_DOCUMENT, HashAlgorithmTags.SHA256, 0);

		OpenPgpSignatureCheck check = verify(RELEASE, signature,
			ThrowawayOpenPgpKeys.publicKeyOf(alice));

		assertTrue(check.valid(), check.reason());
		assertEquals(OpenPgpSignatureKind.TEXT, check.kind(),
			"the answer says that this valid signature does not cover line endings");
	}

	@Test
	void aBinarySignatureAndABinaryKey_areReadAsTheArmoredOnesAre() throws Exception
	{
		Path release = file("release.bin", RELEASE);
		Path signature = file("release.bin.sig",
			ThrowawayOpenPgpKeys.withoutArmor(ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED)));
		Path key = file("alice.gpg",
			ThrowawayOpenPgpKeys.withoutArmor(ThrowawayOpenPgpKeys.publicKeyOf(alice)));

		OpenPgpSignatureCheck check = OpenPgpSignatures.verifyDetached(release, signature, key,
			CLOCK);

		assertTrue(check.valid(), check.reason());
		assertEquals(ThrowawayOpenPgpKeys.fingerprintOf(alice), check.primaryKeyFingerprint());
	}

	@Test
	void aSignatureFileOfExactlyTheLargestSize_isRead_andOneByteMoreIsNot() throws Exception
	{
		Path release = file("release.bin", RELEASE);
		Path key = file("keys.asc", ThrowawayOpenPgpKeys.publicKeyOf(alice));
		byte[] signature = ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED)
			.getBytes(StandardCharsets.US_ASCII);
		byte[] largest = new byte[1024 * 1024];
		Arrays.fill(largest, (byte)'\n');
		System.arraycopy(signature, 0, largest, 0, signature.length);
		byte[] oneMore = Arrays.copyOf(largest, largest.length + 1);

		OpenPgpSignatureCheck check = OpenPgpSignatures.verifyDetached(release,
			file("largest.asc", largest), key, CLOCK);
		IOException tooLarge = assertThrows(IOException.class, () -> OpenPgpSignatures
			.verifyDetached(release, file("one-more.asc", oneMore), key, CLOCK));

		assertTrue(check.valid(), check.reason());
		assertTrue(tooLarge.getMessage().contains("has 1048577 bytes, more than"),
			tooLarge.getMessage());
	}

	@Test
	void aKeysFileWithSeveralKeysAndTextBetweenThem_findsTheSigner() throws Exception
	{
		String keys = "This file holds the keys the releases of the project are signed with.\n\n"
			+ "pub   rsa3072 2026-01-01 [SC]\nuid   " + BOB + "\n\n"
			+ ThrowawayOpenPgpKeys.publicKeyOf(bob) + "\npub   ed25519 2026-01-01 [C]\nuid   "
			+ ALICE + "\n\n" + ThrowawayOpenPgpKeys.publicKeyOf(alice) + "\nthe end of the file\n";

		OpenPgpSignatureCheck check = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED), keys);

		assertTrue(check.valid(), check.reason());
		assertEquals(ThrowawayOpenPgpKeys.fingerprintOf(alice), check.primaryKeyFingerprint());
	}

	@Test
	void aFileThatWasChanged_isNotValid_andStillNamesTheKeyOfTheSignature() throws Exception
	{
		byte[] changed = "the bytes of a release\nin two lines, one of them changed\n"
			.getBytes(StandardCharsets.UTF_8);

		OpenPgpSignatureCheck check = verify(changed,
			ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED),
			ThrowawayOpenPgpKeys.publicKeyOf(alice));

		assertFalse(check.valid());
		assertTrue(check.reason().contains("does not match the file"), check.reason());
		assertEquals(ThrowawayOpenPgpKeys.fingerprintOf(alice), check.primaryKeyFingerprint());
	}

	@Test
	void aSignatureByAKeyThatIsNotGiven_isNotValid_andNamesItsKeyId() throws Exception
	{
		OpenPgpSignatureCheck check = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED),
			ThrowawayOpenPgpKeys.publicKeyOf(bob));

		assertFalse(check.valid());
		assertEquals("it was made by a key that is none of the given ones, key ID "
			+ ThrowawayOpenPgpKeys.signingKeyIdOf(alice), check.reason());
		assertEquals("", check.primaryKeyFingerprint());
		assertEquals("", check.signingKeyFingerprint());
		assertEquals(List.of(), check.userIds());
		assertFalse(check.signedBySubkey(), "no given key signed, so no subkey of one did");
		assertEquals(OpenPgpSignatureKind.BINARY, check.kind(),
			"the kind is read from the signature, whoever made it");
	}

	@Test
	void aSignatureThatDoesNotNameItsKey_isNotValid() throws Exception
	{
		OpenPgpSignatureCheck check = verify(RELEASE,
			ThrowawayOpenPgpKeys.signWithoutNamingTheKey(alice, RELEASE, SIGNED),
			ThrowawayOpenPgpKeys.publicKeyOf(alice));

		assertFalse(check.valid());
		assertEquals("the signature does not name the key that made it", check.reason());
		assertEquals("", check.primaryKeyFingerprint());
	}

	@Test
	void aKeyFileWithABlockThatCannotBeRead_servesItsOtherKeys_andSaysSoWhenTheSignerIsMissing()
		throws Exception
	{
		String keys = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nbm90IGEga2V5\n=AAAA\n"
			+ "-----END PGP PUBLIC KEY BLOCK-----\n\n" + ThrowawayOpenPgpKeys.publicKeyOf(bob);

		OpenPgpSignatureCheck ofBob = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(bob, RELEASE, SIGNED), keys);
		OpenPgpSignatureCheck ofAlice = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED), keys);

		assertTrue(ofBob.valid(), ofBob.reason());
		assertFalse(ofAlice.valid());
		assertTrue(
			ofAlice.reason()
				.endsWith("; 1 of the public key blocks in the key file could not be read"),
			ofAlice.reason());
	}

	@Test
	void aKeyThatExpired_countsForWhatItSignedBefore_andNotForWhatItSignedAfter() throws Exception
	{
		// Bouncy Castle lets the key expire five years after it was made: one year ago
		OpenPGPKey expired = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(ALICE,
			NOW.minus(6 * 365, ChronoUnit.DAYS));
		String keys = ThrowawayOpenPgpKeys.publicKeyOf(expired);

		OpenPgpSignatureCheck before = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(expired, RELEASE, NOW.minus(2 * 365, ChronoUnit.DAYS)), keys);
		OpenPgpSignatureCheck after = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(expired, RELEASE, SIGNED), keys);

		assertTrue(before.valid(), before.reason());
		assertFalse(after.valid());
		assertTrue(after.reason().startsWith("the signer's primary key had expired on "),
			after.reason());
		assertTrue(after.reason().endsWith(", before the signature was made"), after.reason());
		assertEquals(ThrowawayOpenPgpKeys.fingerprintOf(expired), after.primaryKeyFingerprint());
	}

	@Test
	void aKeyThatExpired_isCalledExpired_alsoWhenItsFirstUserIdWasRevoked() throws Exception
	{
		// Bouncy Castle lets the key expire five years after it was made: one year ago
		OpenPGPKey expired = ThrowawayOpenPgpKeys.ed25519WithARevokedFirstUserId(ALICE,
			NOW.minus(6 * 365, ChronoUnit.DAYS), NOW.minus(3 * 365, ChronoUnit.DAYS));
		String keys = ThrowawayOpenPgpKeys.publicKeyOf(expired);

		OpenPgpSignatureCheck before = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(expired, RELEASE, NOW.minus(2 * 365, ChronoUnit.DAYS)), keys);
		OpenPgpSignatureCheck after = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(expired, RELEASE, SIGNED), keys);

		assertTrue(before.valid(), before.reason());
		assertFalse(after.valid());
		assertTrue(after.reason().startsWith("the signer's primary key had expired on "),
			after.reason());
	}

	/** How a test revokes the key it was given */
	@FunctionalInterface
	interface Revocation
	{
		OpenPGPKey of(OpenPGPKey key) throws Exception;
	}

	/**
	 * The revocations that count for every signature of the key, whatever time the signature
	 * states: RFC 9580, section 5.2.3.31, "If a key has been revoked because of a compromise, all
	 * signatures created by that key are suspect". A revocation that states no reason is read the
	 * same way, since nothing says the key was merely given up
	 */
	static Stream<Arguments> revocationsThatCountForEverySignature()
	{
		return Stream.of(
			Arguments.of("the key material has been compromised (code 2)",
				(Revocation)key -> ThrowawayOpenPgpKeys.revoked(key,
					RevocationReasonTags.KEY_COMPROMISED, REVOKED)),
			Arguments.of("no reason specified (code 0)",
				(Revocation)key -> ThrowawayOpenPgpKeys.revoked(key, RevocationReasonTags.NO_REASON,
					REVOKED)),
			Arguments.of("no reason for revocation in the signature at all",
				(Revocation)key -> ThrowawayOpenPgpKeys.revokedWithoutAReason(key, REVOKED)));
	}

	/**
	 * The revocations that count only from the time they were made: RFC 9580, section 5.2.3.31, "if
	 * it was merely superseded or retired, old signatures are still valid"
	 */
	static Stream<Arguments> revocationsThatCountFromTheirTimeOn()
	{
		return Stream.of(
			Arguments.of("the key is superseded (code 1)",
				(Revocation)key -> ThrowawayOpenPgpKeys.revoked(key,
					RevocationReasonTags.KEY_SUPERSEDED, REVOKED)),
			Arguments.of("the key is retired and no longer used (code 3)",
				(Revocation)key -> ThrowawayOpenPgpKeys.revoked(key,
					RevocationReasonTags.KEY_RETIRED, REVOKED)));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("revocationsThatCountForEverySignature")
	void aKeyRevokedForThisReason_countsForNoSignature_notEvenOneDatedBefore(final String reason,
		final Revocation revocation) throws Exception
	{
		OpenPGPKey revoked = revocation
			.of(ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(ALICE, KEY_MADE));
		String keys = ThrowawayOpenPgpKeys.publicKeyOf(revoked);

		OpenPgpSignatureCheck datedBefore = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(revoked, RELEASE, SIGNED), keys);
		OpenPgpSignatureCheck datedAfter = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(revoked, RELEASE, REVOKED.plus(1, ChronoUnit.MINUTES)), keys);

		assertFalse(datedBefore.valid(), reason);
		assertEquals("the signer's primary key is revoked", datedBefore.reason());
		assertFalse(datedAfter.valid(), reason);
		assertEquals("the signer's primary key is revoked", datedAfter.reason());
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("revocationsThatCountFromTheirTimeOn")
	void aKeyRevokedForThisReason_countsForWhatItSignedBefore_andNotForWhatItSignedAfter(
		final String reason, final Revocation revocation) throws Exception
	{
		OpenPGPKey revoked = revocation
			.of(ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(ALICE, KEY_MADE));
		String keys = ThrowawayOpenPgpKeys.publicKeyOf(revoked);

		OpenPgpSignatureCheck datedBefore = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(revoked, RELEASE, SIGNED), keys);
		OpenPgpSignatureCheck datedAfter = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(revoked, RELEASE, REVOKED.plus(1, ChronoUnit.MINUTES)), keys);

		assertTrue(datedBefore.valid(), reason + ": " + datedBefore.reason());
		assertFalse(datedAfter.valid(), reason);
		assertEquals("the signer's primary key is revoked", datedAfter.reason());
	}

	@Test
	void aKeyFileWithTwoCopiesOfAKey_countsTheRevocationOnlyOneOfThemCarries() throws Exception
	{
		OpenPGPKey key = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(ALICE, KEY_MADE);
		String asItWas = ThrowawayOpenPgpKeys.publicKeyOf(key);
		String revoked = ThrowawayOpenPgpKeys.publicKeyOf(ThrowawayOpenPgpKeys.revoked(key,
			RevocationReasonTags.KEY_COMPROMISED, NOW.minus(1, ChronoUnit.HOURS)));
		String signature = ThrowawayOpenPgpKeys.sign(key, RELEASE, SIGNED);

		OpenPgpSignatureCheck revokedCopyLast = verify(RELEASE, signature,
			asItWas + "\nthe same key, exported again after it was revoked\n\n" + revoked);
		OpenPgpSignatureCheck revokedCopyFirst = verify(RELEASE, signature,
			revoked + "\n" + asItWas);

		assertFalse(revokedCopyLast.valid());
		assertEquals("the signer's primary key is revoked", revokedCopyLast.reason());
		assertFalse(revokedCopyFirst.valid());
		assertEquals("the signer's primary key is revoked", revokedCopyFirst.reason());
	}

	@Test
	void aRevocationCertificateBesideTheKey_revokesTheKeyItWasMadeFor_andNoOther() throws Exception
	{
		OpenPGPKey key = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(ALICE, KEY_MADE);
		String certificate = ThrowawayOpenPgpKeys.revocationCertificateOf(ThrowawayOpenPgpKeys
			.revoked(key, RevocationReasonTags.KEY_COMPROMISED, NOW.minus(1, ChronoUnit.HOURS)));

		OpenPgpSignatureCheck ofTheRevokedKey = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(key, RELEASE, SIGNED),
			ThrowawayOpenPgpKeys.publicKeyOf(key) + "\n" + certificate);
		OpenPgpSignatureCheck ofAnotherKey = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(bob, RELEASE, SIGNED),
			ThrowawayOpenPgpKeys.publicKeyOf(bob) + "\n" + certificate);

		assertFalse(ofTheRevokedKey.valid());
		assertEquals("the signer's primary key is revoked", ofTheRevokedKey.reason());
		assertTrue(ofAnotherKey.valid(), ofAnotherKey.reason());
	}

	@Test
	void aSubkeyRevokedAsCompromised_countsForNoSignature_thoughThePrimaryKeyStands()
		throws Exception
	{
		OpenPGPKey key = ThrowawayOpenPgpKeys.withRevokedSigningSubkey(
			ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(ALICE, KEY_MADE),
			RevocationReasonTags.KEY_COMPROMISED, NOW.minus(1, ChronoUnit.HOURS));

		OpenPgpSignatureCheck check = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(key, RELEASE, SIGNED), ThrowawayOpenPgpKeys.publicKeyOf(key));

		assertFalse(check.valid());
		assertEquals("the subkey that signed is revoked", check.reason());
		assertTrue(check.signedBySubkey());
	}

	@Test
	void aSubkeyThatExpired_countsForWhatItSignedBefore_andNotForWhatItSignedAfter()
		throws Exception
	{
		long tenDays = 10L * 24 * 60 * 60;
		OpenPGPKey key = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(ALICE, KEY_MADE, KEY_MADE,
			tenDays);
		String keys = ThrowawayOpenPgpKeys.publicKeyOf(key);

		OpenPgpSignatureCheck before = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(key, RELEASE, KEY_MADE.plus(1, ChronoUnit.DAYS)), keys);
		OpenPgpSignatureCheck after = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(key, RELEASE, SIGNED), keys);

		assertTrue(before.valid(), before.reason());
		assertFalse(after.valid());
		assertEquals("the subkey that signed had expired on " + KEY_MADE.plus(10, ChronoUnit.DAYS)
			+ ", before the signature was made", after.reason());
	}

	@Test
	void aSubkeyBoundOnlyAfterTheSignatureWasMade_didNotCountThen() throws Exception
	{
		OpenPGPKey key = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(ALICE, KEY_MADE,
			NOW.minus(1, ChronoUnit.HOURS), 0);

		OpenPgpSignatureCheck check = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(key, RELEASE, SIGNED), ThrowawayOpenPgpKeys.publicKeyOf(key));

		assertFalse(check.valid());
		assertEquals("the subkey that signed was not validly bound when the signature was made",
			check.reason());
	}

	@Test
	void aSignatureByAKeyThatIsNotMarkedForSigning_isNotValid() throws Exception
	{
		OpenPgpSignatureCheck check = verify(RELEASE,
			ThrowawayOpenPgpKeys.signWithPrimaryKey(alice, RELEASE, SIGNED),
			ThrowawayOpenPgpKeys.publicKeyOf(alice));

		assertFalse(check.valid());
		assertEquals("the key that signed is not marked for signing", check.reason());
		assertEquals(check.primaryKeyFingerprint(), check.signingKeyFingerprint());
	}

	@Test
	void aSignatureWithADigestThePolicyRefuses_isNotValid() throws Exception
	{
		String sha1 = ThrowawayOpenPgpKeys.sign(bob, RELEASE, SIGNED, PGPSignature.BINARY_DOCUMENT,
			HashAlgorithmTags.SHA1, 0);

		OpenPgpSignatureCheck check = verify(RELEASE, sha1, ThrowawayOpenPgpKeys.publicKeyOf(bob));

		assertFalse(check.valid());
		assertTrue(check.reason().contains("refused"), check.reason());
		assertTrue(check.reason().contains("hash algorithm"), check.reason());
	}

	@Test
	void aSignatureThatClaimsAnotherAlgorithmThanItsKeyHas_isNotValid() throws Exception
	{
		OpenPgpSignatureCheck check = verify(RELEASE,
			ThrowawayOpenPgpKeys.signClaimingToBeRsa(alice, RELEASE, SIGNED),
			ThrowawayOpenPgpKeys.publicKeyOf(alice));

		assertFalse(check.valid());
		assertTrue(check.reason().startsWith("it cannot be checked with the key it names: "),
			check.reason());
		assertEquals(ThrowawayOpenPgpKeys.fingerprintOf(alice), check.primaryKeyFingerprint());
	}

	@Test
	void aSignatureThatIsNotOverAFile_isNotValid() throws Exception
	{
		String standalone = ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED,
			PGPSignature.STAND_ALONE, HashAlgorithmTags.SHA512, 0);

		OpenPgpSignatureCheck check = verify(RELEASE, standalone,
			ThrowawayOpenPgpKeys.publicKeyOf(alice));

		assertFalse(check.valid());
		assertTrue(check.reason().contains("not a signature over a file"), check.reason());
		assertTrue(check.reason().contains("0x02"), check.reason());
		assertEquals(OpenPgpSignatureKind.NOT_OVER_A_FILE, check.kind());
	}

	@Test
	void aSignatureDatedInTheFuture_isNotValid() throws Exception
	{
		OpenPgpSignatureCheck check = verify(RELEASE,
			ThrowawayOpenPgpKeys.sign(alice, RELEASE, NOW.plus(1, ChronoUnit.DAYS)),
			ThrowawayOpenPgpKeys.publicKeyOf(alice));

		assertFalse(check.valid());
		assertTrue(check.reason().contains("dated in the future"), check.reason());
	}

	@Test
	void aSignatureThatExpiredItself_isNotValid() throws Exception
	{
		String expired = ThrowawayOpenPgpKeys.sign(alice, RELEASE, NOW.minus(2, ChronoUnit.DAYS),
			PGPSignature.BINARY_DOCUMENT, HashAlgorithmTags.SHA512, 3600);

		OpenPgpSignatureCheck check = verify(RELEASE, expired,
			ThrowawayOpenPgpKeys.publicKeyOf(alice));

		assertFalse(check.valid());
		assertTrue(check.reason().contains("the signature itself expired"), check.reason());
	}

	@Test
	void aSignatureThatExpiresLater_isValidUntilThen() throws Exception
	{
		String expiresInNineDays = ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED,
			PGPSignature.BINARY_DOCUMENT, HashAlgorithmTags.SHA512, 10L * 24 * 60 * 60);

		OpenPgpSignatureCheck check = verify(RELEASE, expiresInNineDays,
			ThrowawayOpenPgpKeys.publicKeyOf(alice));

		assertTrue(check.valid(), check.reason());
	}

	@Test
	void ofTwoSignaturesInOneFile_theValidOneAnswers() throws Exception
	{
		String keys = ThrowawayOpenPgpKeys.publicKeyOf(alice);
		String inOneBlock = ThrowawayOpenPgpKeys.signInOneBlock(bob, alice, RELEASE, SIGNED);
		String inTwoBlocks = ThrowawayOpenPgpKeys.sign(bob, RELEASE, SIGNED)
			+ ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED);

		OpenPgpSignatureCheck ofOneBlock = verify(RELEASE, inOneBlock, keys);
		OpenPgpSignatureCheck ofTwoBlocks = verify(RELEASE, inTwoBlocks, keys);

		assertTrue(ofOneBlock.valid(), ofOneBlock.reason());
		assertEquals(ThrowawayOpenPgpKeys.fingerprintOf(alice), ofOneBlock.primaryKeyFingerprint());
		assertTrue(ofTwoBlocks.valid(), ofTwoBlocks.reason());
		assertEquals(ThrowawayOpenPgpKeys.fingerprintOf(alice),
			ofTwoBlocks.primaryKeyFingerprint());
	}

	@Test
	void aSignatureFileWithMoreSignaturesThanAreChecked_cannotBeChecked() throws Exception
	{
		String keys = ThrowawayOpenPgpKeys.publicKeyOf(alice);
		List<OpenPGPKey> thirtyOneOfBobThenAlice = new ArrayList<>(Collections.nCopies(31, bob));
		thirtyOneOfBobThenAlice.add(alice);
		List<OpenPGPKey> oneMore = new ArrayList<>(thirtyOneOfBobThenAlice);
		oneMore.add(alice);

		OpenPgpSignatureCheck ofThirtyTwo = verify(RELEASE,
			ThrowawayOpenPgpKeys.signInOneBlock(thirtyOneOfBobThenAlice, RELEASE, SIGNED), keys);
		String thirtyThree = ThrowawayOpenPgpKeys.signInOneBlock(oneMore, RELEASE, SIGNED);
		IOException tooMany = assertThrows(IOException.class,
			() -> verify(RELEASE, thirtyThree, keys));

		assertTrue(ofThirtyTwo.valid(), ofThirtyTwo.reason());
		assertTrue(
			tooMany.getMessage()
				.endsWith("release.bin.asc holds 33 signatures, more than are checked (32)"),
			tooMany.getMessage());
	}

	@Test
	void ofTwoSignaturesThatAreNotValid_theOneByAGivenKeyAnswers_whereverItStands() throws Exception
	{
		byte[] changed = "not the bytes of the release\n".getBytes(StandardCharsets.UTF_8);
		String keys = ThrowawayOpenPgpKeys.publicKeyOf(alice);

		OpenPgpSignatureCheck givenKeySecond = verify(changed,
			ThrowawayOpenPgpKeys.signInOneBlock(bob, alice, RELEASE, SIGNED), keys);
		OpenPgpSignatureCheck givenKeyFirst = verify(changed,
			ThrowawayOpenPgpKeys.signInOneBlock(alice, bob, RELEASE, SIGNED), keys);

		assertFalse(givenKeySecond.valid());
		assertEquals(ThrowawayOpenPgpKeys.fingerprintOf(alice),
			givenKeySecond.primaryKeyFingerprint());
		assertTrue(givenKeySecond.reason().contains("does not match the file"),
			givenKeySecond.reason());
		assertFalse(givenKeyFirst.valid());
		assertEquals(ThrowawayOpenPgpKeys.fingerprintOf(alice),
			givenKeyFirst.primaryKeyFingerprint());
	}

	@Test
	void whatCannotBeChecked_isAnException_neverASignatureThatIsNotValid() throws Exception
	{
		String signature = ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED);
		String keys = ThrowawayOpenPgpKeys.publicKeyOf(alice);
		Path missing = directory.resolve("no-such-file");

		IOException noSignature = assertThrows(IOException.class,
			() -> verify(RELEASE, "this is no signature\n", keys));
		IOException noKey = assertThrows(IOException.class,
			() -> verify(RELEASE, signature, "this is no key\n"));
		IOException noFile = assertThrows(IOException.class, () -> OpenPgpSignatures
			.verifyDetached(missing, file("s.asc", signature), file("k.asc", keys), CLOCK));

		assertTrue(noSignature.getMessage().contains("release.bin.asc"), noSignature.getMessage());
		assertTrue(noKey.getMessage().contains("holds no OpenPGP public key"), noKey.getMessage());
		assertTrue(noFile.getMessage().contains("no-such-file"), noFile.getMessage());
	}

	@Test
	void aSignedFileThatIsNotThere_cannotBeChecked_whoeverSigned() throws Exception
	{
		Path missing = directory.resolve("no-such-release.bin");
		Path byAKeyThatIsNotGiven = file("release.bin.asc",
			ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED));
		Path keysOfBob = file("keys.asc", ThrowawayOpenPgpKeys.publicKeyOf(bob));

		IOException noFile = assertThrows(IOException.class, () -> OpenPgpSignatures
			.verifyDetached(missing, byAKeyThatIsNotGiven, keysOfBob, CLOCK));

		assertTrue(noFile.getMessage().endsWith("no-such-release.bin is not a file"),
			noFile.getMessage());
	}

	@Test
	void aSignatureWhoseArmorLacksItsLastLine_isReadAsTheImplementationReadsIt() throws Exception
	{
		String signature = ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED);
		String withoutItsLastLine = signature.substring(0,
			signature.indexOf("-----END PGP SIGNATURE-----"));

		// no block is found by its first and last line, so the file is handed over as a whole,
		// and Bouncy Castle reads an armor to its checksum line whether a last line follows or not
		OpenPgpSignatureCheck check = verify(RELEASE, withoutItsLastLine,
			ThrowawayOpenPgpKeys.publicKeyOf(alice));

		assertTrue(check.valid(), check.reason());
	}

	@Test
	void aSignatureFileThatIsMissing_tooLarge_orHoldsAKey_cannotBeChecked() throws Exception
	{
		String keys = ThrowawayOpenPgpKeys.publicKeyOf(alice);
		Path release = file("release.bin", RELEASE);
		Path keyFile = file("keys.asc", keys);
		Path missing = directory.resolve("no-such-signature.asc");
		Path tooLarge = file("large.asc", new byte[1024 * 1024 + 1]);

		IOException noSignatureFile = assertThrows(IOException.class,
			() -> OpenPgpSignatures.verifyDetached(release, missing, keyFile, CLOCK));
		IOException largeSignatureFile = assertThrows(IOException.class,
			() -> OpenPgpSignatures.verifyDetached(release, tooLarge, keyFile, CLOCK));
		IOException aKeyAsSignature = assertThrows(IOException.class,
			() -> OpenPgpSignatures.verifyDetached(release, keyFile, keyFile, CLOCK));

		assertTrue(noSignatureFile.getMessage().endsWith("no-such-signature.asc is not a file"),
			noSignatureFile.getMessage());
		assertTrue(largeSignatureFile.getMessage().contains("has 1048577 bytes, more than"),
			largeSignatureFile.getMessage());
		assertTrue(aKeyAsSignature.getMessage().endsWith("keys.asc holds no OpenPGP signature"),
			aKeyAsSignature.getMessage());
	}

	@Test
	void aSignatureOrAKeyThatBreaksOffInTheMiddle_cannotBeChecked() throws Exception
	{
		Path release = file("release.bin", RELEASE);
		byte[] signature = ThrowawayOpenPgpKeys
			.withoutArmor(ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED));
		byte[] key = ThrowawayOpenPgpKeys.withoutArmor(ThrowawayOpenPgpKeys.publicKeyOf(alice));
		Path halfASignature = file("half.sig", Arrays.copyOf(signature, signature.length / 2));
		Path halfAKey = file("half.gpg", Arrays.copyOf(key, key.length / 2));
		Path wholeSignature = file("whole.sig", signature);
		Path wholeKey = file("whole.gpg", key);

		IOException brokenSignature = assertThrows(IOException.class,
			() -> OpenPgpSignatures.verifyDetached(release, halfASignature, wholeKey, CLOCK));
		IOException brokenKey = assertThrows(IOException.class,
			() -> OpenPgpSignatures.verifyDetached(release, wholeSignature, halfAKey, CLOCK));

		assertTrue(brokenSignature.getMessage().contains(
			"half.sig is not a readable OpenPGP " + "signature"), brokenSignature.getMessage());
		assertTrue(
			brokenKey.getMessage()
				.endsWith("half.gpg holds no OpenPGP public key that " + "can be read"),
			brokenKey.getMessage());
	}

	@Test
	void anAnswerIsValidWithoutAReason_orNotValidWithOne_neverOtherwise()
	{
		assertThrows(IllegalArgumentException.class, () -> new OpenPgpSignatureCheck(true,
			"a reason", OpenPgpSignatureKind.BINARY, "AB", "AB", List.of(), NOW));
		assertThrows(IllegalArgumentException.class, () -> new OpenPgpSignatureCheck(false, "",
			OpenPgpSignatureKind.BINARY, "AB", "AB", List.of(), NOW));
	}
}
