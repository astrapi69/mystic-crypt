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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.UnrecoverableKeyException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Stream;

import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.SignatureSubpacketTags;
import org.bouncycastle.bcpg.sig.RevocationReason;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPrivateKey;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPApi;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.SignatureParameters;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;
import org.bouncycastle.openpgp.operator.PGPContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatures;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * {@link OpenPgpSubkeyRevocations}: the file it writes is read back, and what the revoked subkey
 * signed is checked by the library's own verifier. Keys are made at run time, and their passphrase
 * is made up per run. That gpg takes the revocation is measured in
 * {@code SubkeyRevocationsMadeHereAcceptedByGpgTest}.
 */
class OpenPgpSubkeyRevocationsTest
{

	private static final OpenPGPApi API = new BcOpenPGPApi();

	private static final String OWNER = "Release Signer <release@example.org>";

	private static final Instant NOW = Instant.now().truncatedTo(ChronoUnit.SECONDS);

	private static final Instant MADE = NOW.minus(30, ChronoUnit.DAYS);

	/**
	 * Handed on only as a copy: Bouncy Castle 1.87 zero-fills the array a key is built with
	 */
	private static final char[] PASSPHRASE = ("throwaway-" + UUID.randomUUID()).toCharArray();

	/**
	 * An Ed25519 primary key and two Ed25519 subkeys that sign, the secret parts protected with
	 * {@link #PASSPHRASE}
	 */
	private static OpenPGPKey protectedKey;

	@TempDir
	Path directory;

	@BeforeAll
	static void makeTheKey() throws Exception
	{
		protectedKey = API.generateKey(PublicKeyPacket.VERSION_4, Date.from(MADE))
			.withPrimaryKey(generator -> generator.generateLegacyEd25519KeyPair())
			.addSigningSubkey(generator -> generator.generateLegacyEd25519KeyPair())
			.addSigningSubkey(generator -> generator.generateLegacyEd25519KeyPair())
			.addUserId(OWNER).build(PASSPHRASE.clone());
	}

	private static Clock at(final Instant instant)
	{
		return Clock.fixed(instant, ZoneOffset.UTC);
	}

	private static List<String> subkeysOf(final OpenPGPCertificate key)
	{
		return key.getKeys().stream().filter(component -> !component.isPrimaryKey())
			.map(OpenPgpSecretKeys::fingerprintOf).toList();
	}

	private static String subkeyOf(final OpenPGPCertificate key)
	{
		return subkeysOf(key).get(0);
	}

	private static OpenPGPComponentKey component(final OpenPGPCertificate key,
		final String fingerprint)
	{
		return key.getKeys().stream()
			.filter(one -> fingerprint.equals(OpenPgpSecretKeys.fingerprintOf(one))).findFirst()
			.orElseThrow();
	}

	private Path secretKeyFile(final OpenPGPKey key) throws IOException
	{
		return Files.writeString(directory.resolve("primary-secret.asc"),
			key.toAsciiArmoredString(), StandardCharsets.US_ASCII);
	}

	private Path certificateFile(final OpenPGPKey key) throws IOException
	{
		return Files.writeString(directory.resolve("public.asc"),
			ThrowawayOpenPgpKeys.publicKeyOf(key), StandardCharsets.US_ASCII);
	}

	private Path revokedFile()
	{
		return directory.resolve("revoked.asc");
	}

	private OpenPgpSubkeyRevoked revoke(final OpenPGPKey key, final Instant when) throws Exception
	{
		return OpenPgpSubkeyRevocations.revoke(secretKeyFile(key), certificateFile(key),
			subkeyOf(key), SubkeyRevocationReason.SUPERSEDED, revokedFile(), PASSPHRASE.clone(),
			at(when), new BcOpenPGPImplementation());
	}

	private OpenPGPCertificate written() throws IOException
	{
		return API.readKeyOrCertificate()
			.parseCertificate(Files.readString(revokedFile(), StandardCharsets.US_ASCII));
	}

	@Test
	void revokeSuperseded_writesTheRevocation_withItsReasonAndTime() throws Exception
	{
		OpenPgpSubkeyRevoked revoked = revoke(protectedKey, NOW.plusMillis(700));

		assertEquals(new OpenPgpSubkeyRevoked(ThrowawayOpenPgpKeys.fingerprintOf(protectedKey),
			subkeyOf(protectedKey), NOW), revoked);
		OpenPGPComponentKey subkey = component(written(), revoked.subkeyFingerprint());
		assertFalse(subkey.isBoundAt(Date.from(NOW)));
		PGPSignature revocation = subkey.getRevocation(Date.from(NOW)).getSignature();
		assertEquals(PGPSignature.SUBKEY_REVOCATION, revocation.getSignatureType());
		assertEquals(Date.from(NOW), revocation.getCreationTime());
		RevocationReason reason = (RevocationReason)revocation.getHashedSubPackets()
			.getSubpacket(SignatureSubpacketTags.REVOCATION_REASON);
		assertEquals(RevocationReasonTags.KEY_SUPERSEDED, reason.getRevocationReason());
		assertEquals("", reason.getRevocationDescription());
		assertArrayEquals(protectedKey.getFingerprint(),
			revocation.getHashedSubPackets().getIssuerFingerprint().getFingerprint());
	}

	@Test
	void revokeSuperseded_leavesTheRestOfTheKey_andWritesNoSecretPart() throws Exception
	{
		revoke(protectedKey, NOW);

		String armored = Files.readString(revokedFile(), StandardCharsets.US_ASCII);
		assertTrue(armored.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----"), armored);
		assertFalse(armored.contains("PRIVATE"), armored);
		OpenPGPCertificate written = written();
		assertEquals(subkeysOf(protectedKey), subkeysOf(written));
		assertEquals(OWNER, written.getPrimaryUserId().getUserId());
		assertTrue(written.getPrimaryKey().isBoundAt(Date.from(NOW)));
		OpenPGPComponentKey other = component(written, subkeysOf(protectedKey).get(1));
		assertNull(other.getRevocation(Date.from(NOW)));
		assertTrue(other.isBoundAt(Date.from(NOW)));
	}

	/** What tells "superseded" from a revocation of a key somebody else may have */
	@ParameterizedTest(name = "signed {0} minutes ago, revoked 60 minutes ago: valid {1}")
	@CsvSource({ "61, true", "59, false" })
	void whatTheSubkeySigned_countsOnlyFromBeforeTheRevocation(final int minutesAgo,
		final boolean valid) throws Exception
	{
		OpenPGPKey key = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE);
		revoke(key, NOW.minus(60, ChronoUnit.MINUTES));
		byte[] release = "what is released\n".getBytes(StandardCharsets.UTF_8);
		Path signed = Files.write(directory.resolve("release.zip"), release);
		Path signature = Files.writeString(directory.resolve("release.zip.asc"),
			ThrowawayOpenPgpKeys.sign(key, release, NOW.minus(minutesAgo, ChronoUnit.MINUTES)),
			StandardCharsets.US_ASCII);

		assertEquals(valid,
			OpenPgpSignatures.verifyDetached(signed, signature, revokedFile()).valid());
	}

	@ParameterizedTest
	@CsvSource({ "SUPERSEDED, 1", "COMPROMISED, 2" })
	void revoke_writesTheReasonGiven(final SubkeyRevocationReason reason, final int code)
		throws Exception
	{
		OpenPgpSubkeyRevocations.revoke(secretKeyFile(protectedKey), certificateFile(protectedKey),
			subkeyOf(protectedKey), reason, revokedFile(), PASSPHRASE.clone());

		RevocationReason written = (RevocationReason)component(written(), subkeyOf(protectedKey))
			.getRevocation().getSignature().getHashedSubPackets()
			.getSubpacket(SignatureSubpacketTags.REVOCATION_REASON);
		assertEquals(code, written.getRevocationReason());
		assertEquals("", written.getRevocationDescription());
	}

	/** Whoever has the secret part can date a signature back, so no date helps one */
	@ParameterizedTest(name = "signed {0} minutes ago, revoked 60 minutes ago")
	@ValueSource(ints = { 61, 59 })
	void whatTheSubkeySigned_neverCounts_onceSomebodyElseMayHaveIt(final int minutesAgo)
		throws Exception
	{
		OpenPGPKey key = unprotected();
		revokeAsCompromised(key, certificateFile(key), NOW.minus(60, ChronoUnit.MINUTES));

		assertFalse(countsWhatWasSigned(key, minutesAgo));
	}

	/** That somebody else has the old subkey can come to light long after it was replaced */
	@Test
	void aSubkeyThatWasReplaced_canStillBeRevokedAsCompromised_andThatCountsThen() throws Exception
	{
		OpenPGPKey key = unprotected();
		revoke(key, NOW.minus(50, ChronoUnit.MINUTES));
		assertTrue(countsWhatWasSigned(key, 60), "signed before the subkey was replaced");
		Path replaced = Files.move(revokedFile(), directory.resolve("replaced.asc"));

		revokeAsCompromised(key, replaced, NOW.minus(40, ChronoUnit.MINUTES));

		assertFalse(countsWhatWasSigned(key, 60));
		assertTrue(component(written(), subkeyOf(key)).getRevocation(Date.from(NOW)).getSignature()
			.isHardRevocation());
	}

	private void revokeAsCompromised(final OpenPGPKey key, final Path certificate,
		final Instant when) throws Exception
	{
		OpenPgpSubkeyRevocations.revoke(secretKeyFile(key), certificate, subkeyOf(key),
			SubkeyRevocationReason.COMPROMISED, revokedFile(), new char[0], at(when),
			new BcOpenPGPImplementation());
	}

	/** Whether a signature dated so counts with the certificate written */
	private boolean countsWhatWasSigned(final OpenPGPKey key, final int minutesAgo) throws Exception
	{
		byte[] release = "what is released\n".getBytes(StandardCharsets.UTF_8);
		Path signed = Files.write(directory.resolve("release.zip"), release);
		Path signature = Files.writeString(directory.resolve("release.zip.asc"),
			ThrowawayOpenPgpKeys.sign(key, release, NOW.minus(minutesAgo, ChronoUnit.MINUTES)),
			StandardCharsets.US_ASCII);
		return OpenPgpSignatures.verifyDetached(signed, signature, revokedFile()).valid();
	}

	@ParameterizedTest(name = "revoked with the code {0}, now as {1}")
	@CsvSource({ "0, COMPROMISED", "2, COMPROMISED", "2, SUPERSEDED" })
	void revoke_refusesASubkey_ofWhichNothingCountsAnyMore(final byte code,
		final SubkeyRevocationReason reason) throws Exception
	{
		OpenPGPKey key = ThrowawayOpenPgpKeys.withRevokedSigningSubkey(unprotected(), code,
			NOW.minus(1, ChronoUnit.DAYS));
		Path primary = secretKeyFile(key);
		Path certificate = certificateFile(key);

		InvalidKeyException refused = assertThrows(InvalidKeyException.class,
			() -> OpenPgpSubkeyRevocations.revoke(primary, certificate, subkeyOf(key), reason,
				revokedFile(), new char[0]));

		assertEquals(
			"the subkey " + subkeyOf(key)
				+ " is revoked already, and nothing it ever signed counts any more",
			refused.getMessage());
		assertFalse(Files.exists(revokedFile()));
	}

	/**
	 * gpg takes a second revocation into the key only when it is dated later than the first, and
	 * drops any other without a word: somebody would believe the subkey revoked as compromised
	 */
	@ParameterizedTest(name = "{0} seconds after the first revocation, now as {1}")
	@CsvSource({ "0, COMPROMISED", "-60, COMPROMISED", "-60, SUPERSEDED" })
	void revoke_refusesARevocation_thatIsNotLaterThanTheOneThere(final int secondsLater,
		final SubkeyRevocationReason reason) throws Exception
	{
		Instant first = NOW.minus(1, ChronoUnit.HOURS);
		OpenPGPKey key = ThrowawayOpenPgpKeys.withRevokedSigningSubkey(unprotected(),
			RevocationReasonTags.KEY_SUPERSEDED, first);
		Path primary = secretKeyFile(key);
		Path certificate = certificateFile(key);
		Instant second = first.plusSeconds(secondsLater);

		InvalidKeyException refused = assertThrows(InvalidKeyException.class,
			() -> OpenPgpSubkeyRevocations.revoke(primary, certificate, subkeyOf(key), reason,
				revokedFile(), new char[0], at(second), new BcOpenPGPImplementation()));

		assertEquals(
			"the subkey " + subkeyOf(key) + " was revoked on " + first
				+ ", which is not before now, " + second + ": is the clock of this computer right?",
			refused.getMessage());
		assertFalse(Files.exists(revokedFile()));
	}

	/** The revocation it had before must not pass for the one that does not verify */
	@Test
	void aSubkeyThatWasReplaced_isNotRevokedAgain_withASecretPartOfAnotherKey() throws Exception
	{
		OpenPGPKey key = ThrowawayOpenPgpKeys.withRevokedSigningSubkey(unprotected(),
			RevocationReasonTags.KEY_SUPERSEDED, NOW.minus(1, ChronoUnit.DAYS));
		Path certificate = certificateFile(key);
		Path foreign = secretKeyFile(withTheSecretPartOf(key, unprotected()));

		InvalidKeyException refused = assertThrows(InvalidKeyException.class,
			() -> OpenPgpSubkeyRevocations.revoke(foreign, certificate, subkeyOf(key),
				SubkeyRevocationReason.COMPROMISED, revokedFile(), new char[0]));

		assertTrue(refused.getMessage().contains("does not belong to its certificate"),
			refused.getMessage());
		assertFalse(Files.exists(revokedFile()));
	}

	/** The offline copy was made before the subkey, as it is for every subkey made here */
	@Test
	void revokeSuperseded_revokesASubkey_theSecretKeyFileDoesNotHold() throws Exception
	{
		Path offline = secretKeyFile(protectedKey);
		Path subkeyFile = directory.resolve("subkey-secret.asc");
		OpenPgpSubkeyMade made = OpenPgpSigningSubkeys.make(offline,
			ThrowawayOpenPgpKeys.fingerprintOf(protectedKey), subkeyFile,
			SigningSubkeyAlgorithm.ED25519, NOW.plus(1, ChronoUnit.DAYS), PASSPHRASE.clone(),
			at(NOW.minusSeconds(5)), new BcOpenPGPImplementation());
		Path certificate = certificateFile(
			API.readKeyOrCertificate().parseKey(Files.readString(subkeyFile)));

		OpenPgpSubkeyRevocations.revoke(offline, certificate, made.subkeyFingerprint(),
			SubkeyRevocationReason.SUPERSEDED, revokedFile(), PASSPHRASE.clone(), at(NOW),
			new BcOpenPGPImplementation());

		assertFalse(component(written(), made.subkeyFingerprint()).isBoundAt(Date.from(NOW)));
	}

	/** The expiry was extended after the offline copy was made: the certificate decides */
	@Test
	void revokeSuperseded_goesByTheExpiryInTheCertificate_notInTheSecretKeyFile() throws Exception
	{
		OpenPGPKey key = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE);
		OpenPGPKey expired = withPrimaryKeyExpiredAfterADay(key);
		assertFalse(expired.getPrimaryKey().isBoundAt(Date.from(NOW)), "expired in that file");

		OpenPgpSubkeyRevocations.revoke(secretKeyFile(expired), certificateFile(key), subkeyOf(key),
			SubkeyRevocationReason.SUPERSEDED, revokedFile(), new char[0], at(NOW),
			new BcOpenPGPImplementation());

		assertFalse(component(written(), subkeyOf(key)).isBoundAt(Date.from(NOW)));
	}

	/** The signature is made after the key, so that it is the latest and its expiry counts */
	static OpenPGPKey withPrimaryKeyExpiredAfterADay(final OpenPGPKey key) throws PGPException
	{
		Instant signed = key.getPrimaryKey().getCreationTime().toInstant().plusSeconds(1);
		return API.editKey(key).addDirectKeySignature(new SignatureParameters.Callback()
		{
			@Override
			public SignatureParameters apply(final SignatureParameters parameters)
			{
				return parameters.setSignatureCreationTime(Date.from(signed))
					.setHashedSubpacketsFunction(subpackets -> {
						subpackets.setKeyExpirationTime(false, 86_400L);
						return subpackets;
					});
			}
		}).done();
	}

	@Test
	void revokeSuperseded_takesTheFingerprintAsGpgPrintsIt_andLeavesTheFilesItReads()
		throws Exception
	{
		Path primary = secretKeyFile(protectedKey);
		Path certificate = certificateFile(protectedKey);
		byte[] primaryBefore = Files.readAllBytes(primary);
		byte[] certificateBefore = Files.readAllBytes(certificate);
		String printed = String.join(" ", subkeyOf(protectedKey).split("(?<=\\G.{4})"))
			.toLowerCase(Locale.ROOT);

		OpenPgpSubkeyRevoked revoked = OpenPgpSubkeyRevocations.revokeSuperseded(primary,
			certificate, printed, revokedFile(), PASSPHRASE.clone());

		assertEquals(subkeyOf(protectedKey), revoked.subkeyFingerprint());
		assertArrayEquals(primaryBefore, Files.readAllBytes(primary));
		assertArrayEquals(certificateBefore, Files.readAllBytes(certificate));
	}

	@Test
	void revokeSuperseded_neverOverwritesAFile() throws Exception
	{
		Files.writeString(revokedFile(), "a key that is there already");

		assertThrows(FileAlreadyExistsException.class, () -> revoke(protectedKey, NOW));

		assertEquals("a key that is there already", Files.readString(revokedFile()));
	}

	/** The passphrase given stays the caller's, and the copy made of it is overwritten */
	@Test
	void revokeSuperseded_overwritesItsCopyOfThePassphrase_andNotTheCallersOwn() throws Exception
	{
		char[] given = PASSPHRASE.clone();
		Path primary = secretKeyFile(protectedKey);
		Path certificate = certificateFile(protectedKey);
		List<Object> overwritten = new ArrayList<>();

		try (SecretCopies.Watch _ = SecretCopies.watch(overwritten::add))
		{
			OpenPgpSubkeyRevocations.revokeSuperseded(primary, certificate, subkeyOf(protectedKey),
				revokedFile(), given);
		}

		assertArrayEquals(PASSPHRASE, given);
		assertEquals(1, overwritten.size());
		assertArrayEquals(new char[PASSPHRASE.length], (char[])overwritten.get(0));
	}

	/**
	 * A subkey that cannot be revoked
	 *
	 * @param name
	 *            the case, as the test report names it
	 * @param certificate
	 *            makes the key whose public part is given
	 * @param secretKey
	 *            makes the key whose secret key file is given from that key
	 * @param named
	 *            the fingerprint named as the subkey
	 * @param wrongPassphrase
	 *            whether a passphrase other than the key's is given
	 * @param refusedWith
	 *            the exception expected
	 * @param reason
	 *            a part of the message expected
	 */
	record Refusal(String name, KeyMaker certificate, KeyChange secretKey,
		Function<OpenPGPKey, String> named, boolean wrongPassphrase,
		Class<? extends GeneralSecurityException> refusedWith, String reason) {

		@Override
		public String toString()
		{
			return name;
		}
	}

	/** Makes a key at run time */
	@FunctionalInterface
	interface KeyMaker
	{
		/**
		 * @return the key
		 */
		OpenPGPKey make() throws Exception;
	}

	/** Makes a key of another one */
	@FunctionalInterface
	interface KeyChange
	{
		/**
		 * @param key
		 *            the key
		 * @return the key made of it
		 */
		OpenPGPKey of(OpenPGPKey key) throws Exception;
	}

	static OpenPGPKey unprotected() throws PGPException
	{
		return ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE);
	}

	static Stream<Refusal> refusals()
	{
		Function<OpenPGPKey, String> subkey = OpenPgpSubkeyRevocationsTest::subkeyOf;
		Instant yesterday = NOW.minus(1, ChronoUnit.DAYS);
		return Stream.of(
			new Refusal("a wrong passphrase", () -> protectedKey, key -> key, subkey, true,
				UnrecoverableKeyException.class, "the passphrase does not open the secret key of"),
			new Refusal("a fingerprint of a key the certificate does not hold", () -> protectedKey,
				key -> key, key -> "0123456789ABCDEF0123456789ABCDEF01234567", false,
				InvalidKeyException.class,
				"public.asc holds no key with the fingerprint 0123456789ABCDEF"),
			new Refusal("a secret key file of another key", () -> protectedKey,
				key -> unprotected(), subkey, false, InvalidKeyException.class,
				"primary-secret.asc holds no key with the fingerprint"),
			new Refusal("the primary key named as the subkey", () -> protectedKey, key -> key,
				ThrowawayOpenPgpKeys::fingerprintOf, false, InvalidKeyException.class,
				"is a primary key: revoking it ends the whole key"),
			new Refusal("a subkey that is revoked already",
				() -> ThrowawayOpenPgpKeys.withRevokedSigningSubkey(unprotected(),
					RevocationReasonTags.KEY_RETIRED, yesterday),
				key -> key, subkey, false, InvalidKeyException.class, "is revoked already"),
			new Refusal("a revoked primary key",
				() -> ThrowawayOpenPgpKeys.revoked(unprotected(), RevocationReasonTags.KEY_RETIRED,
					yesterday),
				key -> key, subkey, false, InvalidKeyException.class, "is revoked"),
			new Refusal("an expired primary key",
				() -> withPrimaryKeyExpiredAfterADay(unprotected()), key -> key, subkey, false,
				InvalidKeyException.class, "has expired on"),
			new Refusal("a primary key taken offline", () -> protectedKey,
				OpenPgpSubkeyRevocationsTest::withAStubOfThePrimaryKey, subkey, false,
				InvalidKeyException.class, "holds only a stub of the key"),
			new Refusal("a secret part that belongs to another key",
				OpenPgpSubkeyRevocationsTest::unprotected,
				key -> withTheSecretPartOf(key, unprotected()), subkey, false,
				InvalidKeyException.class, "does not belong to its certificate"));
	}

	static OpenPGPKey withAStubOfThePrimaryKey(final OpenPGPKey key)
	{
		PGPSecretKey primary = key.getPGPSecretKeyRing().getSecretKey();
		return new OpenPGPKey(PGPSecretKeyRing.insertSecretKey(key.getPGPSecretKeyRing(),
			GnuPgKeyFile.stubOf(primary.getPublicKey())), new BcOpenPGPImplementation());
	}

	/** The key with the secret part of its primary key taken from another key, both unprotected */
	static OpenPGPKey withTheSecretPartOf(final OpenPGPKey key, final OpenPGPKey another)
		throws PGPException
	{
		PGPSecretKey primary = key.getPGPSecretKeyRing().getSecretKey();
		PGPSecretKey replaced = new PGPSecretKey(new PGPPrivateKey(primary.getKeyID(),
			primary.getPublicKey().getPublicKeyPacket(), another.getPGPSecretKeyRing()
				.getSecretKey().extractPrivateKey(null).getPrivateKeyDataPacket()),
			primary.getPublicKey(), null, true, null);
		return new OpenPGPKey(PGPSecretKeyRing.insertSecretKey(key.getPGPSecretKeyRing(), replaced),
			new BcOpenPGPImplementation());
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("refusals")
	void revokeSuperseded_refusesWhatCannotBeRevoked_andWritesNothing(final Refusal refusal)
		throws Exception
	{
		OpenPGPKey key = refusal.certificate().make();
		Path certificate = certificateFile(key);
		Path primary = secretKeyFile(refusal.secretKey().of(key));
		String named = refusal.named().apply(key);
		char[] passphrase = refusal.wrongPassphrase()
			? ("another-" + UUID.randomUUID()).toCharArray()
			: PASSPHRASE.clone();

		GeneralSecurityException refused = assertThrows(refusal.refusedWith(),
			() -> OpenPgpSubkeyRevocations.revokeSuperseded(primary, certificate, named,
				revokedFile(), passphrase));

		assertTrue(refused.getMessage().contains(refusal.reason()), refused.getMessage());
		assertFalse(Files.exists(revokedFile()), "a refusal leaves no file behind");
	}

	/** An implementation of OpenPGP that refuses every signature with the given exception */
	static OpenPGPImplementation signingNothing(final PGPException refusal)
	{
		return new BcOpenPGPImplementation()
		{
			@Override
			public PGPContentSignerBuilder pgpContentSignerBuilder(final int publicKeyAlgorithm,
				final int hashAlgorithm)
			{
				return (signatureType, privateKey) -> {
					throw refusal;
				};
			}
		};
	}

	/** No key is known that Bouncy Castle itself refuses there, so a test implementation does */
	@Test
	void revokeSuperseded_passesOnTheImplementationsRefusalToSign_andWritesNothing()
		throws Exception
	{
		PGPException noSigner = new PGPException("this implementation signs nothing");
		OpenPGPImplementation signsNothing = signingNothing(noSigner);
		Path primary = secretKeyFile(protectedKey);
		Path certificate = certificateFile(protectedKey);

		InvalidKeyException refused = assertThrows(InvalidKeyException.class,
			() -> OpenPgpSubkeyRevocations.revoke(primary, certificate, subkeyOf(protectedKey),
				SubkeyRevocationReason.SUPERSEDED, revokedFile(), PASSPHRASE.clone(), at(NOW),
				signsNothing));

		assertEquals(
			"the primary key " + ThrowawayOpenPgpKeys.fingerprintOf(protectedKey)
				+ " cannot revoke the subkey: this implementation signs nothing",
			refused.getMessage());
		assertSame(noSigner, refused.getCause());
		assertFalse(Files.exists(revokedFile()));
	}

	@Test
	void revokeSuperseded_refusesASubkeyNamedByItsKeyId() throws Exception
	{
		Path primary = secretKeyFile(protectedKey);
		Path certificate = certificateFile(protectedKey);
		String keyId = subkeyOf(protectedKey).substring(24);

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> OpenPgpSubkeyRevocations.revokeSuperseded(primary, certificate, keyId,
				revokedFile(), PASSPHRASE.clone()));

		assertTrue(refused.getMessage().startsWith("name the subkey by its full fingerprint"),
			refused.getMessage());
	}

	@ParameterizedTest(name = "{0}")
	@CsvSource({ "text without a key, no key at all",
			"a block cut off, -----BEGIN PGP PUBLIC KEY BLOCK-----" })
	void revokeSuperseded_saysThatTheCertificateHoldsNoKey(final String what, final String content)
		throws Exception
	{
		Path primary = secretKeyFile(protectedKey);
		Path noKey = Files.writeString(directory.resolve("public.asc"), content + "\n");

		IOException refused = assertThrows(IOException.class,
			() -> OpenPgpSubkeyRevocations.revokeSuperseded(primary, noKey, subkeyOf(protectedKey),
				revokedFile(), PASSPHRASE.clone()));

		assertTrue(refused.getMessage().contains("public.asc holds no OpenPGP key"),
			refused.getMessage());
		assertFalse(Files.exists(revokedFile()));
	}
}
