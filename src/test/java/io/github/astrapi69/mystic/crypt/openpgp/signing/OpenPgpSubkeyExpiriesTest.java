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
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Date;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Stream;

import org.bouncycastle.bcpg.SignatureSubpacketTags;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureSubpacketVector;
import org.bouncycastle.openpgp.api.OpenPGPApi;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatures;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyRevocationsTest.KeyChange;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyRevocationsTest.KeyMaker;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * {@link OpenPgpSubkeyExpiries#extend}: the file it writes is read back, and what the extended
 * subkey signs is checked by the library's own verifier. Keys are made at run time, and their
 * passphrase is made up per run. That gpg takes the new expiry is measured in
 * {@code SubkeyExtensionsMadeHereAcceptedByGpgTest}.
 */
class OpenPgpSubkeyExpiriesTest
{

	private static final OpenPGPApi API = new BcOpenPGPApi();

	private static final String OWNER = "Release Signer <release@example.org>";

	private static final Instant NOW = Instant.now().truncatedTo(ChronoUnit.SECONDS);

	private static final Instant MADE = NOW.minus(30, ChronoUnit.DAYS);

	private static final Instant OLD_EXPIRY = MADE.plus(60, ChronoUnit.DAYS);

	private static final Instant NEW_EXPIRY = NOW.plus(730, ChronoUnit.DAYS);

	/** The longest time after its creation OpenPGP can let a key expire at, four octets */
	private static final long LONGEST_VALIDITY_SECONDS = 4_294_967_295L;

	/**
	 * Handed on only as a copy: Bouncy Castle 1.87 zero-fills the array a key is built with
	 */
	private static final char[] PASSPHRASE = ("throwaway-" + UUID.randomUUID()).toCharArray();

	/**
	 * An Ed25519 primary key and two Ed25519 subkeys that sign, the first expiring at
	 * {@link #OLD_EXPIRY}, the second never, the secret parts protected with {@link #PASSPHRASE}
	 */
	private static OpenPGPKey protectedKey;

	@TempDir
	Path directory;

	@BeforeAll
	static void makeTheKey() throws Exception
	{
		protectedKey = ThrowawayOpenPgpKeys.ed25519WithExpiringSubkeys(OWNER, MADE, PASSPHRASE,
			Duration.between(MADE, OLD_EXPIRY).toSeconds(), 0);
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

	private static Instant expiryOf(final OpenPGPCertificate key, final String fingerprint)
	{
		return OpenPgpSecretKeys.keyOf(key, fingerprint).getKeyExpirationDateAt(Date.from(NOW))
			.toInstant();
	}

	private static List<PGPSignature> bindingsOf(final OpenPGPComponentKey subkey)
	{
		List<PGPSignature> bindings = new ArrayList<>();
		for (Iterator<PGPSignature> signatures = subkey.getPGPPublicKey()
			.getSignaturesOfType(PGPSignature.SUBKEY_BINDING); signatures.hasNext();)
		{
			bindings.add(signatures.next());
		}
		return bindings;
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

	private Path extendedFile()
	{
		return directory.resolve("extended.asc");
	}

	private OpenPgpSubkeyExtended extend(final OpenPGPKey key, final Instant expires,
		final Instant when) throws Exception
	{
		return OpenPgpSubkeyExpiries.extend(secretKeyFile(key), certificateFile(key), subkeyOf(key),
			expires, extendedFile(), PASSPHRASE.clone(), at(when), new BcOpenPGPImplementation());
	}

	private OpenPGPCertificate written() throws IOException
	{
		return API.readKeyOrCertificate()
			.parseCertificate(Files.readString(extendedFile(), StandardCharsets.US_ASCII));
	}

	@Test
	void extend_writesTheNewExpiry_andSaysWhichOneItReplaces() throws Exception
	{
		OpenPgpSubkeyExtended extended = extend(protectedKey, NEW_EXPIRY.plusMillis(300),
			NOW.plusMillis(700));

		assertEquals(new OpenPgpSubkeyExtended(ThrowawayOpenPgpKeys.fingerprintOf(protectedKey),
			subkeyOf(protectedKey), OLD_EXPIRY, NEW_EXPIRY), extended);
		OpenPGPCertificate written = written();
		assertEquals(NEW_EXPIRY, expiryOf(written, subkeyOf(protectedKey)));
		OpenPGPComponentKey subkey = OpenPgpSecretKeys.keyOf(written, subkeyOf(protectedKey));
		assertTrue(subkey.isBoundAt(Date.from(NEW_EXPIRY.minusSeconds(1))));
		assertFalse(subkey.isBoundAt(Date.from(NEW_EXPIRY.plusSeconds(1))));
		assertEquals(Date.from(NOW),
			subkey.getCertification(Date.from(NOW)).getSignature().getCreationTime());
	}

	/** What a subkey may be used for, and its own signature that it belongs to the primary key */
	@Test
	void extend_saysEverythingElseTheLastBindingSaid() throws Exception
	{
		extend(protectedKey, NEW_EXPIRY, NOW);

		List<PGPSignature> bindings = bindingsOf(
			OpenPgpSecretKeys.keyOf(written(), subkeyOf(protectedKey)));
		assertEquals(2, bindings.size(), "the last binding is still there");
		bindings.sort(Comparator.comparing(PGPSignature::getCreationTime));
		PGPSignature last = bindings.get(0);
		PGPSignature extension = bindings.get(1);
		assertTrue(last.getHashedSubPackets().hasSubpacket(SignatureSubpacketTags.KEY_FLAGS));
		assertTrue(
			last.getHashedSubPackets().hasSubpacket(SignatureSubpacketTags.EMBEDDED_SIGNATURE));
		assertEquals(withoutTheTimes(last.getHashedSubPackets()),
			withoutTheTimes(extension.getHashedSubPackets()));
		assertEquals(withoutTheTimes(last.getUnhashedSubPackets()),
			withoutTheTimes(extension.getUnhashedSubPackets()));
	}

	/** Every part a signature says, but when it was made and when the key expires */
	private static List<String> withoutTheTimes(final PGPSignatureSubpacketVector said)
	{
		return Arrays.stream(said.toArray())
			.filter(part -> part.getType() != SignatureSubpacketTags.CREATION_TIME
				&& part.getType() != SignatureSubpacketTags.KEY_EXPIRE_TIME)
			.map(part -> part.getType() + " " + HexFormat.of().formatHex(part.getData())).toList();
	}

	@Test
	void extend_leavesTheRestOfTheKey_andWritesNoSecretPart() throws Exception
	{
		extend(protectedKey, NEW_EXPIRY, NOW);

		String armored = Files.readString(extendedFile(), StandardCharsets.US_ASCII);
		assertTrue(armored.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----"), armored);
		assertFalse(armored.contains("PRIVATE"), armored);
		OpenPGPCertificate written = written();
		assertEquals(subkeysOf(protectedKey), subkeysOf(written));
		assertEquals(OWNER, written.getPrimaryUserId().getUserId());
		assertTrue(written.getPrimaryKey().isBoundAt(Date.from(NOW)));
		OpenPGPComponentKey other = OpenPgpSecretKeys.keyOf(written,
			subkeysOf(protectedKey).get(1));
		assertEquals(1, bindingsOf(other).size());
		assertNull(other.getKeyExpirationDateAt(Date.from(NOW)));
	}

	/** What the subkey signs from the extension on counts, as before it had expired */
	@Test
	void extend_bringsBackASubkeyThatHasExpired() throws Exception
	{
		OpenPGPKey key = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE, MADE, 86_400L);
		byte[] release = "what is released\n".getBytes(StandardCharsets.UTF_8);
		Path signed = Files.write(directory.resolve("release.zip"), release);
		Path signature = Files.writeString(directory.resolve("release.zip.asc"),
			ThrowawayOpenPgpKeys.sign(key, release, NOW), StandardCharsets.US_ASCII);
		assertFalse(
			OpenPgpSignatures.verifyDetached(signed, signature, certificateFile(key)).valid(),
			"the subkey has expired");

		OpenPgpSubkeyExtended extended = extend(key, NEW_EXPIRY, NOW);

		assertEquals(MADE.plusSeconds(86_400L), extended.previousExpiry());
		assertTrue(OpenPgpSignatures.verifyDetached(signed, signature, extendedFile()).valid());
	}

	/** The offline copy was made before the subkey, as it is for every subkey made here */
	@Test
	void extend_extendsASubkey_theSecretKeyFileDoesNotHold() throws Exception
	{
		Path offline = secretKeyFile(protectedKey);
		Path subkeyFile = directory.resolve("subkey-secret.asc");
		OpenPgpSubkeyMade made = OpenPgpSigningSubkeys.make(offline,
			ThrowawayOpenPgpKeys.fingerprintOf(protectedKey), subkeyFile,
			SigningSubkeyAlgorithm.ED25519, OLD_EXPIRY, PASSPHRASE.clone(), at(NOW.minusSeconds(1)),
			new BcOpenPGPImplementation());
		Path certificate = certificateFile(
			API.readKeyOrCertificate().parseKey(Files.readString(subkeyFile)));

		OpenPgpSubkeyExpiries.extend(offline, certificate, made.subkeyFingerprint(), NEW_EXPIRY,
			extendedFile(), PASSPHRASE.clone(), at(NOW), new BcOpenPGPImplementation());

		assertEquals(NEW_EXPIRY, expiryOf(written(), made.subkeyFingerprint()));
	}

	@Test
	void extend_goesAsFarAsTheFormat() throws Exception
	{
		Instant latest = MADE.plusSeconds(LONGEST_VALIDITY_SECONDS);

		extend(protectedKey, latest, NOW);

		assertEquals(latest, expiryOf(written(), subkeyOf(protectedKey)));
	}

	@Test
	void extend_takesTheFingerprintAsGpgPrintsIt_andLeavesTheFilesItReads() throws Exception
	{
		Path primary = secretKeyFile(protectedKey);
		Path certificate = certificateFile(protectedKey);
		byte[] primaryBefore = Files.readAllBytes(primary);
		byte[] certificateBefore = Files.readAllBytes(certificate);
		String printed = String.join(" ", subkeyOf(protectedKey).split("(?<=\\G.{4})"))
			.toLowerCase(Locale.ROOT);

		OpenPgpSubkeyExtended extended = OpenPgpSubkeyExpiries.extend(primary, certificate, printed,
			NEW_EXPIRY, extendedFile(), PASSPHRASE.clone());

		assertEquals(subkeyOf(protectedKey), extended.subkeyFingerprint());
		assertArrayEquals(primaryBefore, Files.readAllBytes(primary));
		assertArrayEquals(certificateBefore, Files.readAllBytes(certificate));
	}

	@Test
	void extend_neverOverwritesAFile() throws Exception
	{
		Files.writeString(extendedFile(), "a key that is there already");

		assertThrows(FileAlreadyExistsException.class, () -> extend(protectedKey, NEW_EXPIRY, NOW));

		assertEquals("a key that is there already", Files.readString(extendedFile()));
	}

	/** The passphrase given stays the caller's, and the copy made of it is overwritten */
	@Test
	void extend_overwritesItsCopyOfThePassphrase_andNotTheCallersOwn() throws Exception
	{
		char[] given = PASSPHRASE.clone();
		Path primary = secretKeyFile(protectedKey);
		Path certificate = certificateFile(protectedKey);
		List<Object> overwritten = new ArrayList<>();

		try (SecretCopies.Watch _ = SecretCopies.watch(overwritten::add))
		{
			OpenPgpSubkeyExpiries.extend(primary, certificate, subkeyOf(protectedKey), NEW_EXPIRY,
				extendedFile(), given);
		}

		assertArrayEquals(PASSPHRASE, given);
		assertEquals(1, overwritten.size());
		assertArrayEquals(new char[PASSPHRASE.length], (char[])overwritten.get(0));
	}

	/**
	 * A subkey that cannot be extended
	 *
	 * @param name
	 *            the case, as the test report names it
	 * @param certificate
	 *            makes the key whose public part is given
	 * @param secretKey
	 *            makes the key whose secret key file is given from that key
	 * @param named
	 *            the fingerprint named as the subkey
	 * @param expires
	 *            the new expiry asked for
	 * @param wrongPassphrase
	 *            whether a passphrase other than the key's is given
	 * @param refusedWith
	 *            the exception expected
	 * @param reason
	 *            a part of the message expected
	 */
	record Refusal(String name, KeyMaker certificate, KeyChange secretKey,
		Function<OpenPGPKey, String> named, Instant expires, boolean wrongPassphrase,
		Class<? extends GeneralSecurityException> refusedWith, String reason) {

		/** A refusal of the subkey itself, whatever key and passphrase are given with it */
		static Refusal of(final String name, final KeyMaker certificate, final String reason)
		{
			return new Refusal(name, certificate, key -> key, OpenPgpSubkeyExpiriesTest::subkeyOf,
				NEW_EXPIRY, false, InvalidKeyException.class, reason);
		}

		@Override
		public String toString()
		{
			return name;
		}
	}

	static OpenPGPKey unprotected() throws PGPException
	{
		return ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE, MADE,
			Duration.between(MADE, OLD_EXPIRY).toSeconds());
	}

	static OpenPGPKey boundAt(final Instant bound) throws PGPException
	{
		return ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE, bound,
			Duration.between(MADE, OLD_EXPIRY).toSeconds());
	}

	/** The key whose first subkey lost the signature that binds it to the primary key */
	static OpenPGPKey withoutTheBinding(final OpenPGPKey key)
	{
		PGPSecretKeyRing ring = key.getPGPSecretKeyRing();
		OpenPGPComponentKey subkey = OpenPgpSecretKeys.keyOf(key, subkeyOf(key));
		PGPSecretKey secret = ring.getSecretKey(subkey.getPGPPublicKey().getKeyID());
		PGPPublicKey unbound = PGPPublicKey.removeCertification(secret.getPublicKey(),
			secret.getPublicKey().getSignaturesOfType(PGPSignature.SUBKEY_BINDING).next());
		return new OpenPGPKey(
			PGPSecretKeyRing.insertSecretKey(ring, PGPSecretKey.replacePublicKey(secret, unbound)),
			new BcOpenPGPImplementation());
	}

	static Stream<Refusal> refusals()
	{
		Function<OpenPGPKey, String> subkey = OpenPgpSubkeyExpiriesTest::subkeyOf;
		Instant yesterday = NOW.minus(1, ChronoUnit.DAYS);
		return Stream.of(
			new Refusal("a wrong passphrase", () -> protectedKey, key -> key, subkey, NEW_EXPIRY,
				true, UnrecoverableKeyException.class,
				"the passphrase does not open the secret key of"),
			new Refusal("a fingerprint of a key the certificate does not hold", () -> protectedKey,
				key -> key, key -> "0123456789ABCDEF0123456789ABCDEF01234567", NEW_EXPIRY, false,
				InvalidKeyException.class,
				"public.asc holds no key with the fingerprint 0123456789ABCDEF"),
			new Refusal("a secret key file of another key", () -> protectedKey,
				key -> unprotected(), subkey, NEW_EXPIRY, false, InvalidKeyException.class,
				"primary-secret.asc holds no key with the fingerprint"),
			new Refusal("the primary key named as the subkey", () -> protectedKey, key -> key,
				ThrowawayOpenPgpKeys::fingerprintOf, NEW_EXPIRY, false, InvalidKeyException.class,
				"is a primary key, and only the expiry of a subkey is extended here"),
			new Refusal("the day it expires already", () -> protectedKey, key -> key, subkey,
				OLD_EXPIRY, false, InvalidKeyException.class,
				"expires on " + OLD_EXPIRY + ", and " + OLD_EXPIRY + " is not later"),
			new Refusal("a sooner day", () -> protectedKey, key -> key, subkey,
				OLD_EXPIRY.minusSeconds(1), false, InvalidKeyException.class, "is not later"),
			Refusal.of("a subkey that never expires",
				() -> ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE),
				"never expires, so there is nothing to extend"),
			Refusal.of("a revoked subkey",
				() -> ThrowawayOpenPgpKeys.withRevokedSigningSubkey(unprotected(),
					RevocationReasonTags.KEY_RETIRED, yesterday),
				"is revoked: it does not count, whatever its expiry says"),
			Refusal.of("a subkey no signature binds", () -> withoutTheBinding(unprotected()),
				"is not validly bound to its primary key"),
			Refusal.of("a subkey bound this very second", () -> boundAt(NOW),
				"was bound on " + NOW + ", which is not before now, " + NOW),
			Refusal.of("a subkey bound tomorrow, by the clock of this computer",
				() -> boundAt(NOW.plus(1, ChronoUnit.DAYS)), "is the clock of this computer right"),
			Refusal.of("an expired primary key",
				() -> OpenPgpSubkeyRevocationsTest.withPrimaryKeyExpiredAfterADay(unprotected()),
				"has expired on"),
			new Refusal("a primary key taken offline", () -> protectedKey,
				OpenPgpSubkeyRevocationsTest::withAStubOfThePrimaryKey, subkey, NEW_EXPIRY, false,
				InvalidKeyException.class, "holds only a stub of the key"),
			new Refusal("a secret part that belongs to another key",
				OpenPgpSubkeyExpiriesTest::unprotected,
				key -> OpenPgpSubkeyRevocationsTest.withTheSecretPartOf(key, unprotected()), subkey,
				NEW_EXPIRY, false, InvalidKeyException.class,
				"does not belong to its certificate"));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("refusals")
	void extend_refusesWhatCannotBeExtended_andWritesNothing(final Refusal refusal) throws Exception
	{
		OpenPGPKey key = refusal.certificate().make();
		Path certificate = certificateFile(key);
		Path primary = secretKeyFile(refusal.secretKey().of(key));
		String named = refusal.named().apply(key);
		char[] passphrase = refusal.wrongPassphrase()
			? ("another-" + UUID.randomUUID()).toCharArray()
			: PASSPHRASE.clone();

		GeneralSecurityException refused = assertThrows(refusal.refusedWith(),
			() -> OpenPgpSubkeyExpiries.extend(primary, certificate, named, refusal.expires(),
				extendedFile(), passphrase, at(NOW), new BcOpenPGPImplementation()));

		assertTrue(refused.getMessage().contains(refusal.reason()), refused.getMessage());
		assertFalse(Files.exists(extendedFile()), "a refusal leaves no file behind");
	}

	/**
	 * A call that is wrong whatever key is given
	 *
	 * @param name
	 *            the case, as the test report names it
	 * @param leftOut
	 *            how many digits at the start of the fingerprint are not given
	 * @param expires
	 *            the new expiry asked for
	 * @param reason
	 *            a part of the message expected
	 */
	record WrongCall(String name, int leftOut, Instant expires, String reason) {

		@Override
		public String toString()
		{
			return name;
		}
	}

	static Stream<WrongCall> wrongCalls()
	{
		return Stream.of(
			new WrongCall("a key ID", 24, NEW_EXPIRY,
				"name the subkey by its full fingerprint of 40 hex digits"),
			new WrongCall("an expiry of now", 0, NOW,
				"the new expiry " + NOW + " is not after now, " + NOW),
			new WrongCall("an expiry of less than a second from now", 0, NOW.plusMillis(999),
				"is not after now"),
			new WrongCall("an expiry the format cannot say", 0,
				MADE.plusSeconds(LONGEST_VALIDITY_SECONDS + 1),
				MADE.plusSeconds(LONGEST_VALIDITY_SECONDS) + " at the latest"));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("wrongCalls")
	void extend_refusesAWrongCall_andWritesNothing(final WrongCall call) throws Exception
	{
		Path primary = secretKeyFile(protectedKey);
		Path certificate = certificateFile(protectedKey);
		String named = subkeyOf(protectedKey).substring(call.leftOut());

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> OpenPgpSubkeyExpiries.extend(primary, certificate, named, call.expires(),
				extendedFile(), PASSPHRASE.clone(), at(NOW), new BcOpenPGPImplementation()));

		assertTrue(refused.getMessage().contains(call.reason()), refused.getMessage());
		assertFalse(Files.exists(extendedFile()));
	}

	/** No key is known that Bouncy Castle itself refuses there, so a test implementation does */
	@Test
	void extend_passesOnTheImplementationsRefusalToSign_andWritesNothing() throws Exception
	{
		PGPException noSigner = new PGPException("this implementation signs nothing");
		Path primary = secretKeyFile(protectedKey);
		Path certificate = certificateFile(protectedKey);

		InvalidKeyException refused = assertThrows(InvalidKeyException.class,
			() -> OpenPgpSubkeyExpiries.extend(primary, certificate, subkeyOf(protectedKey),
				NEW_EXPIRY, extendedFile(), PASSPHRASE.clone(), at(NOW),
				OpenPgpSubkeyRevocationsTest.signingNothing(noSigner)));

		assertEquals(
			"the primary key " + ThrowawayOpenPgpKeys.fingerprintOf(protectedKey)
				+ " cannot extend the subkey: this implementation signs nothing",
			refused.getMessage());
		assertSame(noSigner, refused.getCause());
		assertFalse(Files.exists(extendedFile()));
	}
}
