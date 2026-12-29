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
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.UnrecoverableKeyException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Stream;

import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPrivateKey;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.api.OpenPGPApi;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPKey.OpenPGPSecretKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;
import org.bouncycastle.openpgp.operator.PGPContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatureCheck;
import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatures;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * {@link OpenPgpSigningSubkeys#make}: the file it writes is read back, and what the new subkey
 * signs is checked by the library's own verifier. Keys are made at run time, and their passphrase
 * is made up per run. That gpg imports the file is measured in
 * {@code SigningSubkeysMadeHereAcceptedByGpgTest}.
 */
class OpenPgpSigningSubkeysTest
{

	private static final OpenPGPApi API = new BcOpenPGPApi();

	private static final String OWNER = "Release Signer <release@example.org>";

	private static final Instant NOW = Instant.now().truncatedTo(ChronoUnit.SECONDS);

	private static final Instant MADE = NOW.minus(30, ChronoUnit.DAYS);

	private static final Instant IN_TWO_YEARS = NOW.plus(730, ChronoUnit.DAYS);

	/**
	 * Handed on only as a copy: Bouncy Castle 1.87 zero-fills the array a key is built with
	 */
	private static final char[] PASSPHRASE = ("throwaway-" + UUID.randomUUID()).toCharArray();

	/**
	 * An Ed25519 primary key that only certifies and an Ed25519 subkey that signs, the secret parts
	 * protected with {@link #PASSPHRASE}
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
			.addUserId(OWNER).build(PASSPHRASE.clone());
	}

	private static Clock now()
	{
		return Clock.fixed(NOW, ZoneOffset.UTC);
	}

	private static String subkeyFingerprintOf(final OpenPGPKey key)
	{
		return key.getKeys().stream().filter(component -> !component.isPrimaryKey())
			.map(OpenPgpSigningSubkeysTest::fingerprintOf).findFirst().orElseThrow();
	}

	private static String fingerprintOf(final OpenPGPComponentKey key)
	{
		return HexFormat.of().withUpperCase().formatHex(key.getPGPPublicKey().getFingerprint());
	}

	private Path secretKeyFile(final OpenPGPKey key) throws IOException
	{
		return Files.writeString(directory.resolve("primary-secret.asc"),
			key.toAsciiArmoredString(), StandardCharsets.US_ASCII);
	}

	private Path subkeyFile()
	{
		return directory.resolve("subkey-secret.asc");
	}

	private OpenPgpSubkeyMade make(final OpenPGPKey key, final SigningSubkeyAlgorithm algorithm)
		throws Exception
	{
		return OpenPgpSigningSubkeys.make(secretKeyFile(key),
			ThrowawayOpenPgpKeys.fingerprintOf(key), subkeyFile(), algorithm, IN_TWO_YEARS,
			PASSPHRASE.clone(), now(), new BcOpenPGPImplementation());
	}

	private OpenPGPKey written() throws IOException
	{
		return API.readKeyOrCertificate()
			.parseKey(Files.readString(subkeyFile(), StandardCharsets.US_ASCII));
	}

	private static OpenPGPSecretKey secretKey(final OpenPGPKey key, final String fingerprint)
	{
		return key.getSecretKeys().values().stream()
			.filter(secret -> fingerprint.equals(fingerprintOf(secret.getPublicKey()))).findFirst()
			.orElseThrow();
	}

	@ParameterizedTest
	@EnumSource(SigningSubkeyAlgorithm.class)
	void make_writesASubkeyThatSigns_andWhoseSignatureCountsForThePrimaryKey(
		final SigningSubkeyAlgorithm algorithm) throws Exception
	{
		OpenPgpSubkeyMade made = make(protectedKey, algorithm);

		Path signed = Files.writeString(directory.resolve("release.zip"), "what is released\n");
		Path signature = directory.resolve("release.zip.asc");
		OpenPgpSigner.signDetached(signed, signature, subkeyFile(), made.subkeyFingerprint(),
			PASSPHRASE.clone(), now());
		Path certificate = Files.writeString(directory.resolve("public.asc"),
			ThrowawayOpenPgpKeys.publicKeyOf(written()), StandardCharsets.US_ASCII);
		OpenPgpSignatureCheck check = OpenPgpSignatures.verifyDetached(signed, signature,
			certificate);
		assertTrue(check.valid(), check.reason());
		assertEquals(made.subkeyFingerprint(), check.signingKeyFingerprint());
		assertEquals(new OpenPgpSubkeyMade(ThrowawayOpenPgpKeys.fingerprintOf(protectedKey),
			made.subkeyFingerprint(), algorithm, NOW, IN_TWO_YEARS), made);
	}

	@Test
	void make_marksTheSubkeyForSigningOnly_andLetsItExpire() throws Exception
	{
		OpenPgpSubkeyMade made = make(protectedKey, SigningSubkeyAlgorithm.RSA4096);

		OpenPGPComponentKey subkey = secretKey(written(), made.subkeyFingerprint()).getPublicKey();
		Date now = Date.from(NOW);
		assertEquals(PublicKeyAlgorithmTags.RSA_GENERAL, subkey.getAlgorithm());
		assertEquals(4096, subkey.getPGPPublicKey().getBitStrength());
		assertEquals(NOW, subkey.getCreationTime().toInstant());
		assertEquals(KeyFlags.SIGN_DATA, subkey.getKeyFlags(now).getFlags());
		assertEquals(IN_TWO_YEARS, subkey.getKeyExpirationDateAt(now).toInstant());
		assertTrue(subkey.isBoundAt(now));
		assertFalse(subkey.isBoundAt(Date.from(IN_TWO_YEARS.plusSeconds(1))));
	}

	/**
	 * The secret part of the primary key stays where it is: the file has its certificate and a stub
	 * in the place of the secret part, and no other subkey
	 */
	@Test
	void make_writesOnlyAStubOfThePrimaryKey_andOnlyTheNewSubkey() throws Exception
	{
		String primary = ThrowawayOpenPgpKeys.fingerprintOf(protectedKey);

		OpenPgpSubkeyMade made = make(protectedKey, SigningSubkeyAlgorithm.ED25519);

		OpenPGPKey written = written();
		assertEquals(List.of(primary, made.subkeyFingerprint()),
			written.getSecretKeys().values().stream()
				.map(secret -> fingerprintOf(secret.getPublicKey()))
				.sorted((one, other) -> Boolean.compare(other.equals(primary), one.equals(primary)))
				.toList());
		assertTrue(secretKey(written, primary).getPGPSecretKey().isPrivateKeyEmpty());
		assertFalse(
			secretKey(written, made.subkeyFingerprint()).getPGPSecretKey().isPrivateKeyEmpty());
		assertEquals(OWNER, written.getPrimaryUserId().getUserId());
	}

	static Stream<OpenPGPKey> primaryKeysWithAndWithoutProtection() throws PGPException
	{
		return Stream.of(protectedKey, ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE));
	}

	@ParameterizedTest
	@MethodSource("primaryKeysWithAndWithoutProtection")
	void make_protectsTheSubkeyWithThePassphrase_alsoWhenThePrimaryKeyIsNot(final OpenPGPKey key)
		throws Exception
	{
		OpenPgpSubkeyMade made = make(key, SigningSubkeyAlgorithm.ED25519);

		OpenPGPSecretKey subkey = secretKey(written(), made.subkeyFingerprint());
		PGPSecretKey protectedPart = subkey.getPGPSecretKey();
		assertTrue(subkey.isLocked());
		assertTrue(subkey.isPassphraseCorrect(PASSPHRASE.clone()));
		assertFalse(subkey.isPassphraseCorrect(("another-" + UUID.randomUUID()).toCharArray()));
		assertEquals(SymmetricKeyAlgorithmTags.AES_256, protectedPart.getKeyEncryptionAlgorithm());
		assertEquals(65_011_712L, protectedPart.getS2K().getIterationCount());
	}

	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void make_givesTheFileToItsOwnerAlone_andLeavesThePrimaryKeysFileAsItWas() throws Exception
	{
		byte[] before = Files.readAllBytes(secretKeyFile(protectedKey));

		make(protectedKey, SigningSubkeyAlgorithm.ED25519);

		assertEquals("rw-------",
			PosixFilePermissions.toString(Files.getPosixFilePermissions(subkeyFile())));
		assertArrayEquals(before, Files.readAllBytes(directory.resolve("primary-secret.asc")));
	}

	@Test
	void make_takesTheFingerprint_asGpgPrintsIt() throws Exception
	{
		String primary = ThrowawayOpenPgpKeys.fingerprintOf(protectedKey);
		String written = String.join(" ", primary.split("(?<=\\G.{4})")).toLowerCase(Locale.ROOT);

		OpenPgpSubkeyMade made = OpenPgpSigningSubkeys.make(secretKeyFile(protectedKey), written,
			subkeyFile(), SigningSubkeyAlgorithm.ED25519, IN_TWO_YEARS, PASSPHRASE.clone());

		assertEquals(primary, made.primaryKeyFingerprint());
	}

	@Test
	void make_neverOverwritesAFile() throws Exception
	{
		Files.writeString(subkeyFile(), "a key that is there already");

		FileAlreadyExistsException refused = assertThrows(FileAlreadyExistsException.class,
			() -> make(protectedKey, SigningSubkeyAlgorithm.ED25519));

		assertTrue(refused.getMessage().contains("is not overwritten"), refused.getMessage());
		assertEquals("a key that is there already", Files.readString(subkeyFile()));
	}

	/** The passphrase given stays the caller's, and every copy made of it is overwritten */
	@Test
	void make_overwritesItsCopiesOfThePassphrase_andNotTheCallersOwn() throws Exception
	{
		char[] given = PASSPHRASE.clone();
		Path primary = secretKeyFile(protectedKey);
		List<Object> overwritten = new ArrayList<>();

		try (SecretCopies.Watch watching = SecretCopies.watch(overwritten::add))
		{
			OpenPgpSigningSubkeys.make(primary, ThrowawayOpenPgpKeys.fingerprintOf(protectedKey),
				subkeyFile(), SigningSubkeyAlgorithm.ED25519, IN_TWO_YEARS, given);
		}

		assertArrayEquals(PASSPHRASE, given);
		assertEquals(2, overwritten.size(), "one copy opens the primary key, one protects");
		for (Object copy : overwritten)
		{
			assertArrayEquals(new char[PASSPHRASE.length], (char[])copy);
		}
	}

	/**
	 * A key that cannot bind a subkey
	 *
	 * @param name
	 *            the case, as the test report names it
	 * @param key
	 *            makes the key whose secret key file is given
	 * @param named
	 *            the fingerprint named as the primary key
	 * @param wrongPassphrase
	 *            whether a passphrase other than the key's is given
	 * @param refusedWith
	 *            the exception expected
	 * @param reason
	 *            a part of the message expected
	 */
	record Refusal(String name, KeyMaker key, Function<OpenPGPKey, String> named,
		boolean wrongPassphrase, Class<? extends GeneralSecurityException> refusedWith,
		String reason) {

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

	static Stream<Refusal> refusals()
	{
		Function<OpenPGPKey, String> primary = ThrowawayOpenPgpKeys::fingerprintOf;
		return Stream.of(
			new Refusal("a wrong passphrase", () -> protectedKey, primary, true,
				UnrecoverableKeyException.class, "the passphrase does not open the secret key of"),
			new Refusal("a fingerprint of a key the file does not hold", () -> protectedKey,
				key -> "0123456789ABCDEF0123456789ABCDEF01234567", false, InvalidKeyException.class,
				"holds no key with the fingerprint"),
			new Refusal("a subkey named as the primary key", () -> protectedKey,
				OpenPgpSigningSubkeysTest::subkeyFingerprintOf, false, InvalidKeyException.class,
				"is a subkey, and only a primary key binds a subkey"),
			new Refusal("a revoked primary key",
				() -> ThrowawayOpenPgpKeys.revoked(
					ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE),
					RevocationReasonTags.KEY_RETIRED, NOW.minus(1, ChronoUnit.DAYS)),
				primary, false, InvalidKeyException.class, "is revoked"),
			new Refusal("a primary key taken offline", () -> withAStubOfThePrimaryKey(protectedKey),
				primary, false, InvalidKeyException.class, "holds only a stub of the key"),
			new Refusal("an RSA key of 1024 bits, which the policy does not accept",
				() -> API.generateKey(PublicKeyPacket.VERSION_4, Date.from(MADE))
					.singletonRSAKey(1024, OWNER).build(),
				primary, false, InvalidKeyException.class,
				"is too weak for the OpenPGP policy to accept: 1024 bits"),
			new Refusal("a secret part that belongs to another key",
				() -> withTheSecretPartOf(
					ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE),
					ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE)),
				primary, false, InvalidKeyException.class, "does not belong to its certificate"));
	}

	private static OpenPGPKey withAStubOfThePrimaryKey(final OpenPGPKey key)
	{
		PGPSecretKey primary = key.getPGPSecretKeyRing().getSecretKey();
		return new OpenPGPKey(PGPSecretKeyRing.insertSecretKey(key.getPGPSecretKeyRing(),
			GnuPgKeyFile.stubOf(primary.getPublicKey())), new BcOpenPGPImplementation());
	}

	/** The key with the secret part of its primary key taken from another key, both unprotected */
	private static OpenPGPKey withTheSecretPartOf(final OpenPGPKey key, final OpenPGPKey another)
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
	void make_refusesAKeyThatCannotBindASubkey_andWritesNothing(final Refusal refusal)
		throws Exception
	{
		OpenPGPKey key = refusal.key().make();
		Path primary = secretKeyFile(key);
		String named = refusal.named().apply(key);
		char[] passphrase = refusal.wrongPassphrase()
			? ("another-" + UUID.randomUUID()).toCharArray()
			: PASSPHRASE.clone();

		GeneralSecurityException refused = assertThrows(refusal.refusedWith(),
			() -> OpenPgpSigningSubkeys.make(primary, named, subkeyFile(),
				SigningSubkeyAlgorithm.ED25519, IN_TWO_YEARS, passphrase));

		assertTrue(refused.getMessage().contains(refusal.reason()), refused.getMessage());
		assertFalse(Files.exists(subkeyFile()), "a refusal leaves no file behind");
	}

	/** No key is known that Bouncy Castle itself refuses there, so a test implementation does */
	@Test
	void make_passesOnTheImplementationsRefusalToSign_andWritesNothing() throws Exception
	{
		PGPException noSigner = new PGPException("this implementation signs nothing");
		OpenPGPImplementation signsNothing = new BcOpenPGPImplementation()
		{
			@Override
			public PGPContentSignerBuilder pgpContentSignerBuilder(final int publicKeyAlgorithm,
				final int hashAlgorithm)
			{
				return (signatureType, privateKey) -> {
					throw noSigner;
				};
			}
		};
		Path primary = secretKeyFile(protectedKey);
		String fingerprint = ThrowawayOpenPgpKeys.fingerprintOf(protectedKey);

		InvalidKeyException refused = assertThrows(InvalidKeyException.class,
			() -> OpenPgpSigningSubkeys.make(primary, fingerprint, subkeyFile(),
				SigningSubkeyAlgorithm.ED25519, IN_TWO_YEARS, PASSPHRASE.clone(), now(),
				signsNothing));

		assertEquals(
			"the primary key " + fingerprint
				+ " cannot bind a new subkey: this implementation signs nothing",
			refused.getMessage());
		assertSame(noSigner, refused.getCause());
		assertFalse(Files.exists(subkeyFile()));
	}

	@ParameterizedTest(name = "{0} seconds after it was made")
	@ValueSource(longs = { 1, 0xFFFFFFFFL })
	void make_takesAnExpiry_theFormatCanSay(final long seconds) throws Exception
	{
		OpenPgpSubkeyMade made = OpenPgpSigningSubkeys.make(secretKeyFile(protectedKey),
			ThrowawayOpenPgpKeys.fingerprintOf(protectedKey), subkeyFile(),
			SigningSubkeyAlgorithm.ED25519, NOW.plusSeconds(seconds), PASSPHRASE.clone(), now(),
			new BcOpenPGPImplementation());

		assertEquals(NOW.plusSeconds(seconds), made.expires());
		assertEquals(NOW.plusSeconds(seconds), secretKey(written(), made.subkeyFingerprint())
			.getPublicKey().getKeyExpirationDateAt(Date.from(NOW)).toInstant());
	}

	@ParameterizedTest(name = "{0} seconds after it was made")
	@ValueSource(longs = { -1, 0, 0x100000000L })
	void make_refusesAnExpiry_theFormatCannotSay(final long seconds) throws Exception
	{
		Path primary = secretKeyFile(protectedKey);
		String fingerprint = ThrowawayOpenPgpKeys.fingerprintOf(protectedKey);

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> OpenPgpSigningSubkeys.make(primary, fingerprint, subkeyFile(),
				SigningSubkeyAlgorithm.ED25519, NOW.plusSeconds(seconds), PASSPHRASE.clone(), now(),
				new BcOpenPGPImplementation()));

		assertEquals("a subkey made at " + NOW + " expires after that and at "
			+ NOW.plusSeconds(0xFFFFFFFFL) + " at the latest, not at " + NOW.plusSeconds(seconds),
			refused.getMessage());
		assertFalse(Files.exists(subkeyFile()));
	}

	@Test
	void make_refusesAnEmptyPassphrase_sinceTheSubkeyWouldLieThereUnprotected() throws Exception
	{
		OpenPGPKey unprotected = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE);
		Path primary = secretKeyFile(unprotected);
		String fingerprint = ThrowawayOpenPgpKeys.fingerprintOf(unprotected);

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> OpenPgpSigningSubkeys.make(primary, fingerprint, subkeyFile(),
				SigningSubkeyAlgorithm.ED25519, IN_TWO_YEARS, new char[0]));

		assertTrue(refused.getMessage().contains("a passphrase is required"), refused.getMessage());
		assertFalse(Files.exists(subkeyFile()));
	}

	@Test
	void make_refusesAPrimaryKeyNamedByItsKeyId() throws Exception
	{
		Path primary = secretKeyFile(protectedKey);
		String keyId = ThrowawayOpenPgpKeys.fingerprintOf(protectedKey).substring(24);

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> OpenPgpSigningSubkeys.make(primary, keyId, subkeyFile(),
				SigningSubkeyAlgorithm.ED25519, IN_TWO_YEARS, PASSPHRASE.clone()));

		assertTrue(refused.getMessage().startsWith("name the primary key by its full fingerprint"),
			refused.getMessage());
	}
}
