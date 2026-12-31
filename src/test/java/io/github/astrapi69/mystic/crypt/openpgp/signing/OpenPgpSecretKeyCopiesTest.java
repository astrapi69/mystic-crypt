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
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.stream.Stream;

import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPApi;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPKey.OpenPGPSecretKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;
import org.bouncycastle.openpgp.operator.PGPDigestCalculatorProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatureCheck;
import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatures;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * {@link OpenPgpSecretKeyCopies#copy}: the file it writes is read back, and what a copied key signs
 * is checked by the library's own verifier. Keys are made at run time, and their passphrases are
 * made up per run. That gpg imports a copy is measured in {@code SecretKeyCopiesTakenByGpgTest}.
 */
class OpenPgpSecretKeyCopiesTest
{

	private static final OpenPGPApi API = new BcOpenPGPApi();

	private static final String OWNER = "Release Signer <release@example.org>";

	private static final Instant MADE = Instant.now().truncatedTo(ChronoUnit.SECONDS).minus(30,
		ChronoUnit.DAYS);

	/**
	 * Handed on only as a copy: Bouncy Castle 1.87 zero-fills the array a key is built with
	 */
	private static final char[] PASSPHRASE = ("throwaway-" + UUID.randomUUID()).toCharArray();

	private static final char[] COPY_PASSPHRASE = ("copy-" + UUID.randomUUID()).toCharArray();

	/**
	 * A key of the shape of a release key, its secret parts protected with {@link #PASSPHRASE}: a
	 * primary key, a subkey that encrypts and one that signs
	 */
	private static OpenPGPKey releaseKey;

	private static String primary;

	private static String encrypting;

	private static String signing;

	@TempDir
	Path directory;

	@BeforeAll
	static void makeTheKey() throws Exception
	{
		releaseKey = API.generateKey(PublicKeyPacket.VERSION_4, Date.from(MADE))
			.withPrimaryKey(generator -> generator.generateLegacyEd25519KeyPair())
			.addEncryptionSubkey(generator -> generator.generateLegacyX25519KeyPair())
			.addSigningSubkey(generator -> generator.generateLegacyEd25519KeyPair())
			.addUserId(OWNER).build(PASSPHRASE.clone());
		primary = ThrowawayOpenPgpKeys.fingerprintOf(releaseKey);
		signing = signingSubkeyOf(releaseKey);
		encrypting = secretKeysOf(releaseKey).stream()
			.filter(fingerprint -> !List.of(primary, signing).contains(fingerprint)).findFirst()
			.orElseThrow();
	}

	private static String signingSubkeyOf(final OpenPGPKey key)
	{
		return fingerprintOf(key.getSigningKeys().stream()
			.filter(component -> !component.isPrimaryKey()).findFirst().orElseThrow());
	}

	private static String fingerprintOf(final OpenPGPComponentKey key)
	{
		return HexFormat.of().withUpperCase().formatHex(key.getPGPPublicKey().getFingerprint());
	}

	private static List<String> secretKeysOf(final OpenPGPKey key)
	{
		return key.getSecretKeys().values().stream()
			.map(secret -> fingerprintOf(secret.getPublicKey())).toList();
	}

	private static OpenPGPSecretKey secretKey(final OpenPGPKey key, final String fingerprint)
	{
		return key.getSecretKeys().values().stream()
			.filter(secret -> fingerprint.equals(fingerprintOf(secret.getPublicKey()))).findFirst()
			.orElseThrow();
	}

	private Path secretKeyFile(final OpenPGPKey key) throws IOException
	{
		return Files.writeString(directory.resolve("secret.asc"), key.toAsciiArmoredString(),
			StandardCharsets.US_ASCII);
	}

	private Path copyFile()
	{
		return directory.resolve("copy.asc");
	}

	private OpenPgpSecretKeysCopied copy(final OpenPGPKey key, final String... fingerprints)
		throws Exception
	{
		return OpenPgpSecretKeyCopies.copy(secretKeyFile(key), List.of(fingerprints), copyFile(),
			PASSPHRASE.clone(), COPY_PASSPHRASE.clone());
	}

	private OpenPgpSecretKeysCopied copyWith(final Path publicKeyFile, final OpenPGPKey key,
		final String... fingerprints) throws Exception
	{
		return OpenPgpSecretKeyCopies.copy(secretKeyFile(key), publicKeyFile, List.of(fingerprints),
			copyFile(), PASSPHRASE.clone(), COPY_PASSPHRASE.clone());
	}

	private Path publicKeyFile(final OpenPGPCertificate key) throws IOException
	{
		return Files.writeString(directory.resolve("public.asc"), key.toAsciiArmoredString(),
			StandardCharsets.US_ASCII);
	}

	private static int signaturesOn(final OpenPGPSecretKey key)
	{
		int signatures = 0;
		for (Iterator<PGPSignature> each = key.getPGPSecretKey().getPublicKey()
			.getSignatures(); each.hasNext(); each.next())
		{
			signatures++;
		}
		return signatures;
	}

	private OpenPGPKey written() throws IOException
	{
		return API.readKeyOrCertificate()
			.parseKey(Files.readString(copyFile(), StandardCharsets.US_ASCII));
	}

	private static void assertProtectedWithTheCopysPassphraseAlone(final OpenPGPSecretKey secret)
	{
		PGPSecretKey protectedPart = secret.getPGPSecretKey();
		assertTrue(secret.isPassphraseCorrect(COPY_PASSPHRASE.clone()));
		assertFalse(secret.isPassphraseCorrect(PASSPHRASE.clone()));
		assertEquals(SymmetricKeyAlgorithmTags.AES_256, protectedPart.getKeyEncryptionAlgorithm());
		assertEquals(65_011_712L, protectedPart.getS2K().getIterationCount());
	}

	@Test
	void copy_ofThePrimaryKey_holdsNoSubkey() throws Exception
	{
		OpenPgpSecretKeysCopied copied = copy(releaseKey, primary);

		OpenPGPKey written = written();
		assertEquals(new OpenPgpSecretKeysCopied(primary, List.of(primary)), copied);
		assertEquals(List.of(primary), secretKeysOf(written));
		assertProtectedWithTheCopysPassphraseAlone(secretKey(written, primary));
		assertEquals(OWNER, written.getPrimaryUserId().getUserId());
	}

	/** The shape of a copy for a build server: it signs releases, and nothing else can be done */
	@Test
	void copy_ofTheSigningSubkey_signs_andHoldsOnlyAStubOfThePrimaryKey() throws Exception
	{
		OpenPgpSecretKeysCopied copied = copy(releaseKey, signing);

		OpenPGPKey written = written();
		assertEquals(new OpenPgpSecretKeysCopied(primary, List.of(signing)), copied);
		assertEquals(List.of(primary, signing), secretKeysOf(written));
		assertTrue(secretKey(written, primary).getPGPSecretKey().isPrivateKeyEmpty());
		assertProtectedWithTheCopysPassphraseAlone(secretKey(written, signing));
		Path signed = Files.writeString(directory.resolve("release.zip"), "what is released\n");
		Path signature = directory.resolve("release.zip.asc");
		OpenPgpSigner.signDetached(signed, signature, copyFile(), signing, COPY_PASSPHRASE.clone());
		OpenPgpSignatureCheck check = OpenPgpSignatures.verifyDetached(signed, signature,
			Files.writeString(directory.resolve("public.asc"),
				ThrowawayOpenPgpKeys.publicKeyOf(releaseKey), StandardCharsets.US_ASCII));
		assertTrue(check.valid(), check.reason());
		assertEquals(signing, check.signingKeyFingerprint());
	}

	/**
	 * The order of the file counts, not the one the keys are named in, and a key named twice is one
	 */
	@Test
	void copy_ofSeveralKeys_holdsEachOnce_inTheOrderOfTheFile() throws Exception
	{
		OpenPgpSecretKeysCopied copied = copy(releaseKey, encrypting, primary, encrypting);

		OpenPGPKey written = written();
		assertEquals(List.of(primary, encrypting), copied.copiedFingerprints());
		assertEquals(List.of(primary, encrypting), secretKeysOf(written));
		assertProtectedWithTheCopysPassphraseAlone(secretKey(written, primary));
		assertProtectedWithTheCopysPassphraseAlone(secretKey(written, encrypting));
	}

	@Test
	void copy_protectsAKeyThatWasNotProtected() throws Exception
	{
		OpenPGPKey unprotected = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE);
		String fingerprint = ThrowawayOpenPgpKeys.fingerprintOf(unprotected);

		copy(unprotected, fingerprint);

		assertProtectedWithTheCopysPassphraseAlone(secretKey(written(), fingerprint));
	}

	@Test
	void copy_takesARevokedKeyToo() throws Exception
	{
		OpenPGPKey revoked = ThrowawayOpenPgpKeys.revoked(
			ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE),
			RevocationReasonTags.KEY_RETIRED, MADE.plus(1, ChronoUnit.DAYS));
		String fingerprint = ThrowawayOpenPgpKeys.fingerprintOf(revoked);

		copy(revoked, fingerprint);

		OpenPGPKey written = written();
		assertProtectedWithTheCopysPassphraseAlone(secretKey(written, fingerprint));
		assertFalse(written.getPrimaryKey().isBoundAt(new Date()), "it is still revoked");
	}

	/** The secret key file is from before the extension, as the one on an offline medium is */
	@Test
	void copy_takesTheLaterExpiryFromThePublicKey_soThatTheSubkeySignsAgain() throws Exception
	{
		OpenPGPKey expired = ThrowawayOpenPgpKeys.ed25519WithExpiringSubkeys(OWNER, MADE,
			PASSPHRASE, Duration.ofDays(10).toSeconds());
		String subkey = secretKeysOf(expired).getLast();
		Instant newExpiry = MADE.plus(400, ChronoUnit.DAYS);
		Path extended = directory.resolve("extended.asc");
		OpenPgpSubkeyExpiries.extend(secretKeyFile(expired), publicKeyFile(expired.toCertificate()),
			subkey, newExpiry, extended, PASSPHRASE.clone());

		OpenPgpSecretKeysCopied copied = copyWith(extended, expired, subkey);

		assertEquals(new OpenPgpSecretKeysCopied(ThrowawayOpenPgpKeys.fingerprintOf(expired),
			List.of(subkey)), copied);
		OpenPGPSecretKey written = secretKey(written(), subkey);
		assertProtectedWithTheCopysPassphraseAlone(written);
		assertEquals(Date.from(newExpiry),
			written.getPublicKey().getKeyExpirationDateAt(new Date()));
		Path signed = Files.writeString(directory.resolve("release.zip"), "what is released\n");
		Path signature = directory.resolve("release.zip.asc");
		OpenPgpSigner.signDetached(signed, signature, copyFile(), subkey, COPY_PASSPHRASE.clone());
		OpenPgpSignatureCheck check = OpenPgpSignatures.verifyDetached(signed, signature, extended);
		assertTrue(check.valid(), check.reason());
	}

	@Test
	void copy_takesARevocationFromThePublicKey_intoTheStubOfThePrimaryKeyToo() throws Exception
	{
		OpenPGPKey key = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE);
		OpenPGPKey revoked = ThrowawayOpenPgpKeys.revoked(key, RevocationReasonTags.KEY_RETIRED,
			MADE.plus(1, ChronoUnit.DAYS));

		copyWith(publicKeyFile(revoked.toCertificate()), key, signingSubkeyOf(key));

		OpenPGPKey written = written();
		assertTrue(secretKey(written, ThrowawayOpenPgpKeys.fingerprintOf(key)).getPGPSecretKey()
			.isPrivateKeyEmpty());
		assertFalse(written.getPrimaryKey().isBoundAt(new Date()), "the copy says it is revoked");
	}

	@Test
	void copy_keepsWhatOnlyTheSecretKeyFileSays_whenThePublicKeyIsOlder() throws Exception
	{
		OpenPGPKey key = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE);
		String subkey = signingSubkeyOf(key);
		OpenPGPKey revoked = ThrowawayOpenPgpKeys.withRevokedSigningSubkey(key,
			RevocationReasonTags.KEY_SUPERSEDED, MADE.plus(1, ChronoUnit.DAYS));

		copyWith(publicKeyFile(key.toCertificate()), revoked, subkey);

		assertFalse(secretKey(written(), subkey).getPublicKey().isBoundAt(new Date()),
			"the subkey is still revoked");
	}

	@Test
	void copy_holdsEachSignatureOnce_whenBothFilesSayTheSame() throws Exception
	{
		copyWith(publicKeyFile(releaseKey.toCertificate()), releaseKey, primary, signing);

		OpenPGPKey written = written();
		assertEquals(signaturesOn(secretKey(releaseKey, primary)),
			signaturesOn(secretKey(written, primary)));
		assertEquals(1, signaturesOn(secretKey(written, signing)), "its binding");
	}

	@Test
	void copy_refusesThePublicKeyOfAnotherKey_andWritesNothing() throws Exception
	{
		Path another = publicKeyFile(
			ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER, MADE).toCertificate());

		InvalidKeyException refused = assertThrows(InvalidKeyException.class,
			() -> copyWith(another, releaseKey, signing));

		assertEquals(another + " holds no key with the fingerprint " + primary,
			refused.getMessage());
		assertFalse(Files.exists(copyFile()));
	}

	@Test
	void copy_refusesAPublicKeyWithoutTheSubkey_andWritesNothing() throws Exception
	{
		Path older = publicKeyFile(new OpenPGPCertificate(
			PGPPublicKeyRing.removePublicKey(releaseKey.getPGPPublicKeyRing(),
				secretKey(releaseKey, signing).getPGPSecretKey().getPublicKey()),
			new BcOpenPGPImplementation()));

		InvalidKeyException refused = assertThrows(InvalidKeyException.class,
			() -> copyWith(older, releaseKey, primary, signing));

		assertEquals(older + " does not hold " + signing
			+ ": the public key is older than what is to be copied", refused.getMessage());
		assertFalse(Files.exists(copyFile()));
	}

	@Test
	void copy_takesTheFingerprint_asGpgPrintsIt() throws Exception
	{
		String printed = String.join(" ", signing.split("(?<=\\G.{4})")).toLowerCase(Locale.ROOT);

		assertEquals(List.of(signing), copy(releaseKey, printed).copiedFingerprints());
	}

	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void copy_givesTheFileToItsOwnerAlone_andLeavesTheFileItReadsAsItWas() throws Exception
	{
		byte[] before = Files.readAllBytes(secretKeyFile(releaseKey));

		copy(releaseKey, signing);

		assertEquals("rw-------",
			PosixFilePermissions.toString(Files.getPosixFilePermissions(copyFile())));
		assertArrayEquals(before, Files.readAllBytes(directory.resolve("secret.asc")));
	}

	@Test
	void copy_neverOverwritesAFile() throws Exception
	{
		Files.writeString(copyFile(), "a key that is there already");

		assertThrows(FileAlreadyExistsException.class, () -> copy(releaseKey, signing));

		assertEquals("a key that is there already", Files.readString(copyFile()));
	}

	/** The passphrases given stay the caller's, and every copy made of them is overwritten */
	@Test
	void copy_overwritesItsCopiesOfThePassphrases_andNotTheCallersOwn() throws Exception
	{
		char[] given = PASSPHRASE.clone();
		char[] givenForTheCopy = COPY_PASSPHRASE.clone();
		Path secret = secretKeyFile(releaseKey);
		List<Object> overwritten = new ArrayList<>();

		try (SecretCopies.Watch _ = SecretCopies.watch(overwritten::add))
		{
			OpenPgpSecretKeyCopies.copy(secret, List.of(signing), copyFile(), given,
				givenForTheCopy);
		}

		assertArrayEquals(PASSPHRASE, given);
		assertArrayEquals(COPY_PASSPHRASE, givenForTheCopy);
		assertEquals(2, overwritten.size(), "one opens the key, one protects the copy");
		for (Object copy : overwritten)
		{
			assertArrayEquals(new char[((char[])copy).length], (char[])copy);
		}
	}

	/**
	 * Keys that cannot be copied
	 *
	 * @param name
	 *            the case, as the test report names it
	 * @param key
	 *            the key whose secret key file is given
	 * @param named
	 *            the fingerprints named
	 * @param passphrase
	 *            the passphrase given
	 * @param refusedWith
	 *            the exception expected
	 * @param reason
	 *            a part of the message expected
	 */
	record Refusal(String name, OpenPGPKey key, List<String> named, char[] passphrase,
		Class<? extends GeneralSecurityException> refusedWith, String reason) {

		@Override
		public String toString()
		{
			return name;
		}
	}

	static Stream<Refusal> refusals()
	{
		String unknown = "0123456789ABCDEF0123456789ABCDEF01234567";
		OpenPGPKey offline = new OpenPGPKey(
			PGPSecretKeyRing.insertSecretKey(releaseKey.getPGPSecretKeyRing(),
				GnuPgKeyFile
					.stubOf(releaseKey.getPGPSecretKeyRing().getSecretKey().getPublicKey())),
			new BcOpenPGPImplementation());
		return Stream.of(
			new Refusal("a wrong passphrase", releaseKey, List.of(signing),
				("another-" + UUID.randomUUID()).toCharArray(), UnrecoverableKeyException.class,
				"the passphrase does not open the secret key of " + signing),
			new Refusal("a key the file does not hold", releaseKey, List.of(unknown), PASSPHRASE,
				InvalidKeyException.class, "holds no key with the fingerprint " + unknown),
			new Refusal("a second key that is not one of the same primary key", releaseKey,
				List.of(signing, unknown), PASSPHRASE, InvalidKeyException.class,
				"does not hold " + unknown + " as a key of the same primary key as " + signing),
			new Refusal("a primary key taken offline", offline, List.of(signing, primary),
				PASSPHRASE, InvalidKeyException.class, "holds only a stub of the key " + primary));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("refusals")
	void copy_refusesAKeyThatCannotBeCopied_andWritesNothing(final Refusal refusal) throws Exception
	{
		Path secret = secretKeyFile(refusal.key());

		GeneralSecurityException refused = assertThrows(refusal.refusedWith(),
			() -> OpenPgpSecretKeyCopies.copy(secret, refusal.named(), copyFile(),
				refusal.passphrase().clone(), COPY_PASSPHRASE.clone()));

		assertTrue(refused.getMessage().contains(refusal.reason()), refused.getMessage());
		assertFalse(Files.exists(copyFile()), "a refusal leaves no file behind");
	}

	/** No key is known that Bouncy Castle itself refuses there, so a test implementation does */
	@Test
	void copy_passesOnTheImplementationsRefusalToProtect_andWritesNothing() throws Exception
	{
		PGPException noProtection = new PGPException("this implementation protects nothing");
		OpenPGPImplementation protectsNothing = new BcOpenPGPImplementation()
		{
			@Override
			public PGPDigestCalculatorProvider pgpDigestCalculatorProvider() throws PGPException
			{
				throw noProtection;
			}
		};
		Path secret = secretKeyFile(releaseKey);

		InvalidKeyException refused = assertThrows(InvalidKeyException.class,
			() -> OpenPgpSecretKeyCopies.copy(secret, List.of(signing), copyFile(),
				PASSPHRASE.clone(), COPY_PASSPHRASE.clone(), protectsNothing));

		assertEquals(
			"the key " + signing + " cannot be copied: this implementation protects nothing",
			refused.getMessage());
		assertSame(noProtection, refused.getCause());
		assertFalse(Files.exists(copyFile()));
	}

	@Test
	void copy_refusesAnEmptyPassphraseOfTheCopy_sinceTheKeyWouldLieThereUnprotected()
		throws Exception
	{
		Path secret = secretKeyFile(releaseKey);

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> OpenPgpSecretKeyCopies.copy(secret, List.of(signing), copyFile(),
				PASSPHRASE.clone(), new char[0]));

		assertTrue(refused.getMessage().contains("a passphrase of the copy is required"),
			refused.getMessage());
		assertFalse(Files.exists(copyFile()));
	}

	@Test
	void copy_withThePublicKey_refusesAnEmptyPassphraseOfTheCopyToo() throws Exception
	{
		Path secret = secretKeyFile(releaseKey);
		Path publicKey = publicKeyFile(releaseKey.toCertificate());

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> OpenPgpSecretKeyCopies.copy(secret, publicKey, List.of(signing), copyFile(),
				PASSPHRASE.clone(), new char[0]));

		assertTrue(refused.getMessage().contains("a passphrase of the copy is required"),
			refused.getMessage());
		assertFalse(Files.exists(copyFile()));
	}

	@Test
	void copy_refusesToCopyNothing() throws Exception
	{
		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> copy(releaseKey));

		assertEquals("name at least one key to copy", refused.getMessage());
	}

	@Test
	void copy_refusesAKeyNamedByItsKeyId() throws Exception
	{
		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> copy(releaseKey, signing.substring(24)));

		assertTrue(refused.getMessage().startsWith("name each key by its full fingerprint"),
			refused.getMessage());
	}
}
