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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.UnrecoverableKeyException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.bouncycastle.bcpg.BCPGKey;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPrivateKey;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.api.OpenPGPApi;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;
import org.bouncycastle.openpgp.operator.PGPContentSignerBuilder;
import org.bouncycastle.openpgp.operator.PGPContentVerifierBuilderProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatureCheck;
import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatures;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;

/**
 * {@link OpenPgpSigner#signDetached}: what it writes is checked by the library's own verifier,
 * {@link OpenPgpSignatures#verifyDetached}, against the signer's public key alone. Keys are made at
 * run time, and their passphrase is made up per run. That gpg accepts the signatures as well is
 * measured in {@code SignaturesMadeHereAcceptedByGpgTest}.
 */
class OpenPgpSignerTest
{

	private static final OpenPGPApi API = new BcOpenPGPApi();

	private static final String SIGNER = "Plugin Signer <plugins@example.org>";

	private static final byte[] PLUGIN = "the bytes of a plugin zip\n"
		.getBytes(StandardCharsets.UTF_8);

	/**
	 * What {@link OpenPgpSigner#write(Path, String, String, OpenPgpSigner.Move)} is given to write
	 */
	private static final String ARMORED = "-----BEGIN PGP SIGNATURE-----\n\n-----END PGP SIGNATURE-----\n";

	/** The random part of the name a test hands to the write */
	private static final String RANDOM_PART = "0123456789abcdef";

	private static final Instant NOW = Instant.now().truncatedTo(ChronoUnit.SECONDS);

	private static final Instant MADE = NOW.minus(30, ChronoUnit.DAYS);

	/**
	 * Handed on only as a copy: Bouncy Castle 1.87 zero-fills the array a key is built with
	 */
	private static final char[] PASSPHRASE = ("throwaway-" + UUID.randomUUID()).toCharArray();

	/**
	 * An Ed25519 primary key that only certifies and two Ed25519 subkeys that sign, the secret
	 * parts protected with {@link #PASSPHRASE}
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
			.addUserId(SIGNER).build(PASSPHRASE.clone());
	}

	private static List<String> subkeyFingerprintsOf(final OpenPGPKey key)
	{
		return key.getKeys().stream().filter(component -> !component.isPrimaryKey())
			.map(OpenPgpSignerTest::fingerprintOf).toList();
	}

	private static String fingerprintOf(final OpenPGPComponentKey key)
	{
		return HexFormat.of().withUpperCase().formatHex(key.getPGPPublicKey().getFingerprint());
	}

	private static Clock now()
	{
		return Clock.fixed(NOW, ZoneOffset.UTC);
	}

	private Path plugin() throws IOException
	{
		return Files.write(directory.resolve("checksum-plugin-1.0.0.zip"), PLUGIN);
	}

	private Path secretKeyFile(final OpenPGPKey key) throws IOException
	{
		return Files.writeString(directory.resolve("signer-secret.asc"), key.toAsciiArmoredString(),
			StandardCharsets.US_ASCII);
	}

	private Path publicKeyFile(final OpenPGPKey key) throws IOException
	{
		return Files.writeString(directory.resolve("signer.asc"),
			ThrowawayOpenPgpKeys.publicKeyOf(key), StandardCharsets.US_ASCII);
	}

	private OpenPgpSignatureCheck verified(final Path plugin, final Path signature,
		final OpenPGPKey key) throws IOException
	{
		return OpenPgpSignatures.verifyDetached(plugin, signature, publicKeyFile(key));
	}

	@Test
	void signDetached_writesASignatureByTheNamedSubkey_thatVerifiesAgainstThePublicKey()
		throws Exception
	{
		Path plugin = plugin();
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
		String subkey = subkeyFingerprintsOf(protectedKey).get(0);

		OpenPgpSignatureMade made = OpenPgpSigner.signDetached(plugin, signature,
			secretKeyFile(protectedKey), subkey, PASSPHRASE.clone(), now());
		OpenPgpSignatureCheck check = verified(plugin, signature, protectedKey);

		assertTrue(check.valid(), check.reason());
		assertEquals(subkey, check.signingKeyFingerprint());
		assertEquals(NOW, check.created());
		assertTrue(Files.readString(signature, StandardCharsets.US_ASCII)
			.startsWith("-----BEGIN PGP SIGNATURE-----"), "the signature is armored");
		assertEquals(
			new OpenPgpSignatureMade(ThrowawayOpenPgpKeys.fingerprintOf(protectedKey), subkey, NOW),
			made);
		assertTrue(made.signedBySubkey());
	}

	@Test
	void signDetached_signsWithTheSecondSigningSubkey_whenItIsTheOneNamed() throws Exception
	{
		Path plugin = plugin();
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
		String second = subkeyFingerprintsOf(protectedKey).get(1);

		OpenPgpSigner.signDetached(plugin, signature, secretKeyFile(protectedKey), second,
			PASSPHRASE.clone(), now());
		OpenPgpSignatureCheck check = verified(plugin, signature, protectedKey);

		assertTrue(check.valid(), check.reason());
		assertEquals(second, check.signingKeyFingerprint());
	}

	@Test
	void signDetached_signsWithThePrimaryKey_whenThatSignsItselfAndIsNamed() throws Exception
	{
		OpenPGPKey rsa = ThrowawayOpenPgpKeys.rsaWithoutSubkey(SIGNER, MADE);
		Path plugin = plugin();
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
		String primary = ThrowawayOpenPgpKeys.fingerprintOf(rsa);

		OpenPgpSignatureMade made = OpenPgpSigner.signDetached(plugin, signature,
			secretKeyFile(rsa), primary, new char[0], now());
		OpenPgpSignatureCheck check = verified(plugin, signature, rsa);

		assertTrue(check.valid(), check.reason());
		assertEquals(primary, check.signingKeyFingerprint());
		assertFalse(made.signedBySubkey());
	}

	@ParameterizedTest(name = "the fingerprint written as \"{0}\"")
	@ValueSource(strings = { "as gpg prints it, in groups of four", "in lower case" })
	void signDetached_takesTheFingerprint_inTheFormsGpgShowsIt(final String form) throws Exception
	{
		String subkey = subkeyFingerprintsOf(protectedKey).get(0);
		String written = form.startsWith("as gpg")
			? String.join(" ", subkey.split("(?<=\\G.{4})"))
			: subkey.toLowerCase(Locale.ROOT);
		Path plugin = plugin();
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");

		OpenPgpSignatureMade made = OpenPgpSigner.signDetached(plugin, signature,
			secretKeyFile(protectedKey), written, PASSPHRASE.clone(), now());

		assertEquals(subkey, made.signingKeyFingerprint());
		assertTrue(verified(plugin, signature, protectedKey).valid());
	}

	@Test
	void signDetached_replacesASignatureFileThatIsThere() throws Exception
	{
		Path plugin = plugin();
		Path signature = Files.writeString(directory.resolve("checksum-plugin-1.0.0.zip.asc"),
			"an older signature that no longer matches\n");

		OpenPgpSigner.signDetached(plugin, signature, secretKeyFile(protectedKey),
			subkeyFingerprintsOf(protectedKey).get(0), PASSPHRASE.clone(), now());

		assertTrue(verified(plugin, signature, protectedKey).valid());
	}

	/** The signing leaves the signature beside the file and nothing of its own */
	@Test
	void signDetached_leavesNoFileOfItsOwnBesideTheSignature() throws Exception
	{
		Path plugin = plugin();
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
		Path secretKeyFile = secretKeyFile(protectedKey);

		OpenPgpSigner.signDetached(plugin, signature, secretKeyFile,
			subkeyFingerprintsOf(protectedKey).get(0), PASSPHRASE.clone(), now());

		assertEquals(Set.of(plugin, secretKeyFile, signature), entriesOf(directory));
		assertTrue(verified(plugin, signature, protectedKey).valid());
	}

	/**
	 * A directory where the signature goes cannot be replaced by it: the signing fails, the
	 * directory stays, and nothing of the signing is left behind
	 */
	@Test
	void signDetached_refusesADirectoryAtTheSignaturesName_andLeavesItAsItWas() throws Exception
	{
		Path plugin = plugin();
		Path signature = Files.createDirectory(directory.resolve("checksum-plugin-1.0.0.zip.asc"));
		Path secretKeyFile = secretKeyFile(protectedKey);
		String subkey = subkeyFingerprintsOf(protectedKey).get(0);

		assertThrows(IOException.class, () -> OpenPgpSigner.signDetached(plugin, signature,
			secretKeyFile, subkey, PASSPHRASE.clone(), now()));

		assertTrue(Files.isDirectory(signature, LinkOption.NOFOLLOW_LINKS));
		assertEquals(Set.of(plugin, secretKeyFile, signature), entriesOf(directory));
	}

	/**
	 * The name the signature is written under first does not grow with the signature's: a signature
	 * whose name has 255 bytes, as many as common file systems allow, is written
	 */
	@Test
	void signDetached_writesASignatureWhoseNameHas255Bytes() throws Exception
	{
		Path plugin = plugin();
		String name = "s".repeat(251) + ".asc";
		Path signature = directory.resolve(name);
		Path secretKeyFile = secretKeyFile(protectedKey);
		assertEquals(255, name.getBytes(StandardCharsets.UTF_8).length);

		OpenPgpSigner.signDetached(plugin, signature, secretKeyFile,
			subkeyFingerprintsOf(protectedKey).get(0), PASSPHRASE.clone(), now());

		assertEquals(Set.of(plugin, secretKeyFile, signature), entriesOf(directory));
		assertTrue(verified(plugin, signature, protectedKey).valid());
	}

	/** A signature is public: a new one gets the mode any other new file gets in its directory */
	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void signDetached_givesANewSignatureTheModeOfANewFile() throws Exception
	{
		Path plugin = plugin();
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
		Set<PosixFilePermission> modeOfANewFile = modeOfANewFile();

		OpenPgpSigner.signDetached(plugin, signature, secretKeyFile(protectedKey),
			subkeyFingerprintsOf(protectedKey).get(0), PASSPHRASE.clone(), now());

		assertEquals(modeOfANewFile, Files.getPosixFilePermissions(signature));
	}

	/**
	 * A signature that replaces one only its owner could read gets the mode of a new file too, not
	 * the mode of the one it replaces
	 */
	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void signDetached_givesAReplacingSignatureTheModeOfANewFile_notTheModeOfTheOldOne()
		throws Exception
	{
		Path plugin = plugin();
		Path signature = Files.writeString(directory.resolve("checksum-plugin-1.0.0.zip.asc"),
			"an older signature that no longer matches\n");
		Files.setPosixFilePermissions(signature, Set.of(PosixFilePermission.OWNER_READ));
		Set<PosixFilePermission> modeOfANewFile = modeOfANewFile();

		OpenPgpSigner.signDetached(plugin, signature, secretKeyFile(protectedKey),
			subkeyFingerprintsOf(protectedKey).get(0), PASSPHRASE.clone(), now());

		assertEquals(modeOfANewFile, Files.getPosixFilePermissions(signature));
		assertTrue(verified(plugin, signature, protectedKey).valid());
	}

	/**
	 * The mode a file created now in the test's directory gets: what the umask of this process
	 * leaves of the mode a new file is asked for. The file is removed again
	 */
	private Set<PosixFilePermission> modeOfANewFile() throws IOException
	{
		Path aNewFile = directory.resolve("a-new-file");
		Files.newOutputStream(aNewFile).close();
		Set<PosixFilePermission> mode = Files.getPosixFilePermissions(aNewFile);
		Files.delete(aNewFile);
		return mode;
	}

	/**
	 * The file is written first in the signature's directory, named a dot, the random part and
	 * {@code .partial}; it is removed when the move into place fails, and the failure of the move
	 * is what the caller gets
	 */
	@Test
	void write_removesWhatItWrote_whenTheMoveFails() throws Exception
	{
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
		IOException moveFailed = new IOException("the move failed");

		IOException thrown = assertThrows(IOException.class,
			() -> OpenPgpSigner.write(signature, ARMORED, RANDOM_PART, (written, target) -> {
				assertEquals(directory.resolve("." + RANDOM_PART + ".partial"), written);
				assertTrue(Files.isRegularFile(written, LinkOption.NOFOLLOW_LINKS));
				throw moveFailed;
			}));

		assertSame(moveFailed, thrown);
		assertEquals(Set.of(), entriesOf(directory));
	}

	/**
	 * When the file written first cannot be removed after the move failed either, the caller still
	 * gets the failure of the move, with the failed removal added to it
	 */
	@Test
	void write_addsAFailedRemovalToTheFailureOfTheMove() throws Exception
	{
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
		IOException moveFailed = new IOException("the move failed");

		IOException thrown = assertThrows(IOException.class,
			() -> OpenPgpSigner.write(signature, ARMORED, RANDOM_PART, (written, target) -> {
				Files.delete(written);
				Files.createFile(Files.createDirectory(written).resolve("in-the-way"));
				throw moveFailed;
			}));

		assertSame(moveFailed, thrown);
		assertEquals(1, thrown.getSuppressed().length);
		assertInstanceOf(DirectoryNotEmptyException.class, thrown.getSuppressed()[0]);
	}

	/**
	 * A text that is not ASCII is refused before any file is created, rather than written with a
	 * replacement
	 */
	@Test
	void write_refusesATextThatIsNotAscii_beforeAnyFileIsCreated() throws Exception
	{
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");

		assertThrows(CharacterCodingException.class,
			() -> OpenPgpSigner.write(signature, ARMORED + "\u00e4", RANDOM_PART,
				(written, target) -> fail("nothing was written, so nothing is moved")));

		assertEquals(Set.of(), entriesOf(directory));
	}

	private static Set<Path> entriesOf(final Path directory) throws IOException
	{
		try (Stream<Path> entries = Files.list(directory))
		{
			return entries.collect(Collectors.toSet());
		}
	}

	/**
	 * A key that cannot sign as named
	 *
	 * @param name
	 *            the case, as the test report names it
	 * @param key
	 *            makes the key whose secret key file is given
	 * @param named
	 *            the fingerprint named as the key that signs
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
		Function<OpenPGPKey, String> firstSubkey = key -> subkeyFingerprintsOf(key).get(0);
		return Stream.of(
			new Refusal("a wrong passphrase", () -> protectedKey, firstSubkey, true,
				UnrecoverableKeyException.class, "the passphrase does not open the secret key of"),
			new Refusal("a fingerprint of a key the file does not hold", () -> protectedKey,
				key -> "0123456789ABCDEF0123456789ABCDEF01234567", false, InvalidKeyException.class,
				"holds no key with the fingerprint"),
			new Refusal("a subkey that has expired",
				() -> ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(SIGNER, MADE, MADE,
					24L * 60 * 60),
				firstSubkey, false, InvalidKeyException.class, "has expired on"),
			new Refusal("a revoked subkey",
				() -> ThrowawayOpenPgpKeys.withRevokedSigningSubkey(
					ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(SIGNER, MADE),
					RevocationReasonTags.KEY_RETIRED, NOW.minus(1, ChronoUnit.DAYS)),
				firstSubkey, false, InvalidKeyException.class, "is revoked"),
			new Refusal("a subkey of a revoked primary key",
				() -> ThrowawayOpenPgpKeys.revoked(
					ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(SIGNER, MADE),
					RevocationReasonTags.KEY_RETIRED, NOW.minus(1, ChronoUnit.DAYS)),
				firstSubkey, false, InvalidKeyException.class, "is revoked"),
			new Refusal("a key that has expired and whose first user ID was revoked",
				() -> ThrowawayOpenPgpKeys.ed25519WithARevokedFirstUserId(SIGNER,
					NOW.minus(6 * 365, ChronoUnit.DAYS), NOW.minus(3 * 365, ChronoUnit.DAYS)),
				firstSubkey, false, InvalidKeyException.class, "has expired on"),
			new Refusal("a primary key that only certifies", () -> protectedKey,
				ThrowawayOpenPgpKeys::fingerprintOf, false, InvalidKeyException.class,
				"is not marked for signing"),
			new Refusal("an RSA key of 1024 bits, which the policy does not accept",
				() -> API.generateKey(PublicKeyPacket.VERSION_4, Date.from(MADE))
					.singletonRSAKey(1024, SIGNER).build(),
				ThrowawayOpenPgpKeys::fingerprintOf, false, InvalidKeyException.class,
				"is too weak for the OpenPGP policy to accept: 1024 bits"),
			new Refusal("a secret part that belongs to another key",
				() -> withTheSecretPartOf(
					ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(SIGNER, MADE),
					ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(SIGNER, MADE)),
				firstSubkey, false, InvalidKeyException.class,
				"does not belong to its certificate: the signature it made does not verify"
					+ " with the certificate's key, so it was not written"));
	}

	/**
	 * The key with the secret part of its first signing subkey taken from another key, its
	 * certificate unchanged: a secret key file whose secret part does not belong to its
	 * certificate. Both keys are unprotected
	 */
	private static OpenPGPKey withTheSecretPartOf(final OpenPGPKey key, final OpenPGPKey another)
		throws PGPException
	{
		PGPSecretKey signing = firstSigningSubkeyOf(key);
		BCPGKey anotherSecretPart = firstSigningSubkeyOf(another).extractPrivateKey(null)
			.getPrivateKeyDataPacket();
		PGPSecretKey replaced = new PGPSecretKey(new PGPPrivateKey(signing.getKeyID(),
			signing.getPublicKey().getPublicKeyPacket(), anotherSecretPart), signing.getPublicKey(),
			null, false, null);
		return new OpenPGPKey(PGPSecretKeyRing.insertSecretKey(key.getPGPSecretKeyRing(), replaced),
			new BcOpenPGPImplementation());
	}

	private static PGPSecretKey firstSigningSubkeyOf(final OpenPGPKey key)
	{
		return key.getPGPSecretKeyRing()
			.getSecretKey(HexFormat.of().parseHex(subkeyFingerprintsOf(key).get(0)));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("refusals")
	void signDetached_refusesAKeyThatCannotSign_andWritesNoSignature(final Refusal refusal)
		throws Exception
	{
		OpenPGPKey key = refusal.key().make();
		Path secretKeys = secretKeyFile(key);
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
		char[] passphrase = refusal.wrongPassphrase()
			? ("another-" + UUID.randomUUID()).toCharArray()
			: PASSPHRASE.clone();
		Path plugin = plugin();
		String named = refusal.named().apply(key);

		GeneralSecurityException refused = assertThrows(refusal.refusedWith(), () -> OpenPgpSigner
			.signDetached(plugin, signature, secretKeys, named, passphrase, now()));

		assertTrue(refused.getMessage().contains(refusal.reason()), refused.getMessage());
		assertFalse(Files.exists(signature), "a refused signature leaves no file behind");
	}

	/**
	 * A key that does not count now, named in the refusal for what it is
	 *
	 * @param name
	 *            the case, as the test report names it
	 * @param key
	 *            makes the key whose first signing subkey is named
	 * @param refusal
	 *            the message expected, made from the key
	 */
	record NotCounted(String name, KeyMaker key, Function<OpenPGPKey, String> refusal) {

		@Override
		public String toString()
		{
			return name;
		}
	}

	static Stream<NotCounted> keysThatDoNotCount()
	{
		return Stream.of(
			new NotCounted("a revoked subkey",
				() -> ThrowawayOpenPgpKeys.withRevokedSigningSubkey(
					ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(SIGNER, MADE),
					RevocationReasonTags.KEY_RETIRED, NOW.minus(1, ChronoUnit.DAYS)),
				key -> "the subkey " + subkeyFingerprintsOf(key).get(0) + " is revoked"),
			new NotCounted("a subkey of a revoked primary key",
				() -> ThrowawayOpenPgpKeys.revoked(
					ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(SIGNER, MADE),
					RevocationReasonTags.KEY_RETIRED, NOW.minus(1, ChronoUnit.DAYS)),
				key -> "the primary key " + ThrowawayOpenPgpKeys.fingerprintOf(key)
					+ " is revoked"));
	}

	/**
	 * The refusal names the key that does not count: the subkey when it is the subkey, the primary
	 * key when it is the primary key, each with its own fingerprint
	 */
	@ParameterizedTest(name = "{0}")
	@MethodSource("keysThatDoNotCount")
	void signDetached_namesTheKeyThatDoesNotCount_asThePrimaryKeyOrTheSubkey(
		final NotCounted notCounted) throws Exception
	{
		OpenPGPKey key = notCounted.key().make();
		Path secretKeys = secretKeyFile(key);
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
		Path plugin = plugin();
		String subkey = subkeyFingerprintsOf(key).get(0);

		InvalidKeyException refused = assertThrows(InvalidKeyException.class, () -> OpenPgpSigner
			.signDetached(plugin, signature, secretKeys, subkey, PASSPHRASE.clone(), now()));

		assertEquals(notCounted.refusal().apply(key), refused.getMessage());
		assertFalse(Files.exists(signature), "a refused signature leaves no file behind");
	}

	/**
	 * What the implementation of OpenPGP still refuses once every check has passed is handed on as
	 * a refusal of the key, with the implementation's own words. No key is known that Bouncy
	 * Castle's own implementation refuses there, so a test implementation does
	 */
	@Test
	void signDetached_passesOnTheImplementationsRefusalToSign_andWritesNoSignature()
		throws Exception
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
		Path plugin = plugin();
		Path secretKeys = secretKeyFile(protectedKey);
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
		String subkey = subkeyFingerprintsOf(protectedKey).get(0);

		InvalidKeyException refused = assertThrows(InvalidKeyException.class,
			() -> OpenPgpSigner.signDetached(plugin, signature, secretKeys, subkey,
				PASSPHRASE.clone(), now(), signsNothing));

		assertEquals("the key " + subkey + " cannot sign: this implementation signs nothing",
			refused.getMessage());
		assertSame(noSigner, refused.getCause());
		assertFalse(Files.exists(signature), "a refused signature leaves no file behind");
	}

	/**
	 * A signature that cannot be checked is not written either: the check before writing is the
	 * only thing that ties the secret part to the certificate. The test implementation checks the
	 * key's own binding signatures as Bouncy Castle does and refuses every check once it has signed
	 */
	@Test
	void signDetached_passesOnTheImplementationsRefusalToCheckTheSignature_andWritesNoSignature()
		throws Exception
	{
		PGPException noVerifier = new PGPException("this implementation checks nothing it signed");
		OpenPGPImplementation checksNothingItSigned = new BcOpenPGPImplementation()
		{
			private boolean signerBuilt;

			@Override
			public PGPContentSignerBuilder pgpContentSignerBuilder(final int publicKeyAlgorithm,
				final int hashAlgorithm)
			{
				signerBuilt = true;
				return super.pgpContentSignerBuilder(publicKeyAlgorithm, hashAlgorithm);
			}

			@Override
			public PGPContentVerifierBuilderProvider pgpContentVerifierBuilderProvider()
			{
				PGPContentVerifierBuilderProvider verifiers = super.pgpContentVerifierBuilderProvider();
				return (keyAlgorithm, hashAlgorithm) -> {
					if (signerBuilt)
					{
						throw noVerifier;
					}
					return verifiers.get(keyAlgorithm, hashAlgorithm);
				};
			}
		};
		Path plugin = plugin();
		Path secretKeys = secretKeyFile(protectedKey);
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
		String subkey = subkeyFingerprintsOf(protectedKey).get(0);

		InvalidKeyException refused = assertThrows(InvalidKeyException.class,
			() -> OpenPgpSigner.signDetached(plugin, signature, secretKeys, subkey,
				PASSPHRASE.clone(), now(), checksNothingItSigned));

		assertEquals("the signature of the key " + subkey
			+ " cannot be checked with its certificate: this implementation checks nothing it signed",
			refused.getMessage());
		assertSame(noVerifier, refused.getCause());
		assertFalse(Files.exists(signature), "a signature that was not checked is not written");
	}

	/**
	 * A file is read twice, for the signature and for its check. When something writes to it in
	 * between, the check fails, and the reason is the file, not the key: the test implementation
	 * writes to it once the signature is made and before it is checked
	 */
	@ParameterizedTest(name = "{0}")
	@MethodSource("changesOfAFile")
	void signDetached_saysThatTheFileChanged_whenItDoesWhileItIsSigned(final String change,
		final byte[] changed) throws Exception
	{
		Path plugin = plugin();
		Path secretKeys = secretKeyFile(protectedKey);
		Path signature = Files.writeString(directory.resolve("checksum-plugin-1.0.0.zip.asc"),
			"an older signature");
		String subkey = subkeyFingerprintsOf(protectedKey).get(0);

		IOException refused = assertThrows(IOException.class,
			() -> OpenPgpSigner.signDetached(plugin, signature, secretKeys, subkey,
				PASSPHRASE.clone(), now(), writingBeforeTheCheck(plugin, changed)));

		assertEquals(
			plugin + " changed while it was signed, so its signature was not written: sign it"
				+ " again once nothing writes to it any more",
			refused.getMessage());
		assertEquals("an older signature", Files.readString(signature));
	}

	static Stream<Arguments> changesOfAFile()
	{
		byte[] sameLength = PLUGIN.clone();
		sameLength[0]++;
		return Stream.of(Arguments.of("a byte is another, the length the same", sameLength),
			Arguments.of("bytes are added", Arrays.copyOf(PLUGIN, PLUGIN.length + 1)),
			Arguments.of("the last byte is gone", Arrays.copyOf(PLUGIN, PLUGIN.length - 1)),
			Arguments.of("nothing is left", new byte[0]));
	}

	/**
	 * Bouncy Castle's implementation, which writes to the file when it is asked for the first
	 * verifier after a signer: the one that checks the signature just made
	 */
	private static OpenPGPImplementation writingBeforeTheCheck(final Path file,
		final byte[] content)
	{
		return new BcOpenPGPImplementation()
		{
			private boolean signerBuilt;

			@Override
			public PGPContentSignerBuilder pgpContentSignerBuilder(final int publicKeyAlgorithm,
				final int hashAlgorithm)
			{
				signerBuilt = true;
				return super.pgpContentSignerBuilder(publicKeyAlgorithm, hashAlgorithm);
			}

			@Override
			public PGPContentVerifierBuilderProvider pgpContentVerifierBuilderProvider()
			{
				PGPContentVerifierBuilderProvider verifiers = super.pgpContentVerifierBuilderProvider();
				return (keyAlgorithm, hashAlgorithm) -> {
					if (signerBuilt)
					{
						write(file, content);
					}
					return verifiers.get(keyAlgorithm, hashAlgorithm);
				};
			}
		};
	}

	private static void write(final Path file, final byte[] content)
	{
		try
		{
			Files.write(file, content);
		}
		catch (IOException notWritten)
		{
			throw new UncheckedIOException(notWritten);
		}
	}

	@ParameterizedTest(name = "a key named by \"{0}\"")
	@ValueSource(strings = { "its key ID of sixteen hex digits", "something that is no hex" })
	void signDetached_refusesAKeyNotNamedByItsFullFingerprint(final String form) throws Exception
	{
		String subkey = subkeyFingerprintsOf(protectedKey).get(0);
		String named = form.startsWith("its key ID") ? subkey.substring(24) : "plugin key";
		Path plugin = plugin();
		Path secretKeys = secretKeyFile(protectedKey);
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> OpenPgpSigner.signDetached(plugin, signature, secretKeys, named,
				PASSPHRASE.clone(), now()));

		assertTrue(refused.getMessage().contains("full fingerprint of 40 hex digits"),
			refused.getMessage());
		assertFalse(Files.exists(signature));
	}

	@Test
	void signDetached_refusesAKeyFileWithoutASecretKey() throws Exception
	{
		Path plugin = plugin();
		Path publicOnly = publicKeyFile(protectedKey);
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
		String subkey = subkeyFingerprintsOf(protectedKey).get(0);

		IOException refused = assertThrows(IOException.class, () -> OpenPgpSigner
			.signDetached(plugin, signature, publicOnly, subkey, PASSPHRASE.clone(), now()));

		assertTrue(refused.getMessage().contains("holds no OpenPGP secret key"),
			refused.getMessage());
		assertFalse(Files.exists(signature));
	}

	@Test
	void signDetached_refusesASecretKeyFileThatCannotBeRead() throws Exception
	{
		Path plugin = plugin();
		Path unreadable = Files.writeString(directory.resolve("signer-secret.asc"),
			"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nnot a key at all\n"
				+ "-----END PGP PRIVATE KEY BLOCK-----\n");
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
		String subkey = subkeyFingerprintsOf(protectedKey).get(0);

		IOException refused = assertThrows(IOException.class, () -> OpenPgpSigner
			.signDetached(plugin, signature, unreadable, subkey, PASSPHRASE.clone(), now()));

		assertTrue(refused.getMessage().contains("holds no OpenPGP secret key that can be read"),
			refused.getMessage());
		assertFalse(Files.exists(signature));
	}

	@Test
	void signDetached_refusesASecretKeyFileLargerThanAKeyFileIs() throws Exception
	{
		Path plugin = plugin();
		Path tooLarge = Files.write(directory.resolve("signer-secret.asc"),
			new byte[1024 * 1024 + 1]);
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
		String subkey = subkeyFingerprintsOf(protectedKey).get(0);

		IOException refused = assertThrows(IOException.class, () -> OpenPgpSigner
			.signDetached(plugin, signature, tooLarge, subkey, PASSPHRASE.clone(), now()));

		assertTrue(refused.getMessage().contains("more than a secret key file is read with"),
			refused.getMessage());
		assertFalse(Files.exists(signature));
	}

	/**
	 * A secret key file of exactly the largest size is read, not refused for its size: what it
	 * holds decides, here that it holds no key
	 */
	@Test
	void signDetached_readsASecretKeyFileOfExactlyTheLargestSize() throws Exception
	{
		Path plugin = plugin();
		Path largest = Files.write(directory.resolve("signer-secret.asc"), new byte[1024 * 1024]);
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
		String subkey = subkeyFingerprintsOf(protectedKey).get(0);

		IOException refused = assertThrows(IOException.class, () -> OpenPgpSigner
			.signDetached(plugin, signature, largest, subkey, PASSPHRASE.clone(), now()));

		assertFalse(refused.getMessage().contains("more than a secret key file is read with"),
			refused.getMessage());
		assertTrue(refused.getMessage().contains("holds no OpenPGP secret key"),
			refused.getMessage());
		assertFalse(Files.exists(signature));
	}

	@Test
	void signDetached_refusesAFileToSignThatIsNotThere() throws Exception
	{
		Path missing = directory.resolve("no-such-plugin.zip");
		Path secretKeys = secretKeyFile(protectedKey);
		Path signature = directory.resolve("no-such-plugin.zip.asc");
		String subkey = subkeyFingerprintsOf(protectedKey).get(0);

		IOException refused = assertThrows(IOException.class, () -> OpenPgpSigner
			.signDetached(missing, signature, secretKeys, subkey, PASSPHRASE.clone(), now()));

		assertTrue(refused.getMessage().contains("is not a file"), refused.getMessage());
		assertFalse(Files.exists(signature));
	}
}
