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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.bcpg.BCPGKey;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.RSAPublicBCPGKey;
import org.bouncycastle.gpg.KeyGripCalculator;
import org.bouncycastle.gpg.SExpression;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider;
import org.bouncycastle.operator.OperatorCreationException;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.api.extension.TestWatcher;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.crypt.data.factory.CertFactory;
import io.github.astrapi69.crypt.data.factory.KeyPairFactory;
import io.github.astrapi69.crypt.data.key.writer.CertificateWriter;
import io.github.astrapi69.mystic.crypt.gnupg.ThrowawayGnuPgHome.ListedKey;

/**
 * {@link GnuPgHome} reads GnuPG homes that gpg itself wrote, and every answer is measured against
 * what gpg says about the same home.
 * <p>
 * The home holds four certificates: one shaped like the release key (an RSA primary key that signs
 * and certifies and is offline, an encryption subkey and a signing subkey that expires, both
 * present), an Ed25519 key with a Curve25519 subkey whose revocation certificate was removed, an
 * Ed25519 key without a passphrase whose revocation certificate is another key's, a certificate
 * imported without any secret part and a NIST P-256 key. gpgsm keeps an X.509 certificate in the
 * same keybox, which is not an OpenPGP certificate and is passed over.
 * <p>
 * gpg writes the home once per JVM ({@link WrittenOnce}); this class works on a copy of its own.
 */
class GnuPgHomeTest
{

	private static final String RELEASE = "Release Test <release@example.org>";

	private static final String EDWARDS = "Edwards Test <edwards@example.org>";

	private static final String UNPROTECTED = "Unprotected Test <unprotected@example.org>";

	private static final String FOREIGN = "Foreign Test <foreign@example.org>";

	private static final String NIST = "Nist Test <nist@example.org>";

	/** The first blob of a keybox is its header, 32 bytes long; the first key follows it */
	private static final int HEADER_BLOB_LENGTH = 32;

	/** Where a key's blob says at which place in it the key itself begins */
	private static final int KEY_BLOCK_OFFSET = 8;

	@TempDir
	static Path directory;

	private static WrittenOnce.Copy<Written> copy;

	private static ThrowawayGnuPgHome home;

	private static String releaseFingerprint;

	private static List<ListedKey> gpgSays;

	private static List<KeyRingState> read;

	private static String diagnosisAtRead = "the home was not read";

	/** Where a failed test leaves what the home looked like, for the CI run to keep (#309) */
	private static final Path DIAGNOSES = Path.of("build", "test-diagnostics");

	/**
	 * Writes the diagnosis of the read and the state of the home now into a file when a test fails:
	 * a PIT coverage run prints neither the reader's log nor an assertion message (#309)
	 */
	@RegisterExtension
	static final TestWatcher WRITE_THE_DIAGNOSIS = new TestWatcher()
	{
		@Override
		public void testFailed(final ExtensionContext context, final Throwable cause)
		{
			String name = "GnuPgHomeTest-" + context.getRequiredTestMethod().getName() + ".txt";
			try
			{
				Files.createDirectories(DIAGNOSES);
				Files.writeString(DIAGNOSES.resolve(name), diagnosisOf(context, cause),
					StandardCharsets.UTF_8);
			}
			catch (IOException notWritten)
			{
				cause.addSuppressed(notWritten);
			}
		}
	};

	private static String diagnosisOf(final ExtensionContext context, final Throwable cause)
		throws IOException
	{
		return "failed: " + context.getDisplayName() + "\n" + cause + "\n\nat the read:\n"
			+ diagnosisAtRead + "\nnow:\n"
			+ (home == null ? "no home" : ReadingDiagnosis.keyFiles(home.directory()))
			+ "\ngpg's standard error for this home:\n" + (home == null ? "no home" : home.gpgLog())
			+ "\n";
	}

	/**
	 * What the tests know about the home gpg wrote
	 *
	 * @param releaseFingerprint
	 *            the fingerprint of the key shaped like the release key
	 * @param gpgSays
	 *            every key as gpg lists it
	 */
	private record Written(String releaseFingerprint, List<ListedKey> gpgSays) {
	}

	@BeforeAll
	static void readACopyOfTheHomeGpgWrote() throws IOException
	{
		copy = WrittenOnce.copy("GnuPgHomeTest", GnuPgHomeTest::write,
			directory.resolve("written"));
		home = copy.home();
		releaseFingerprint = copy.facts().releaseFingerprint();
		gpgSays = copy.facts().gpgSays();
		ReadingDiagnosis.Recorded<List<KeyRingState>> reading = ReadingDiagnosis
			.record(home.directory(), () -> GnuPgHome.read(home.directory()));
		read = reading.result();
		diagnosisAtRead = reading.diagnosis();
	}

	@AfterAll
	static void stopTheAgentAndCheckTheTemplate() throws IOException
	{
		copy.close();
	}

	private static Written write(final ThrowawayGnuPgHome gpg, final Path beside) throws IOException
	{
		Path revocations = gpg.directory().resolve("openpgp-revocs.d");
		String release = gpg.generate(RELEASE, "rsa2048", "sign,cert", "0");
		gpg.addSubkey(release, "rsa2048", "encr", "0");
		gpg.addSubkey(release, "rsa2048", "sign", "2y");
		gpg.takePrimaryOffline(release);

		String edwards = gpg.generate(EDWARDS, "ed25519", "sign,cert", "0");
		gpg.addSubkey(edwards, "cv25519", "encr", "1y");
		Files.delete(revocations.resolve(edwards + ".rev"));

		String unprotected = gpg.generateUnprotected(UNPROTECTED, "ed25519", "sign,cert");
		Files.copy(revocations.resolve(release + ".rev"), revocations.resolve(unprotected + ".rev"),
			StandardCopyOption.REPLACE_EXISTING);

		try (ThrowawayGnuPgHome elsewhere = ThrowawayGnuPgHome.create(beside.resolve("elsewhere")))
		{
			String foreign = elsewhere.generate(FOREIGN, "ed25519", "sign,cert", "0");
			gpg.importKeys(elsewhere.exportPublicKey(foreign));
		}

		String nist = gpg.generate(NIST, "nistp256", "sign,cert", "0");
		gpg.addSubkey(nist, "nistp256", "encr", "0");

		Path certificate = beside.resolve("x509.pem");
		try
		{
			CertificateWriter.writeInPemFormat(selfSignedCertificate(), certificate.toFile());
		}
		catch (GeneralSecurityException | OperatorCreationException notMade)
		{
			throw new IOException("the X.509 certificate for gpgsm could not be made", notMade);
		}
		gpg.importX509(certificate);
		return new Written(release, gpg.listKeys());
	}

	/**
	 * A self-signed X.509 certificate for gpgsm, made with crypt-data and Bouncy Castle: the
	 * template is written once per JVM, so nothing in it may come from a class PIT mutates, such as
	 * the command line's {@code cert}
	 */
	private static X509Certificate selfSignedCertificate()
		throws GeneralSecurityException, OperatorCreationException
	{
		Security.addProvider(new BouncyCastleProvider());
		KeyPair keyPair = KeyPairFactory.newKeyPair("RSA", 2048);
		X500Name name = new X500Name("CN=An X.509 certificate");
		Instant now = Instant.now();
		return CertFactory.newX509CertificateV3(keyPair, name, BigInteger.ONE, Date.from(now),
			Date.from(now.plus(Duration.ofDays(1))), name, "SHA256withRSA");
	}

	@Test
	@DisplayName("every key gpg lists is read, and nothing else")
	void read_findsEveryKeyGpgLists()
	{
		List<String> listed = gpgSays.stream().map(ListedKey::fingerprint).sorted().toList();
		List<String> found = read.stream().flatMap(ring -> ring.keys().stream())
			.map(KeyState::fingerprint).sorted().toList();

		assertEquals(9, listed.size(), "precondition: gpg lists the nine keys this test wrote");
		assertEquals(listed, found);
	}

	@Test
	@DisplayName("for every key the reader says what gpg says: primary, use, dates, algorithm and whether its secret part is here")
	void read_agreesWithGpg_onEveryKey()
	{
		for (ListedKey listed : gpgSays)
		{
			KeyState key = key(listed.fingerprint());
			String which = listed.fingerprint() + " " + key;

			assertEquals(listed.primary(), key.primary(), which);
			assertEquals(listed.capabilities(), key.usage().toLowerCase(), which);
			assertEquals(listed.created(), key.created(), which);
			assertEquals(listed.expires(), key.expires(), which);
			assertEquals(listed.curve().isEmpty() ? "rsa" + listed.bits() : listed.curve(),
				key.algorithm(), which);
			assertEquals(listed.secretHere() ? SecretPart.HERE : SecretPart.OFFLINE, key.secret(),
				which);
		}
	}

	@Test
	@DisplayName("the release key's shape: the primary key offline, the encryption and the signing subkey here, the signing subkey expiring")
	void read_seesTheReleaseKeysShape()
	{
		KeyRingState release = ring(RELEASE);
		List<KeyState> keys = release.keys();

		assertEquals(releaseFingerprint, release.fingerprint());
		assertEquals(3, keys.size(), keys.toString());
		assertEquals(List.of("SC", "E", "S"), keys.stream().map(KeyState::usage).toList());
		assertEquals(List.of(SecretPart.OFFLINE, SecretPart.HERE, SecretPart.HERE),
			keys.stream().map(KeyState::secret).toList());
		assertTrue(keys.get(0).primary(), "the primary key comes first");
		Duration valid = Duration.between(keys.get(2).created(), keys.get(2).expires());
		assertTrue(valid.toDays() >= 729 && valid.toDays() <= 731,
			"the signing subkey was made to expire in two years: " + valid);
	}

	@ParameterizedTest(name = "{0}: {1}")
	@CsvSource({ "'Release Test <release@example.org>', VALID",
			"'Edwards Test <edwards@example.org>', ABSENT",
			"'Unprotected Test <unprotected@example.org>', NOT_VALID",
			"'Foreign Test <foreign@example.org>', ABSENT" })
	@DisplayName("the revocation certificate gpg keeps counts only when it revokes this very key")
	void read_judgesTheRevocationCertificate(final String userId,
		final RevocationCertificate expected)
	{
		assertEquals(expected, ring(userId).revocationCertificate());
	}

	@Test
	@DisplayName("a key whose revocation certificate was taken off the computer has none")
	void read_aKeyWhoseRevocationCertificateWasRemoved_isAbsent() throws IOException
	{
		Path copy = copyOfTheHome("removed-revocation-certificate");
		Files.delete(copy.resolve(GnuPgHome.REVOCATIONS).resolve(releaseFingerprint + ".rev"));

		KeyRingState release = GnuPgHome.find(GnuPgHome.read(copy), releaseFingerprint)
			.orElseThrow();

		assertEquals(RevocationCertificate.ABSENT, release.revocationCertificate());
	}

	@Test
	@DisplayName("a revocation certificate whose comment gpg wrote in German, with umlauts, is still read")
	void read_aRevocationCertificateWithAGermanComment_isValid() throws IOException
	{
		Path copy = copyOfTheHome("german-revocation-certificate");
		Path file = copy.resolve(GnuPgHome.REVOCATIONS).resolve(releaseFingerprint + ".rev");
		// the first line gpg 2.4.8 writes under a German locale, measured on 2026-10-29: a
		// certificate of the maintainer's keyring was refused as unreadable for its umlaut
		String english = Files.readString(file, StandardCharsets.UTF_8);
		Files.writeString(file,
			"Dies ist ein Widerrufszertifikat für den OpenPGP Schlüssel:\n" + english,
			StandardCharsets.UTF_8);

		KeyRingState release = GnuPgHome.find(GnuPgHome.read(copy), releaseFingerprint)
			.orElseThrow();

		assertEquals(RevocationCertificate.VALID, release.revocationCertificate());
	}

	@Test
	@DisplayName("a certificate imported without its secret part is offline throughout")
	void read_aCertificateWithoutSecret_isOfflineThroughout()
	{
		assertEquals(List.of(SecretPart.OFFLINE),
			ring(FOREIGN).keys().stream().map(KeyState::secret).distinct().toList());
	}

	@Test
	@DisplayName("reading changes nothing in the home, not a byte and not a file")
	void read_writesNothing() throws Exception
	{
		Map<String, String> before = WrittenOnce.contentOf(home.directory());

		GnuPgHome.read(home.directory());

		assertEquals(before, WrittenOnce.contentOf(home.directory()));
	}

	static Stream<Arguments> keyFilesWithoutAUsablePublicPart()
	{
		return Stream.of(
			Arguments.of("text that is no key", ascii("Key: (this is not what gpg writes\n")),
			Arguments.of("bytes that are no S-expression", new byte[] { 0, 1, 2, (byte)0xff }),
			Arguments.of("larger than a key file", new byte[64 * 1024 + 1]),
			Arguments.of("a key on a smartcard, whose secret part is not here",
				ascii("Key: (shadowed-private-key (rsa (n #00C0FFEE#)(e #010001#)(shadowed t1-v1 "
					+ "(#D276000124010200# OPENPGP.1))))\n")),
			Arguments.of("an ElGamal key, with neither n nor q",
				ascii("Key: (private-key (elg (p #0B#)(g #02#)(y #05#)(x #03#)))\n")),
			Arguments.of("an n without a value",
				ascii("Key: (private-key (rsa (n)(e #010001#)))\n")),
			Arguments.of("an n whose value is a list",
				ascii("Key: (private-key (rsa (n (x #01#))(e #010001#)))\n")),
			Arguments.of("an empty list inside",
				ascii("Key: (private-key (rsa () (e #010001#)))\n")),
			Arguments.of("a list that starts with a list",
				ascii("Key: (private-key (rsa ((a #01#)) (e #010001#)))\n")));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("keyFilesWithoutAUsablePublicPart")
	@DisplayName("a key file without a usable public part turns every key it might hold into unknown, never into offline")
	void read_aKeyFileWithoutAUsablePublicPart_makesTheUnmatchedKeysUnknown(final String what,
		final byte[] content) throws IOException
	{
		Path copy = copyOfTheHome("key-file-" + what.replaceAll("\\W", "-"));
		Files.write(copy.resolve(GnuPgHome.PRIVATE_KEYS).resolve("0".repeat(40) + ".key"), content);

		List<KeyRingState> withTheFile = GnuPgHome.read(copy);

		assertEquals(read.size(), withTheFile.size(),
			"the keyring is still read, or this test measures nothing");
		for (KeyRingState ring : withTheFile)
		{
			for (KeyState key : ring.keys())
			{
				SecretPart before = key(key.fingerprint()).secret();
				assertEquals(before == SecretPart.HERE ? SecretPart.HERE : SecretPart.UNKNOWN,
					key.secret(), key.toString());
			}
		}
	}

	@Test
	@DisplayName("Bouncy Castle computes the keygrip gpg names an RSA key's file by")
	void keyGripCalculator_givesGpgsKeygrip_forEveryRsaKey() throws Exception
	{
		Map<String, String> gpgKeygrips = home.keygrips();
		KeyGripCalculator calculator = keyGripCalculator();
		List<PGPPublicKey> rsaKeys = publicKeysGpgExports().stream()
			.filter(key -> key.getPublicKeyPacket().getKey() instanceof RSAPublicBCPGKey).toList();

		assertEquals(3, rsaKeys.size(), "the release key and its two subkeys");
		for (PGPPublicKey key : rsaKeys)
		{
			String fingerprint = fingerprintOf(key);
			assertEquals(gpgKeygrips.get(fingerprint), HexFormat.of().withUpperCase().formatHex(
				calculator.calculateKeygrip(key.getPublicKeyPacket().getKey())), fingerprint);
		}
	}

	@Test
	@DisplayName("Bouncy Castle still refuses the keygrip of an elliptic curve key, so a secret part is matched by its public part, not by its file's name")
	void keyGripCalculator_refusesEveryEllipticCurveKey() throws Exception
	{
		KeyGripCalculator calculator = keyGripCalculator();
		List<PGPPublicKey> ellipticCurveKeys = publicKeysGpgExports().stream()
			.filter(key -> !(key.getPublicKeyPacket().getKey() instanceof RSAPublicBCPGKey))
			.toList();

		assertEquals(6, ellipticCurveKeys.size(),
			"Ed25519 and Cv25519 of the Edwards key, the unprotected and the foreign Ed25519 key, "
				+ "two NIST P-256 keys");
		for (PGPPublicKey key : ellipticCurveKeys)
		{
			BCPGKey material = key.getPublicKeyPacket().getKey();
			assertThrows(IllegalArgumentException.class,
				() -> calculator.calculateKeygrip(material), fingerprintOf(key));
		}
	}

	@Test
	@DisplayName("key files in the canonical form gpg-agent wrote before its extended key format read as their extended form")
	void read_keyFilesInCanonicalForm() throws IOException
	{
		Path copy = copyOfTheHome("canonical-key-files");
		assertEquals(7, writeEveryKeyFileInCanonicalForm(copy.resolve(GnuPgHome.PRIVATE_KEYS)),
			"two release subkeys, the Edwards key and its subkey, the unprotected key, two NIST "
				+ "keys");

		List<KeyRingState> canonical = GnuPgHome.read(copy);

		assertEquals(read.size(), canonical.size(),
			"the keyring is still read, or this test measures nothing");
		for (KeyRingState ring : canonical)
		{
			for (KeyState key : ring.keys())
			{
				assertEquals(key(key.fingerprint()).secret(), key.secret(), key.toString());
			}
		}
	}

	@Test
	@DisplayName("Bouncy Castle still writes the canonical form of a string as the count of its characters and the bytes of its UTF-8 form, so a character above 0x7f makes the atom longer than it says")
	void toCanonicalForm_ofAStringWithACharacterAbove0x7f_saysOneByteAndWritesTwo()
	{
		SExpression expression = SExpression.builder().addValue(new SExpression.QuotedString("é"))
			.build();

		assertArrayEquals(new byte[] { '(', '1', ':', (byte)0xC3, (byte)0xA9, ')' },
			expression.toCanonicalForm());
	}

	@Test
	@DisplayName("a key file whose salt gpg wrote as a string is still read once it is rewritten in canonical form")
	void read_aKeyFileInCanonicalForm_whoseSaltGpgWroteAsAString() throws IOException
	{
		Path keys = Files.createDirectories(directory.resolve("salt-as-a-string"));
		Files.write(keys.resolve("made-up.key"), keyFileWithItsSaltAsAString());
		RSAPublicBCPGKey publicKey = new RSAPublicBCPGKey(BigInteger.valueOf(0xC5),
			BigInteger.valueOf(0x10001));
		assertEquals(SecretPart.HERE, SecretKeyFiles.in(keys).of(publicKey),
			"precondition: the file is read as gpg wrote it");

		assertEquals(1, writeEveryKeyFileInCanonicalForm(keys));

		assertEquals(SecretPart.HERE, SecretKeyFiles.in(keys).of(publicKey));
	}

	/**
	 * A key file as gpg-agent writes it, made up: a modulus of one byte and nothing secret. Its
	 * salt is of the kind libgcrypt writes as a quoted string instead of hex, byte for byte: the
	 * first byte is below 0x80 and every byte is one it takes for text, which a byte from 0xa1 on
	 * is as well ({@code suitable_encoding} in its {@code sexp.c}); eight random bytes are of that
	 * kind now and then. One byte of this salt is above 0x7f, and its last is a digit
	 */
	private static byte[] keyFileWithItsSaltAsAString()
	{
		String key = "Key: (protected-private-key (rsa (n #00C5#)(e #010001#)"
			+ "(protected openpgp-s2k3-ocb-aes ((sha1 \"Aébcdef9\" \"25600000\")"
			+ "#0102030405060708090A0B0C#)#AABBCC#)(protected-at \"20261209T151315\")))\n";
		return key.getBytes(StandardCharsets.ISO_8859_1);
	}

	private static KeyGripCalculator keyGripCalculator() throws PGPException
	{
		return new KeyGripCalculator(
			new BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA1));
	}

	/** Every primary key and subkey of the home, as gpg exports their public parts */
	private static List<PGPPublicKey> publicKeysGpgExports() throws IOException
	{
		List<PGPPublicKey> keys = new ArrayList<>();
		for (ListedKey listed : gpgSays.stream().filter(ListedKey::primary).toList())
		{
			new PGPPublicKeyRing(home.exportPublicKey(listed.fingerprint()),
				new BcKeyFingerprintCalculator()).getPublicKeys().forEachRemaining(keys::add);
		}
		return keys;
	}

	private static String fingerprintOf(final PGPPublicKey key)
	{
		return HexFormat.of().withUpperCase().formatHex(key.getFingerprint());
	}

	/**
	 * Rewrites every key file of the directory in the canonical form of its S-expression, the form
	 * gpg-agent kept its keys in before the extended key format. Bouncy Castle's own canonical form
	 * of a parsed file is not used: it keeps a quoted string as text, without its escapes decoded
	 *
	 * @return how many files were rewritten
	 */
	private static int writeEveryKeyFileInCanonicalForm(final Path keys) throws IOException
	{
		int rewritten = 0;
		try (DirectoryStream<Path> files = Files.newDirectoryStream(keys, "*.key"))
		{
			for (Path file : files)
			{
				byte[] canonical = KeyFileExpression.canonicalOf(Files.readAllBytes(file));
				String start = new String(canonical, 0, Math.min(canonical.length, 30),
					StandardCharsets.ISO_8859_1);
				assertTrue(
					start.startsWith("(21:protected-private-key")
						|| start.startsWith("(11:private-key"),
					"not the canonical form of a key: " + start);
				Files.write(file, canonical);
				rewritten++;
			}
		}
		return rewritten;
	}

	static Stream<Arguments> revocationFilesThatRevokeNothing()
	{
		return Stream.of(
			Arguments.of("text that is no certificate",
				(Producer)() -> ascii("this is not a revocation certificate\n")),
			Arguments.of("larger than a revocation certificate",
				(Producer)() -> new byte[64 * 1024 + 1]),
			Arguments.of("the primary key itself, not a revocation of it",
				(Producer)() -> home.exportArmoredPublicKey(releaseFingerprint)),
			Arguments.of("a signature over a document, not a key revocation",
				(Producer)() -> home.detachSign(signingSubkey(), ascii("a document"))));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("revocationFilesThatRevokeNothing")
	@DisplayName("a revocation certificate file that would revoke nothing is not valid")
	void read_aRevocationFileThatRevokesNothing_isNotValid(final String what,
		final Producer content) throws IOException
	{
		Path copy = copyOfTheHome("revocation-" + what.replaceAll("\\W", "-"));
		Files.write(copy.resolve(GnuPgHome.REVOCATIONS).resolve(releaseFingerprint + ".rev"),
			content.get());

		KeyRingState release = GnuPgHome.find(GnuPgHome.read(copy), releaseFingerprint)
			.orElseThrow();

		assertEquals(RevocationCertificate.NOT_VALID, release.revocationCertificate());
	}

	@Test
	@DisplayName("a keybox far larger than any person's keys is refused by its size, not parsed")
	void read_anOversizedKeybox_isRefused() throws IOException
	{
		Path copy = copyOfTheHome("oversized-keybox");
		try (java.io.RandomAccessFile keybox = new java.io.RandomAccessFile(
			copy.resolve(GnuPgHome.KEYBOX).toFile(), "rw"))
		{
			keybox.setLength(64L * 1024 * 1024 + 1);
		}

		IOException refused = assertThrows(IOException.class, () -> GnuPgHome.read(copy));

		assertTrue(refused.getMessage().contains("larger than"), refused.getMessage());
	}

	@Test
	@DisplayName("a keybox of exactly the largest size is still read: Bouncy Castle ends at the zero bytes after the last blob")
	void read_aKeyboxOfTheLargestSize_isRead() throws IOException
	{
		Path copy = copyOfTheHome("largest-keybox");
		try (java.io.RandomAccessFile keybox = new java.io.RandomAccessFile(
			copy.resolve(GnuPgHome.KEYBOX).toFile(), "rw"))
		{
			keybox.setLength(64L * 1024 * 1024);
		}

		assertEquals(read, GnuPgHome.read(copy));
	}

	/** One of the methods that read the keybox of a home */
	@FunctionalInterface
	interface KeyboxReader
	{
		Object read(Path home) throws IOException;
	}

	static Stream<Arguments> damagedKeyboxes()
	{
		Map<String, UnaryOperator<byte[]>> damages = new LinkedHashMap<>();
		damages.put("cut off to two bytes", keybox -> Arrays.copyOf(keybox, 2));
		damages.put("cut off in the middle of a key",
			keybox -> Arrays.copyOf(keybox, HEADER_BLOB_LENGTH + 100));
		damages.put("the length of the first key points behind the end", keybox -> {
			ByteBuffer.wrap(keybox).putInt(HEADER_BLOB_LENGTH, keybox.length);
			return keybox;
		});
		damages.put("the key block of the first key points behind the end", keybox -> {
			ByteBuffer.wrap(keybox).putInt(HEADER_BLOB_LENGTH + KEY_BLOCK_OFFSET, keybox.length);
			return keybox;
		});
		Map<String, KeyboxReader> readers = new LinkedHashMap<>();
		readers.put("read", GnuPgHome::read);
		readers.put("certificateOf", home -> GnuPgHome.certificateOf(home, releaseFingerprint));
		readers.put("secretKeyFileOf", home -> GnuPgHome.secretKeyFileOf(home, releaseFingerprint));
		return damages.entrySet().stream()
			.flatMap(damage -> readers.entrySet().stream().map(reader -> Arguments
				.of(damage.getKey(), damage.getValue(), reader.getKey(), reader.getValue())));
	}

	@ParameterizedTest(name = "{2}: {0}")
	@MethodSource("damagedKeyboxes")
	@DisplayName("a damaged keybox is refused with an IOException that names the file and keeps the cause, whatever the parser throws on it")
	void aDamagedKeybox_isRefusedByName(final String damage, final UnaryOperator<byte[]> damaged,
		final String method, final KeyboxReader reader) throws IOException
	{
		Path copy = copyOfTheHome("damaged-keybox-" + UUID.randomUUID());
		Path keybox = copy.resolve(GnuPgHome.KEYBOX);
		Files.write(keybox, damaged.apply(Files.readAllBytes(keybox)));

		IOException refused = assertThrows(IOException.class, () -> reader.read(copy));

		assertTrue(refused.getMessage().startsWith(keybox + " cannot be read as a keybox: "),
			refused.getMessage());
		assertFalse(refused.getMessage().endsWith(": null"), refused.getMessage());
		assertNotNull(refused.getCause());
	}

	/** What a revocation certificate file is made of, built once the home exists */
	@FunctionalInterface
	interface Producer
	{
		byte[] get() throws IOException;
	}

	private static String signingSubkey()
	{
		return ring(RELEASE).keys().get(2).fingerprint();
	}

	private static byte[] ascii(final String text)
	{
		return text.getBytes(StandardCharsets.US_ASCII);
	}

	@Test
	@DisplayName("a home that does not exist is refused with its path")
	void read_aMissingHome_isRefused()
	{
		Path missing = directory.resolve("no-such-home");

		IOException refused = assertThrows(IOException.class, () -> GnuPgHome.read(missing));

		assertTrue(refused.getMessage().contains(missing.toString()), refused.getMessage());
	}

	@Test
	@DisplayName("a home without a keyring holds no keys")
	void read_aHomeWithoutKeyring_holdsNoKeys() throws IOException
	{
		Path empty = Files.createDirectories(directory.resolve("empty-home"));

		assertEquals(List.of(), GnuPgHome.read(empty));
	}

	@Test
	@DisplayName("a keyring in the format before GnuPG 2.1 is refused by name, not read as empty")
	void read_aLegacyKeyring_isRefused() throws IOException
	{
		Path legacy = Files.createDirectories(directory.resolve("legacy-home"));
		Files.write(legacy.resolve("pubring.gpg"), home.exportPublicKey(releaseFingerprint));

		IOException refused = assertThrows(IOException.class, () -> GnuPgHome.read(legacy));

		assertTrue(refused.getMessage().contains("pubring.gpg"), refused.getMessage());
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("waysToNameTheReleaseKey")
	@DisplayName("the release key is found by its fingerprint or its key id, written the ways people write them")
	void find_findsTheReleaseKey(final String way, final UnaryOperator<String> written)
	{
		Optional<KeyRingState> found = GnuPgHome.find(read, written.apply(releaseFingerprint));

		assertTrue(found.isPresent(), way);
		assertEquals(releaseFingerprint, found.get().fingerprint());
	}

	static Stream<Arguments> waysToNameTheReleaseKey()
	{
		return Stream.of(Arguments.of("the fingerprint", UnaryOperator.identity()),
			Arguments.of("in lower case", (UnaryOperator<String>)String::toLowerCase),
			Arguments.of("in groups of four, as gpg prints it",
				(UnaryOperator<String>)fingerprint -> fingerprint.replaceAll("(.{4})", "$1 ")),
			Arguments.of("the long key id",
				(UnaryOperator<String>)fingerprint -> fingerprint
					.substring(fingerprint.length() - 16)),
			Arguments.of("with a 0x in front",
				(UnaryOperator<String>)fingerprint -> "0x" + fingerprint));
	}

	@ParameterizedTest(name = "\"{0}\"")
	@CsvSource({ "0000000000000000", "'not a key'", "'   '" })
	@DisplayName("a name that is no key of the home finds nothing")
	void find_findsNothing_forANameThatIsNoKeyHere(final String name)
	{
		assertFalse(GnuPgHome.find(read, name).isPresent());
	}

	@Test
	@DisplayName("a subkey's fingerprint does not stand for its certificate")
	void find_aSubkeysFingerprint_findsNothing()
	{
		String subkey = ring(RELEASE).keys().get(1).fingerprint();

		assertFalse(GnuPgHome.find(read, subkey).isPresent());
	}

	@Test
	@DisplayName("the default home is GNUPGHOME when it is set, as gpg does it")
	void defaultHome_isGnupgHome_whenSet()
	{
		assertEquals(Path.of("/somewhere/gnupg"),
			GnuPgHome.defaultHome(Map.of("GNUPGHOME", "/somewhere/gnupg"), "/home/someone"));
	}

	@ParameterizedTest(name = "GNUPGHOME \"{0}\"")
	@CsvSource(value = { "''", "'  '" })
	@DisplayName("the default home is ~/.gnupg when GNUPGHOME is blank")
	void defaultHome_isDotGnupg_whenGnupgHomeIsBlank(final String blank)
	{
		assertEquals(Path.of("/home/someone", ".gnupg"),
			GnuPgHome.defaultHome(Map.of("GNUPGHOME", blank), "/home/someone"));
	}

	@Test
	@DisplayName("the default home is ~/.gnupg when GNUPGHOME is not set at all")
	void defaultHome_isDotGnupg_whenGnupgHomeIsMissing()
	{
		assertEquals(Path.of("/home/someone", ".gnupg"),
			GnuPgHome.defaultHome(Map.of(), "/home/someone"));
	}

	private static KeyRingState ring(final String userId)
	{
		return read.stream().filter(ring -> ring.userId().equals(userId)).findFirst()
			.orElseThrow(() -> new AssertionError("no certificate of " + userId + " in " + read));
	}

	private static KeyState key(final String fingerprint)
	{
		KeyState found = read.stream().flatMap(ring -> ring.keys().stream())
			.filter(key -> key.fingerprint().equals(fingerprint)).findFirst().orElse(null);
		assertNotNull(found, "the reader has no key " + fingerprint);
		return found;
	}

	private static Path copyOfTheHome(final String name) throws IOException
	{
		Path homeCopy = directory.resolve(name);
		WrittenOnce.copyTree(home.directory(), homeCopy);
		return homeCopy;
	}
}
