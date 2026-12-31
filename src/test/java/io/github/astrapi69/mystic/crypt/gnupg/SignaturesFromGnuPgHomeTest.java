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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.security.SecureRandom;
import java.security.UnrecoverableKeyException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.AEADBadTagException;

import org.bouncycastle.bcpg.EdDSAPublicBCPGKey;
import org.bouncycastle.gpg.SExprParser;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.operator.PBEProtectionRemoverFactory;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider;
import org.bouncycastle.openpgp.operator.jcajce.JcePBEProtectionRemoverFactory;
import org.bouncycastle.util.BigIntegers;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSignatureMade;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSigner;

/**
 * {@link OpenPgpSigner#signDetachedFromGnuPgHome} on a GnuPG home gpg itself wrote, the signature
 * checked by gpg. The secret part is read where gpg's agent keeps it, in {@code private-keys-v1.d},
 * and the certificate from {@code pubring.kbx}; nothing is exported first. Every home and
 * passphrase is made for the one test.
 */
class SignaturesFromGnuPgHomeTest
{

	private static final String SIGNER = "Plugin Signer <plugins@example.org>";

	private static final byte[] PLUGIN = "the bytes of a plugin zip, signed from a GnuPG home\n"
		.getBytes(StandardCharsets.UTF_8);

	/** A value of a key file written in hex, as libgcrypt writes one: upper case, between hashes */
	private static final Pattern HEX_VALUE = Pattern.compile("#([0-9A-F]+)#");

	/** The bytes libgcrypt escapes by name in a quoted string, and the letters it names them by */
	private static final String NAMED = "\b\t\u000b\n\f\r\"'\\";

	private static final String NAMES = "btvnfr\"'\\";

	/** How long a line of a key file written here is at most, a little shorter than gpg's */
	private static final int LINE_LENGTH = 64;

	@TempDir
	Path directory;

	@ParameterizedTest(name = "a subkey of algorithm {0}")
	@ValueSource(strings = { "ed25519", "rsa3072" })
	void aSubkeyInTheHome_signs_andGpgAcceptsTheSignature(final String algorithm) throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate(SIGNER, algorithm, "cert", "0");
			home.addSubkey(primary, algorithm, "sign", "1y");
			String subkey = subkeyOf(home);
			home.takePrimaryOffline(primary);
			Path plugin = plugin();
			Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");

			OpenPgpSignatureMade made = OpenPgpSigner.signDetachedFromGnuPgHome(plugin, signature,
				home.directory(), subkey, home.passphrase());

			assertEquals(primary, made.primaryKeyFingerprint());
			assertEquals(subkey, made.signingKeyFingerprint());
			assertValidFor(home.verify(plugin, signature), subkey, primary);
		}
	}

	/**
	 * A key gpg imported in batch mode lies in the home as it came, under the protection
	 * {@code openpgp-native}: gpg protects it its own way only when it first opens the key itself
	 */
	@ParameterizedTest(name = "a subkey of algorithm {0}")
	@ValueSource(strings = { "ed25519", "rsa3072" })
	void aSubkeyGpgOnlyImported_signs_withThePassphraseItCameWith(final String algorithm)
		throws Exception
	{
		try (ThrowawayGnuPgHome origin = ThrowawayGnuPgHome.create(directory.resolve("origin"));
			ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = origin.generate(SIGNER, algorithm, "cert", "0");
			origin.addSubkey(primary, algorithm, "sign", "1y");
			String subkey = subkeyOf(origin);
			home.importKeys(origin.exportArmoredSecretKeys(primary));
			assertTrue(isKeptAsItCame(home, subkey), "gpg did not protect the key its own way");
			Path plugin = plugin();
			Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");

			OpenPgpSigner.signDetachedFromGnuPgHome(plugin, signature, home.directory(), subkey,
				origin.passphrase());

			assertValidFor(home.verify(plugin, signature), subkey, primary);
		}
	}

	@Test
	void aKeyGpgOnlyImported_isNotOpenedByAnotherPassphrase() throws Exception
	{
		try (ThrowawayGnuPgHome origin = ThrowawayGnuPgHome.create(directory.resolve("origin"));
			ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = origin.generate(SIGNER, "ed25519", "sign,cert", "0");
			home.importKeys(origin.exportArmoredSecretKeys(primary));
			assertTrue(isKeptAsItCame(home, primary), "gpg did not protect the key its own way");
			Path plugin = plugin();
			Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");

			UnrecoverableKeyException refused = assertThrows(UnrecoverableKeyException.class,
				() -> OpenPgpSigner.signDetachedFromGnuPgHome(plugin, signature, home.directory(),
					primary, home.passphrase()));

			assertEquals("the passphrase does not open the secret key of " + primary,
				refused.getMessage());
			assertEquals("checksum mismatch in checksum of 20 bytes",
				refused.getCause().getMessage(), "the key was read, only not opened");
			assertFalse(Files.exists(signature), "a refused signature leaves no file behind");
		}
	}

	@ParameterizedTest(name = "a key of algorithm {0}")
	@ValueSource(strings = { "ed25519", "rsa3072" })
	void anUnprotectedKeyGpgOnlyImported_signs_whateverPassphraseIsGiven(final String algorithm)
		throws Exception
	{
		try (ThrowawayGnuPgHome origin = ThrowawayGnuPgHome.create(directory.resolve("origin"));
			ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = origin.generateUnprotected(SIGNER, algorithm, "sign,cert");
			home.importKeys(origin.exportArmoredSecretKeys(primary));
			assertTrue(isKeptAsItCame(home, primary), "gpg did not protect the key its own way");
			Path plugin = plugin();
			Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");

			OpenPgpSigner.signDetachedFromGnuPgHome(plugin, signature, home.directory(), primary,
				new char[0]);

			assertValidFor(home.verify(plugin, signature), primary, primary);
		}
	}

	/**
	 * gpg writes a value of a key file as a quoted string whenever its bytes are printable, which
	 * for a random salt or nonce happens now and then; here every value is written that way, and
	 * gpg signs with the file first, so it is a file gpg reads
	 */
	@ParameterizedTest(name = "a subkey of algorithm \"{0}\"")
	@ValueSource(strings = { "ed25519", "rsa3072" })
	void aKeyFileWhoseValuesAreQuotedStrings_signs_asGpgDoes(final String algorithm)
		throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate(SIGNER, algorithm, "cert", "0");
			home.addSubkey(primary, algorithm, "sign", "1y");
			String subkey = subkeyOf(home);
			quoteEveryValue(GnuPgHome.secretKeyFileOf(home.directory(), subkey).orElseThrow());
			home.detachSign(subkey, PLUGIN);
			Path plugin = plugin();
			Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");

			OpenPgpSigner.signDetachedFromGnuPgHome(plugin, signature, home.directory(), subkey,
				home.passphrase());

			assertValidFor(home.verify(plugin, signature), subkey, primary);
		}
	}

	@Test
	void aPrimaryKeyInTheHome_signsItself() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate(SIGNER, "ed25519", "sign,cert", "0");
			Path plugin = plugin();
			Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");

			OpenPgpSignatureMade made = OpenPgpSigner.signDetachedFromGnuPgHome(plugin, signature,
				home.directory(), primary.toLowerCase(Locale.ROOT), home.passphrase());

			assertFalse(made.signedBySubkey());
			assertValidFor(home.verify(plugin, signature), primary, primary);
		}
	}

	@Test
	void aKeyGpgKeepsUnprotected_signs_whateverPassphraseIsGiven() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generateUnprotected(SIGNER, "ed25519", "sign,cert");
			Path plugin = plugin();
			Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");

			OpenPgpSigner.signDetachedFromGnuPgHome(plugin, signature, home.directory(), primary,
				new char[0]);

			assertValidFor(home.verify(plugin, signature), primary, primary);
		}
	}

	@Test
	void aWrongPassphrase_isRefused_andWritesNoSignature() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate(SIGNER, "ed25519", "cert", "0");
			home.addSubkey(primary, "ed25519", "sign", "1y");
			String subkey = subkeyOf(home);
			Path plugin = plugin();
			Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
			char[] wrong = ("another-" + UUID.randomUUID()).toCharArray();

			UnrecoverableKeyException refused = assertThrows(UnrecoverableKeyException.class,
				() -> OpenPgpSigner.signDetachedFromGnuPgHome(plugin, signature, home.directory(),
					subkey, wrong));

			assertEquals("the passphrase does not open the secret key of " + subkey,
				refused.getMessage());
			PGPException opening = assertInstanceOf(PGPException.class, refused.getCause(),
				"the refusal comes from opening the key file");
			assertInstanceOf(AEADBadTagException.class, opening.getCause(),
				"the protection gpg writes, openpgp-s2k3-ocb-aes, refused the passphrase, "
					+ "not a step before it");
			assertFalse(Files.exists(signature), "a refused signature leaves no file behind");
		}
	}

	@Test
	void aKeyFileWhoseSecretPartIsAnotherKeys_isRefused_andWritesNoSignature() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate(SIGNER, "ed25519", "cert", "0");
			home.addSubkey(primary, "ed25519", "sign", "1y");
			String subkey = subkeyOf(home);
			Path keyFile = GnuPgHome.secretKeyFileOf(home.directory(), subkey).orElseThrow();
			Files.writeString(keyFile, ed25519KeyFileWithAnotherSecretPart(home, subkey),
				StandardCharsets.US_ASCII);
			Path plugin = plugin();
			Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");

			InvalidKeyException refused = assertThrows(InvalidKeyException.class,
				() -> OpenPgpSigner.signDetachedFromGnuPgHome(plugin, signature, home.directory(),
					subkey, home.passphrase()));

			assertEquals("the secret part of the key " + subkey
				+ " does not belong to its certificate: the signature it made does not verify"
				+ " with the certificate's key, so it was not written", refused.getMessage());
			assertFalse(Files.exists(signature), "a refused signature leaves no file behind");
		}
	}

	/**
	 * Why the signer does not give Bouncy Castle's parser the certificate's key to compare the key
	 * file with, measured on it: given that key, the parser refuses the Ed25519 key file gpg wrote
	 * for it. The point in the file is the certificate's, but the parser names the curve by RFC
	 * 8410's identifier 1.3.101.112, the certificate by OpenPGP's 1.3.6.1.4.1.11591.15.1, and it
	 * compares the identifiers too (bcgit/bc-java#2627). The same passphrase opens the same file
	 * when no key is given, so the refusal is the comparison's alone. This test turns red the day a
	 * release takes the key
	 */
	@Test
	void bouncyCastle_givenTheCertificatesKey_refusesTheEd25519KeyFileGpgWroteForIt()
		throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate(SIGNER, "ed25519", "sign,cert", "0");
			PGPPublicKey certificateKey = new PGPPublicKeyRing(
				GnuPgHome.certificateOf(home.directory(), primary).orElseThrow(),
				new BcKeyFingerprintCalculator()).getPublicKey(HexFormat.of().parseHex(primary));
			byte[] keyFile = KeyFileExpression.canonicalOf(Files
				.readAllBytes(GnuPgHome.secretKeyFileOf(home.directory(), primary).orElseThrow()));
			BcPGPDigestCalculatorProvider digests = new BcPGPDigestCalculatorProvider();
			PBEProtectionRemoverFactory opener = new JcePBEProtectionRemoverFactory(
				home.passphrase(), digests).setProvider(new BouncyCastleProvider());

			EdDSAPublicBCPGKey ofTheFile = (EdDSAPublicBCPGKey)new SExprParser(digests)
				.parseSecretKey(new ByteArrayInputStream(keyFile), opener,
					new BcKeyFingerprintCalculator())
				.getPublicKey().getPublicKeyPacket().getKey();
			EdDSAPublicBCPGKey ofTheCertificate = (EdDSAPublicBCPGKey)certificateKey
				.getPublicKeyPacket().getKey();
			PGPException refused = assertThrows(PGPException.class, () -> new SExprParser(digests)
				.parseSecretKey(new ByteArrayInputStream(keyFile), opener, certificateKey));

			assertEquals(ofTheCertificate.getEncodedPoint(), ofTheFile.getEncodedPoint(),
				"the file holds the certificate's point");
			assertEquals("1.3.101.112", ofTheFile.getCurveOID().getId());
			assertEquals("1.3.6.1.4.1.11591.15.1", ofTheCertificate.getCurveOID().getId());
			assertEquals("passed in public key does not match secret key", refused.getMessage());
		}
	}

	@Test
	void aKeyWhoseSecretPartIsOffline_isRefused_withWhereItIs() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate(SIGNER, "ed25519", "sign,cert", "0");
			home.addSubkey(primary, "ed25519", "sign", "1y");
			home.takePrimaryOffline(primary);
			Path plugin = plugin();
			Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");

			InvalidKeyException refused = assertThrows(InvalidKeyException.class,
				() -> OpenPgpSigner.signDetachedFromGnuPgHome(plugin, signature, home.directory(),
					primary, home.passphrase()));

			assertEquals(home.directory() + " holds no secret part of the key " + primary
				+ ": it lies elsewhere", refused.getMessage());
			assertFalse(Files.exists(signature));
		}
	}

	@Test
	void aKeyTheHomeDoesNotHold_isRefused() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			home.generate(SIGNER, "ed25519", "sign,cert", "0");
			String unknown = "0123456789ABCDEF0123456789ABCDEF01234567";
			Path plugin = plugin();
			Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");

			InvalidKeyException refused = assertThrows(InvalidKeyException.class,
				() -> OpenPgpSigner.signDetachedFromGnuPgHome(plugin, signature, home.directory(),
					unknown, home.passphrase()));

			assertEquals(home.directory() + " holds no key with the fingerprint " + unknown,
				refused.getMessage());
		}
	}

	@Test
	void aSubkeyThatOnlyEncrypts_isRefused_beforeThePassphraseIsTried() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate(SIGNER, "ed25519", "cert", "0");
			home.addSubkey(primary, "cv25519", "encr", "1y");
			String subkey = subkeyOf(home);
			Path plugin = plugin();
			Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
			char[] wrong = ("another-" + UUID.randomUUID()).toCharArray();

			InvalidKeyException refused = assertThrows(InvalidKeyException.class,
				() -> OpenPgpSigner.signDetachedFromGnuPgHome(plugin, signature, home.directory(),
					subkey, wrong));

			assertEquals("the key " + subkey + " is not marked for signing", refused.getMessage());
		}
	}

	@Test
	void aHomeThatIsNotThere_isRefused() throws Exception
	{
		Path plugin = plugin();
		Path missing = directory.resolve("no-home");

		assertThrows(NoSuchFileException.class,
			() -> OpenPgpSigner.signDetachedFromGnuPgHome(plugin,
				directory.resolve("checksum-plugin-1.0.0.zip.asc"), missing,
				"0123456789ABCDEF0123456789ABCDEF01234567", new char[0]));
	}

	/**
	 * A file to sign that is not there is refused as such, before the home is read: the home here
	 * is not there either, and the refusal names the file, not the home
	 */
	@Test
	void aFileToSignThatIsNotThere_isRefused_beforeTheHomeIsRead() throws Exception
	{
		Path missingFile = directory.resolve("no-such-plugin.zip");
		Path missingHome = directory.resolve("no-home");
		Path signature = directory.resolve("no-such-plugin.zip.asc");

		IOException refused = assertThrows(IOException.class,
			() -> OpenPgpSigner.signDetachedFromGnuPgHome(missingFile, signature, missingHome,
				"0123456789ABCDEF0123456789ABCDEF01234567", new char[0]));

		assertEquals(missingFile + " is not a file", refused.getMessage());
		assertFalse(Files.exists(signature));
	}

	@Test
	void theLookups_findTheKeyBySubkeyOrPrimary_andTheSecretFileOnlyWhereItIs() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate(SIGNER, "ed25519", "cert", "0");
			home.addSubkey(primary, "ed25519", "sign", "1y");
			String subkey = subkeyOf(home);
			home.takePrimaryOffline(primary);
			String spaced = subkey.replaceAll("(.{4})", "$1 ").trim().toLowerCase(Locale.ROOT);
			String unknown = "0123456789ABCDEF0123456789ABCDEF01234567";

			byte[] bySubkey = GnuPgHome.certificateOf(home.directory(), spaced).orElseThrow();
			byte[] byPrimary = GnuPgHome.certificateOf(home.directory(), primary).orElseThrow();

			assertEquals(List.of(primary, subkey), fingerprintsOf(bySubkey));
			assertTrue(Arrays.equals(bySubkey, byPrimary));
			assertTrue(GnuPgHome.certificateOf(home.directory(), unknown).isEmpty());
			Path secretFile = GnuPgHome.secretKeyFileOf(home.directory(), spaced).orElseThrow();
			assertEquals(home.directory().resolve(GnuPgHome.PRIVATE_KEYS), secretFile.getParent());
			assertTrue(GnuPgHome.secretKeyFileOf(home.directory(), primary).isEmpty(),
				"the primary key's secret part was taken offline");
			assertTrue(GnuPgHome.secretKeyFileOf(home.directory(), unknown).isEmpty());
		}
	}

	private Path plugin() throws Exception
	{
		return Files.write(directory.resolve("checksum-plugin-1.0.0.zip"), PLUGIN);
	}

	/** The fingerprints of the keys of an encoded certificate, the primary key first */
	private static List<String> fingerprintsOf(final byte[] certificate) throws Exception
	{
		List<String> fingerprints = new ArrayList<>();
		for (PGPPublicKey key : new PGPPublicKeyRing(certificate, new BcKeyFingerprintCalculator()))
		{
			fingerprints.add(HexFormat.of().withUpperCase().formatHex(key.getFingerprint()));
		}
		return fingerprints;
	}

	/**
	 * A key file as gpg writes one for an Ed25519 key it keeps unprotected: the public point of the
	 * named key of the home's certificate, and a secret part made up here, which belongs to no key
	 * of it. The file is found for the key by that point, as every key file is
	 */
	private static String ed25519KeyFileWithAnotherSecretPart(final ThrowawayGnuPgHome home,
		final String fingerprint) throws Exception
	{
		PGPPublicKey key = new PGPPublicKeyRing(
			GnuPgHome.certificateOf(home.directory(), fingerprint).orElseThrow(),
			new BcKeyFingerprintCalculator()).getPublicKey(HexFormat.of().parseHex(fingerprint));
		byte[] point = BigIntegers.asUnsignedByteArray(
			((EdDSAPublicBCPGKey)key.getPublicKeyPacket().getKey()).getEncodedPoint());
		byte[] anotherSecretPart = new byte[32];
		new SecureRandom().nextBytes(anotherSecretPart);
		HexFormat hex = HexFormat.of().withUpperCase();
		return "Key: (private-key (ecc (curve Ed25519)(flags eddsa)(q #" + hex.formatHex(point)
			+ "#)(d #" + hex.formatHex(anotherSecretPart) + "#)))\n";
	}

	/**
	 * Writes every hex value of a key file gpg wrote as the quoted string libgcrypt writes for a
	 * value whose bytes it finds printable ({@code convert_to_string}): a byte it escapes by name
	 * is escaped by name, any other byte it would not print as {@code \xHH}, which gpg reads all
	 * the same. The Key entry is joined first and broken into lines again, so that lines also break
	 * inside a string
	 */
	private static void quoteEveryValue(final Path keyFile) throws IOException
	{
		String text = Files.readString(keyFile, StandardCharsets.ISO_8859_1);
		int key = text.indexOf("Key:");
		String entry = text.substring(key + "Key:".length()).replace("\n ", "").strip();
		String quoted = HEX_VALUE.matcher(entry).replaceAll(
			value -> Matcher.quoteReplacement(quoted(HexFormat.of().parseHex(value.group(1)))));
		Files.writeString(keyFile, text.substring(0, key) + "Key:" + wrapped(" " + quoted),
			StandardCharsets.ISO_8859_1);
	}

	private static String quoted(final byte[] value)
	{
		StringBuilder quoted = new StringBuilder("\"");
		for (byte each : value)
		{
			int character = each & 0xff;
			int named = NAMED.indexOf(character);
			if (named >= 0)
			{
				quoted.append('\\').append(NAMES.charAt(named));
			}
			else if (character < 0x20 || character >= 0x7f && character <= 0xa0)
			{
				quoted.append(String.format(Locale.ROOT, "\\x%02x", character));
			}
			else
			{
				quoted.append((char)character);
			}
		}
		return quoted.append('"').toString();
	}

	/**
	 * A value broken into lines as gpg's name-value writer breaks a Key entry: each line after the
	 * first continued by a newline and one space, and none ending in a space, which gpg's reader
	 * strips
	 */
	private static String wrapped(final String value)
	{
		StringBuilder lines = new StringBuilder();
		int start = 0;
		while (start < value.length())
		{
			int end = Math.min(start + LINE_LENGTH, value.length());
			while (end - start > 1 && value.charAt(end - 1) == ' ')
			{
				end--;
			}
			lines.append(start == 0 ? "" : "\n ").append(value, start, end);
			start = end;
		}
		return lines.append('\n').toString();
	}

	/**
	 * Whether the home keeps the secret part of the key under the protection it was imported with
	 */
	private static boolean isKeptAsItCame(final ThrowawayGnuPgHome home, final String fingerprint)
		throws Exception
	{
		byte[] keyFile = Files
			.readAllBytes(GnuPgHome.secretKeyFileOf(home.directory(), fingerprint).orElseThrow());
		return new String(KeyFileExpression.canonicalOf(keyFile), StandardCharsets.ISO_8859_1)
			.contains("(9:protected14:openpgp-native(");
	}

	private static String subkeyOf(final ThrowawayGnuPgHome home) throws Exception
	{
		return home.listKeys().stream().filter(listed -> !listed.primary())
			.map(ThrowawayGnuPgHome.ListedKey::fingerprint).findFirst().orElseThrow();
	}

	/** gpg's status says the signature is good and was made by the key named, of that primary */
	private static void assertValidFor(final String status, final String signingKey,
		final String primary)
	{
		String validSignature = Arrays.stream(status.split("\n"))
			.filter(line -> line.startsWith("[GNUPG:] VALIDSIG ")).findFirst()
			.orElseThrow(() -> new AssertionError("gpg did not accept it: " + status));
		String[] fields = validSignature.split(" ");
		assertEquals(signingKey, fields[2], validSignature);
		assertEquals(primary, fields[fields.length - 1], validSignature);
		assertTrue(status.contains("[GNUPG:] GOODSIG "), status);
	}
}
