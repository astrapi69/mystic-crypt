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
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.UnrecoverableKeyException;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.RSASecretBCPGKey;
import org.bouncycastle.bcpg.SecretKeyPacket;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPKeyPair;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPKey.OpenPGPSecretKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder;
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyEncryptorBuilder;
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider;
import org.bouncycastle.util.BigIntegers;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;

/**
 * {@link ImportedKeyFile} on key files written here from a secret key packet the way gpg's import
 * writes them ({@code g10/import.c} of GnuPG 2.4.8), so that every protection a key can come with
 * is read, also those gpg gives no key itself any more. That gpg writes this form is measured in
 * {@code SignaturesFromGnuPgHomeTest}
 */
class ImportedKeyFileTest
{

	private static final String SIGNER = "Release Signer <release@example.org>";

	private static final BcPGPDigestCalculatorProvider DIGESTS = new BcPGPDigestCalculatorProvider();

	private static final char[] PASSPHRASE = ("throwaway-" + UUID.randomUUID()).toCharArray();

	private static OpenPGPKey ed25519Key;

	private static PGPKeyPair ed25519;

	private static PGPKeyPair rsa;

	@BeforeAll
	static void makeTheKeys() throws PGPException
	{
		ed25519Key = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(SIGNER,
			Instant.now().minusSeconds(60));
		ed25519 = primaryKeyOf(ed25519Key);
		rsa = primaryKeyOf(
			ThrowawayOpenPgpKeys.rsaWithoutSubkey(SIGNER, Instant.now().minusSeconds(60)));
	}

	@ParameterizedTest(name = "{0}")
	@CsvSource({ "IDEA, 1", "3DES, 2", "CAST5, 3", "BLOWFISH, 4", "AES, 7", "AES192, 8",
			"AES256, 9", "TWOFISH, 10", "CAMELLIA128, 11", "CAMELLIA192, 12", "CAMELLIA256, 13" })
	void aKeyProtectedWithACipher_isOpenedByItsPassphrase(final String name, final int cipher)
		throws Exception
	{
		SecretKeyPacket imported = protectedPacket(cipher, HashAlgorithmTags.SHA1);

		assertOpens(keyFile("sha1", name, "3", "SHA1", imported));
	}

	@ParameterizedTest(name = "{0}")
	@CsvSource({ "SHA1, 2", "RIPEMD160, 3", "SHA256, 8", "SHA384, 9", "SHA512, 10", "SHA224, 11" })
	void aKeyWhosePassphraseIsHashedWithAHash_isOpenedByIt(final String name, final int hash)
		throws Exception
	{
		SecretKeyPacket imported = protectedPacket(SymmetricKeyAlgorithmTags.AES_256, hash);

		assertOpens(keyFile("sha1", "AES256", "3", name, imported));
	}

	@Test
	void aKeyWithTheOldChecksum_isRefused_andTheRefusalSaysWhatToDo() throws Exception
	{
		String keyFile = keyFile("sum", "CAST5", "3", "SHA1",
			protectedPacket(SymmetricKeyAlgorithmTags.CAST5, HashAlgorithmTags.SHA1));

		IOException refused = assertThrows(IOException.class, () -> read(keyFile));

		assertEquals(
			"the imported key is protected with the old checksum of two octets, which does not show"
				+ " that a key was changed; sign once with gpg, which then protects it its own way",
			refused.getMessage());
	}

	@Test
	void anotherPassphrase_doesNotOpenTheKey() throws Exception
	{
		PGPSecretKey secretKey = secretKeyOf(keyFile("sha1", "AES", "3", "SHA1",
			protectedPacket(SymmetricKeyAlgorithmTags.AES_128, HashAlgorithmTags.SHA1)));
		char[] another = ("another-" + UUID.randomUUID()).toCharArray();

		PGPException refused = assertThrows(PGPException.class, () -> secretKey
			.extractPrivateKey(new BcPBESecretKeyDecryptorBuilder(DIGESTS).build(another)));

		assertEquals("checksum mismatch in checksum of 20 bytes", refused.getMessage());
	}

	@Test
	void anUnprotectedEd25519Key_isRead() throws Exception
	{
		String keyFile = keyFile(ed25519, list(value("skey"), value("_"), value("the public point"),
			value("_"), value(secretPartOf(ed25519), 2)), list(value("protection"), value("none")));

		assertArrayEquals(secretPartOf(ed25519),
			secretKeyOf(keyFile).extractPrivateKey(null).getPrivateKeyDataPacket().getEncoded());
	}

	@Test
	void anUnprotectedRsaKey_isRead_withItsFourSecretValues() throws Exception
	{
		RSASecretBCPGKey secret = (RSASecretBCPGKey)rsa.getPrivateKey().getPrivateKeyDataPacket();
		String keyFile = keyFile(rsa,
			list(value("skey"), value("_"), value("n"), value("_"), value("e"), value("_"),
				value(BigIntegers.asUnsignedByteArray(secret.getPrivateExponent()), 0), value("_"),
				value(BigIntegers.asUnsignedByteArray(secret.getPrimeP()), 0), value("_"),
				value(BigIntegers.asUnsignedByteArray(secret.getPrimeQ()), 0), value("_"),
				value(BigIntegers
					.asUnsignedByteArray(secret.getPrimeP().modInverse(secret.getPrimeQ())), 0)),
			list(value("protection"), value("none")));

		PGPSecretKey secretKey = ImportedKeyFile
			.secretKeyOf(keyFile.getBytes(StandardCharsets.ISO_8859_1), rsa.getPublicKey())
			.orElseThrow();

		assertArrayEquals(secretPartOf(rsa),
			secretKey.extractPrivateKey(null).getPrivateKeyDataPacket().getEncoded());
	}

	@Test
	void aKeyGpgProtectsItsOwnWay_isLeftToTheOtherReader() throws Exception
	{
		String protectedByGpg = list(value("protected-private-key"),
			list(value("ecc"), list(value("curve"), value("Ed25519")),
				list(value("protected"), value("openpgp-s2k3-ocb-aes"), list(value("params")))));
		String unprotected = list(value("private-key"), list(value("ecc"),
			list(value("curve"), value("Ed25519")), list(value("d"), value("x"))));

		assertEquals(Optional.empty(), read(protectedByGpg));
		assertEquals(Optional.empty(), read(unprotected));
	}

	@ParameterizedTest(name = "{4}")
	@CsvSource({ "md5, AES, 3, SHA1, unknown checksum of an imported key: md5",
			"sha1, AES128.OCB, 3, SHA1, unknown cipher of an imported key: AES128.OCB",
			"sha1, AES, 1, SHA1, the passphrase of the imported key is hashed in a way not read here: mode 1" })
	void aProtectionThatIsNotKnown_isRefusedByItsName(final String checksum, final String cipher,
		final String mode, final String hash, final String reason) throws Exception
	{
		String keyFile = keyFile(checksum, cipher, mode, hash,
			protectedPacket(SymmetricKeyAlgorithmTags.AES_128, HashAlgorithmTags.SHA1));

		IOException refused = assertThrows(IOException.class, () -> read(keyFile));

		assertEquals(reason, refused.getMessage());
	}

	@Test
	void aProtectedKeyWhoseSecretPartIsNotEncrypted_isRefused()
	{
		String keyFile = keyFile(ed25519,
			list(value("skey"), value("_"), value("the public point"), value("_"), value("secret")),
			list(value("protection"), value("sha1"), value("AES"), value("iv"), value("3"),
				value("SHA1"), value("8 bytes."), value("96")));

		IOException refused = assertThrows(IOException.class, () -> read(keyFile));

		assertEquals("the secret part of the imported key is not encrypted", refused.getMessage());
	}

	@Test
	void aProtectionNotReadHere_isNotReportedAsAWrongPassphrase(@TempDir final Path directory)
		throws Exception
	{
		SecretKeyPacket imported = protectedPacket(SymmetricKeyAlgorithmTags.AES_128,
			HashAlgorithmTags.SHA1);
		Path read = write(directory.resolve("read.key"),
			keyFile("sha1", "AES", "3", "SHA1", imported));
		Path notRead = write(directory.resolve("not-read.key"),
			keyFile("md5", "AES", "3", "SHA1", imported));

		IOException refused = assertThrows(IOException.class, () -> opened(notRead, PASSPHRASE));
		UnrecoverableKeyException wrongPassphrase = assertThrows(UnrecoverableKeyException.class,
			() -> opened(read, ("another-" + UUID.randomUUID()).toCharArray()));

		assertEquals("unknown checksum of an imported key: md5", refused.getMessage());
		assertEquals("the passphrase does not open the secret key of the signer",
			wrongPassphrase.getMessage());
		assertArrayEquals(secretPartOf(ed25519), opened(read, PASSPHRASE).unlock().getKeyPair()
			.getPrivateKey().getPrivateKeyDataPacket().getEncoded());
	}

	private static OpenPGPSecretKey opened(final Path keyFile, final char[] passphrase)
		throws Exception
	{
		return GnuPgKeyFile.opened(ed25519Key.toCertificate().getPGPPublicKeyRing(),
			ed25519.getPublicKey(), keyFile, passphrase, "the signer",
			new BcOpenPGPImplementation());
	}

	private static Path write(final Path file, final String keyFile) throws IOException
	{
		return Files.writeString(file, keyFile, StandardCharsets.ISO_8859_1);
	}

	private static PGPKeyPair primaryKeyOf(final OpenPGPKey key) throws PGPException
	{
		return key.getPrimarySecretKey().unlock().getKeyPair();
	}

	private static byte[] secretPartOf(final PGPKeyPair keyPair)
	{
		return keyPair.getPrivateKey().getPrivateKeyDataPacket().getEncoded();
	}

	/** The packet of the Ed25519 key, protected with the passphrase as an exported key is */
	private static SecretKeyPacket protectedPacket(final int cipher, final int hash)
		throws Exception
	{
		byte[] exported = new PGPSecretKey(ed25519.getPrivateKey(), ed25519.getPublicKey(),
			DIGESTS.get(HashAlgorithmTags.SHA1), true,
			new BcPBESecretKeyEncryptorBuilder(cipher, DIGESTS.get(hash)).build(PASSPHRASE))
				.getEncoded();
		return (SecretKeyPacket)new BCPGInputStream(new ByteArrayInputStream(exported))
			.readPacket();
	}

	private static void assertOpens(final String keyFile) throws Exception
	{
		byte[] opened = secretKeyOf(keyFile)
			.extractPrivateKey(new BcPBESecretKeyDecryptorBuilder(DIGESTS).build(PASSPHRASE))
			.getPrivateKeyDataPacket().getEncoded();

		assertArrayEquals(secretPartOf(ed25519), opened);
	}

	private static PGPSecretKey secretKeyOf(final String keyFile) throws IOException
	{
		return read(keyFile).orElseThrow();
	}

	private static Optional<PGPSecretKey> read(final String keyFile) throws IOException
	{
		return ImportedKeyFile.secretKeyOf(keyFile.getBytes(StandardCharsets.ISO_8859_1),
			ed25519.getPublicKey());
	}

	/** The key file gpg's import makes of the packet, its protection described with these words */
	private static String keyFile(final String checksum, final String cipher, final String mode,
		final String hash, final SecretKeyPacket imported) throws IOException
	{
		byte[] passphraseHashing = imported.getS2K().getEncoded();
		int count = passphraseHashing[passphraseHashing.length - 1] & 0xff;
		return keyFile(ed25519,
			list(value("skey"), value("_"), value("the public point"), value("e"),
				value(imported.getSecretKeyData(), 0)),
			list(value("protection"), value(checksum), value(cipher), value(imported.getIV(), 0),
				value(mode), value(hash), value(imported.getS2K().getIV(), 0),
				value(Integer.toString(count))));
	}

	private static String keyFile(final PGPKeyPair keyPair, final String values,
		final String protection)
	{
		String algorithm = keyPair == rsa ? "rsa" : "ecc";
		return list(value("protected-private-key"),
			list(value(algorithm), list(value("curve"), value("Ed25519")),
				list(value("protected"), value("openpgp-native"),
					list(value("openpgp-private-key"), list(value("version"), value("4")),
						list(value("algo"), value(algorithm)), values,
						list(value("csum"), value("0")), protection))));
	}

	private static String list(final String... values)
	{
		return "(" + String.join("", values) + ")";
	}

	private static String value(final String text)
	{
		return text.length() + ":" + text;
	}

	/** The bytes from the given one on, as a value of the canonical notation */
	private static String value(final byte[] bytes, final int from)
	{
		return value(new String(bytes, from, bytes.length - from, StandardCharsets.ISO_8859_1));
	}
}
