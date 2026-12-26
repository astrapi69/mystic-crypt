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
package io.github.astrapi69.mystic.crypt.key;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.EOFException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import javax.crypto.AEADBadTagException;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.crypt.api.algorithm.AesAlgorithm;
import io.github.astrapi69.crypt.api.algorithm.Algorithm;
import io.github.astrapi69.crypt.api.algorithm.key.KeyPairWithModeAndPaddingAlgorithm;
import io.github.astrapi69.crypt.data.factory.SecretKeyFactoryExtensions;
import io.github.astrapi69.crypt.data.model.CryptModel;
import io.github.astrapi69.mystic.crypt.algorithm.MysticSymmetricAlgorithm;
import io.github.astrapi69.mystic.crypt.provider.SecurityProviderSupport;

/**
 * The envelope that {@link PublicKeyEncryptor} writes around the hybrid ciphertext since 14.0
 * (#343), read back by {@link PrivateKeyDecryptor}. The layout is a persisted format, so these
 * tests pin the position of every field, the number each id stands for and what the reader refuses;
 * {@code KeyEnvelopeLayoutTest} in the package of the envelope pins the same without any
 * cryptography:
 *
 * <pre>
 * offset     length  field
 * 0          4       magic "MCKE"
 * 4          1       envelope version, 1
 * 5          1       key transport: 1 RSA-OAEP with SHA-1 and MGF1 over SHA-1,
 *                    2 RSA-OAEP with SHA-256 and MGF1 over SHA-256
 * 6          1       cipher of the content: 1 AES/GCM/NoPadding, 2 ChaCha20-Poly1305
 * 7          2       length n of the encrypted content key, unsigned big-endian
 * 9          n       the content key, encrypted with the public key
 * 9+n        1       length m of the nonce, 12 for both ciphers
 * 10+n       m       the nonce
 * 10+n+m     rest    the ciphertext of the content, with its tag
 * </pre>
 *
 * The header, every byte before the ciphertext, is the additional authenticated data of the
 * content. The legacy envelope, a Java-serialized object, stays readable
 * ({@link PublishedEnvelopesStillOpenTest}) by a decryptor whose RSA cipher has an OAEP padding
 * ({@link LegacyEnvelopeKeyTransportTest}); only bytes that start with its stream magic
 * {@code AC ED} are read as one.
 */
class KeyEnvelopeTest
{

	private static final byte[] PAYLOAD = "<vault>a stand-in for the encrypted XML of a vault</vault>"
		.getBytes(StandardCharsets.UTF_8);

	/** The offset of the key transport */
	private static final int TRANSPORT_OFFSET = 5;

	/** The offset of the cipher of the content */
	private static final int CIPHER_OFFSET = 6;

	/** The offset of the length of the encrypted content key */
	private static final int KEY_LENGTH_OFFSET = 7;

	/** The offset of the encrypted content key */
	private static final int KEY_OFFSET = 9;

	/** The length of the nonce of both AEAD ciphers */
	private static final int NONCE_LENGTH = 12;

	private static KeyPair keyPair;

	@BeforeAll
	static void generateAThrowawayKeyPair() throws Exception
	{
		SecurityProviderSupport.ensureBouncyCastle();
		KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(2048);
		keyPair = generator.generateKeyPair();
	}

	private static CryptModel<Cipher, SecretKey, String> contentKeyModel(final Algorithm cipher)
		throws Exception
	{
		return CryptModel.<Cipher, SecretKey, String> builder()
			.key(SecretKeyFactoryExtensions.newSecretKey(AesAlgorithm.AES.getAlgorithm(), 256))
			.algorithm(cipher).operationMode(Cipher.ENCRYPT_MODE).build();
	}

	private static PublicKeyEncryptor encryptorFor(final Algorithm cipher) throws Exception
	{
		CryptModel<Cipher, PublicKey, byte[]> publicKeyModel = CryptModel
			.<Cipher, PublicKey, byte[]> builder().key(keyPair.getPublic()).build();
		return new PublicKeyEncryptor(publicKeyModel, contentKeyModel(cipher));
	}

	private static PublicKeyEncryptor encryptorFor(final Algorithm cipher,
		final Algorithm transport) throws Exception
	{
		CryptModel<Cipher, PublicKey, byte[]> publicKeyModel = CryptModel
			.<Cipher, PublicKey, byte[]> builder().key(keyPair.getPublic()).algorithm(transport)
			.build();
		return new PublicKeyEncryptor(publicKeyModel, contentKeyModel(cipher));
	}

	private static byte[] encrypt(final Algorithm cipher) throws Exception
	{
		return encryptorFor(cipher).encrypt(PAYLOAD);
	}

	private static PrivateKeyDecryptor decryptorFor(final Algorithm cipher) throws Exception
	{
		CryptModel<Cipher, PrivateKey, byte[]> privateKeyModel = CryptModel
			.<Cipher, PrivateKey, byte[]> builder().key(keyPair.getPrivate()).build();
		return new PrivateKeyDecryptor(privateKeyModel, cipher);
	}

	private static PrivateKeyDecryptor decryptorFor(final Algorithm cipher,
		final Algorithm transport) throws Exception
	{
		CryptModel<Cipher, PrivateKey, byte[]> privateKeyModel = CryptModel
			.<Cipher, PrivateKey, byte[]> builder().key(keyPair.getPrivate()).algorithm(transport)
			.build();
		return new PrivateKeyDecryptor(privateKeyModel, cipher);
	}

	private static int encryptedKeyLength(final byte[] envelope)
	{
		return ((envelope[KEY_LENGTH_OFFSET] & 0xFF) << 8)
			| (envelope[KEY_LENGTH_OFFSET + 1] & 0xFF);
	}

	private static int nonceLengthOffset(final byte[] envelope)
	{
		return KEY_OFFSET + encryptedKeyLength(envelope);
	}

	private static int nonceOffset(final byte[] envelope)
	{
		return nonceLengthOffset(envelope) + 1;
	}

	private static int headerLength(final byte[] envelope)
	{
		return nonceOffset(envelope) + envelope[nonceLengthOffset(envelope)];
	}

	/**
	 * The content key of the envelope, decrypted with the private key, so a test can seal or open
	 * the content by hand
	 */
	private static byte[] contentKeyOf(final byte[] envelope) throws Exception
	{
		return contentKeyOf(envelope, new OAEPParameterSpec("SHA-1", "MGF1", MGF1ParameterSpec.SHA1,
			PSource.PSpecified.DEFAULT));
	}

	/**
	 * The content key of the envelope, decrypted with the private key under the given OAEP
	 * parameters, set here by hand rather than taken from the library
	 */
	private static byte[] contentKeyOf(final byte[] envelope, final OAEPParameterSpec parameters)
		throws Exception
	{
		Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPPadding");
		rsa.init(Cipher.DECRYPT_MODE, keyPair.getPrivate(), parameters);
		return rsa.doFinal(Arrays.copyOfRange(envelope, KEY_OFFSET, nonceLengthOffset(envelope)));
	}

	/** An AEAD cipher over the content key and nonce of the envelope, built without the library */
	private static Cipher contentCipherByHand(final Algorithm cipher, final byte[] envelope,
		final int mode) throws Exception
	{
		byte[] nonce = Arrays.copyOfRange(envelope, nonceOffset(envelope), headerLength(envelope));
		AlgorithmParameterSpec parameters = cipher == MysticSymmetricAlgorithm.AES_GCM_NO_PADDING
			? new GCMParameterSpec(128, nonce)
			: new IvParameterSpec(nonce);
		Cipher content = Cipher.getInstance(cipher.getAlgorithm());
		content.init(mode, new SecretKeySpec(contentKeyOf(envelope), "AES"), parameters);
		return content;
	}

	static Stream<Arguments> ciphers()
	{
		return Stream.of(Arguments.of(MysticSymmetricAlgorithm.AES_GCM_NO_PADDING, 1, NONCE_LENGTH),
			Arguments.of(MysticSymmetricAlgorithm.CHACHA20_POLY1305, 2, NONCE_LENGTH));
	}

	static Stream<Algorithm> aeadCiphers()
	{
		return Stream.of(MysticSymmetricAlgorithm.AES_GCM_NO_PADDING,
			MysticSymmetricAlgorithm.CHACHA20_POLY1305);
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("ciphers")
	@DisplayName("the envelope starts with its magic, version, transport, cipher and lengths, and opens again")
	void encrypt_writesTheEnvelope_andDecryptOpensIt(final Algorithm cipher, final int cipherId,
		final int nonceLength) throws Exception
	{
		byte[] envelope = encrypt(cipher);

		assertArrayEquals("MCKE".getBytes(StandardCharsets.US_ASCII),
			Arrays.copyOfRange(envelope, 0, 4), "the magic");
		assertEquals(1, envelope[4], "the envelope version");
		assertEquals(1, envelope[TRANSPORT_OFFSET], "the default key transport");
		assertEquals(cipherId, envelope[CIPHER_OFFSET], "the cipher of the content");
		int modulusLength = ((RSAPublicKey)keyPair.getPublic()).getModulus().bitLength() / 8;
		assertEquals(modulusLength, encryptedKeyLength(envelope),
			"the encrypted content key is as long as the modulus");
		assertEquals(nonceLength, envelope[nonceLengthOffset(envelope)], "the nonce length");
		assertArrayEquals(PAYLOAD, decryptorFor(cipher).decrypt(envelope));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("aeadCiphers")
	@DisplayName("one encryptor draws a fresh nonce for every envelope under its one content key")
	void encrypt_drawsAFreshNonceForEveryEnvelope(final Algorithm cipher) throws Exception
	{
		PublicKeyEncryptor encryptor = encryptorFor(cipher);

		byte[] first = encryptor.encrypt(PAYLOAD);
		byte[] second = encryptor.encrypt(PAYLOAD);

		assertArrayEquals(contentKeyOf(first), contentKeyOf(second), "the same content key");
		assertFalse(
			Arrays.equals(Arrays.copyOfRange(first, nonceOffset(first), headerLength(first)),
				Arrays.copyOfRange(second, nonceOffset(second), headerLength(second))),
			"the nonces differ");
		assertFalse(
			Arrays.equals(Arrays.copyOfRange(first, headerLength(first), first.length),
				Arrays.copyOfRange(second, headerLength(second), second.length)),
			"the ciphertexts differ");
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("aeadCiphers")
	@DisplayName("the content is sealed with the whole header as its authenticated data")
	void encrypt_sealsTheContentWithTheWholeHeader(final Algorithm cipher) throws Exception
	{
		byte[] envelope = encrypt(cipher);
		Cipher opener = contentCipherByHand(cipher, envelope, Cipher.DECRYPT_MODE);
		opener.updateAAD(Arrays.copyOf(envelope, headerLength(envelope)));

		assertArrayEquals(PAYLOAD,
			opener.doFinal(Arrays.copyOfRange(envelope, headerLength(envelope), envelope.length)));
	}

	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = { "aes/gcm/nopadding", "AES/Gcm/NoPadding" })
	@DisplayName("a transformation in another case names the same cipher on both sides")
	void encryptAndDecrypt_matchTheTransformationWithoutRegardToCase(final String transformation)
		throws Exception
	{
		Algorithm cipher = () -> transformation;

		byte[] envelope = encrypt(cipher);

		assertEquals(1, envelope[CIPHER_OFFSET], "the cipher of the content");
		assertArrayEquals(PAYLOAD, decryptorFor(cipher).decrypt(envelope));
	}

	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = { "AES", "aes", "AES/ECB/PKCS5Padding", "AES/CBC/PKCS5Padding" })
	@DisplayName("a content cipher the envelope cannot name is refused before anything is encrypted")
	void encrypt_refusesACipherTheEnvelopeCannotName(final String transformation) throws Exception
	{
		PublicKeyEncryptor encryptor = encryptorFor(() -> transformation);

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> encryptor.encrypt(PAYLOAD));

		assertTrue(refused.getMessage().contains(transformation), refused.getMessage());
		assertTrue(refused.getMessage().contains("AES/GCM/NoPadding"), refused.getMessage());
		assertTrue(refused.getMessage().contains("ChaCha20-Poly1305"), refused.getMessage());
	}

	/**
	 * A transformation of the RSA cipher, the key transport the envelope names for it and the
	 * parameters that open its content key when they are set by hand
	 *
	 * @param transformation
	 *            the transformation of the model
	 * @param id
	 *            the number the envelope stores
	 * @param parameters
	 *            the OAEP parameters of the transport
	 */
	record Transport(Algorithm transformation, int id, OAEPParameterSpec parameters) {
		@Override
		public String toString()
		{
			return transformation.getAlgorithm();
		}
	}

	private static final OAEPParameterSpec SHA1_AND_MGF1_SHA1 = new OAEPParameterSpec("SHA-1",
		"MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT);

	private static final OAEPParameterSpec SHA256_AND_MGF1_SHA256 = new OAEPParameterSpec("SHA-256",
		"MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

	static Stream<Transport> transports()
	{
		return Stream.of(
			new Transport(KeyPairWithModeAndPaddingAlgorithm.RSA_ECB_OAEPWithSHA1AndMGF1Padding, 1,
				SHA1_AND_MGF1_SHA1),
			new Transport(KeyPairWithModeAndPaddingAlgorithm.RSA_ECB_OAEPWithSHA_1AndMGF1Padding, 1,
				SHA1_AND_MGF1_SHA1),
			new Transport(KeyPairWithModeAndPaddingAlgorithm.RSA_ECB_OAEPWithSHA256AndMGF1Padding,
				2, SHA256_AND_MGF1_SHA256),
			new Transport(KeyPairWithModeAndPaddingAlgorithm.RSA_ECB_OAEPWithSHA_256AndMGF1Padding,
				2, SHA256_AND_MGF1_SHA256),
			new Transport(() -> "rsa/ecb/oaepwithsha-256andmgf1padding", 2,
				SHA256_AND_MGF1_SHA256));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("transports")
	@DisplayName("the envelope names the key transport, whose parameters open the content key")
	void encrypt_namesTheKeyTransport_andItsParametersOpenTheContentKey(final Transport transport)
		throws Exception
	{
		Algorithm cipher = MysticSymmetricAlgorithm.AES_GCM_NO_PADDING;

		byte[] envelope = encryptorFor(cipher, transport.transformation()).encrypt(PAYLOAD);

		assertEquals(transport.id(), envelope[TRANSPORT_OFFSET], "the key transport");
		assertEquals(32, contentKeyOf(envelope, transport.parameters()).length,
			"the content key opens under the parameters of the transport");
		assertArrayEquals(PAYLOAD,
			decryptorFor(cipher, transport.transformation()).decrypt(envelope));
	}

	@Test
	@DisplayName("the SHA-256 transport takes MGF1 over SHA-256, not over SHA-1")
	void encrypt_withTheSha256Transport_masksWithSha256() throws Exception
	{
		byte[] envelope = encryptorFor(MysticSymmetricAlgorithm.AES_GCM_NO_PADDING,
			KeyPairWithModeAndPaddingAlgorithm.RSA_ECB_OAEPWithSHA_256AndMGF1Padding)
				.encrypt(PAYLOAD);
		OAEPParameterSpec sha256AndMgf1Sha1 = new OAEPParameterSpec("SHA-256", "MGF1",
			MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT);

		assertThrows(BadPaddingException.class, () -> contentKeyOf(envelope, sha256AndMgf1Sha1));
	}

	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = { "RSA/ECB/PKCS1Padding", "RSA/ECB/NoPadding" })
	@DisplayName("a key transport the envelope cannot name is refused before anything is encrypted")
	void encrypt_refusesAKeyTransportTheEnvelopeCannotName(final String transformation)
		throws Exception
	{
		PublicKeyEncryptor encryptor = encryptorFor(MysticSymmetricAlgorithm.AES_GCM_NO_PADDING,
			() -> transformation);

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> encryptor.encrypt(PAYLOAD));

		assertTrue(refused.getMessage().contains(transformation), refused.getMessage());
		assertTrue(refused.getMessage().contains("1 RSA/ECB/OAEPWithSHA1AndMGF1Padding"),
			refused.getMessage());
		assertTrue(refused.getMessage().contains("2 RSA/ECB/OAEPWithSHA256AndMGF1Padding"),
			refused.getMessage());
	}

	static Stream<Arguments> otherTransports()
	{
		return Stream.of(
			Arguments.of(KeyPairWithModeAndPaddingAlgorithm.RSA_ECB_OAEPWithSHA1AndMGF1Padding,
				KeyPairWithModeAndPaddingAlgorithm.RSA_ECB_OAEPWithSHA256AndMGF1Padding),
			Arguments.of(KeyPairWithModeAndPaddingAlgorithm.RSA_ECB_OAEPWithSHA256AndMGF1Padding,
				KeyPairWithModeAndPaddingAlgorithm.RSA_ECB_OAEPWithSHA1AndMGF1Padding),
			Arguments.of(KeyPairWithModeAndPaddingAlgorithm.RSA_ECB_OAEPWithSHA1AndMGF1Padding,
				KeyPairWithModeAndPaddingAlgorithm.RSA_ECB_PKCS1PADDING));
	}

	@ParameterizedTest(name = "written with {0}, opened with {1}")
	@MethodSource("otherTransports")
	@DisplayName("an envelope of one key transport is refused by a decryptor set to another, naming both")
	void decrypt_refusesAnEnvelopeOfAnotherKeyTransport_namingBoth(final Algorithm written,
		final Algorithm configured) throws Exception
	{
		Algorithm cipher = MysticSymmetricAlgorithm.AES_GCM_NO_PADDING;
		byte[] envelope = encryptorFor(cipher, written).encrypt(PAYLOAD);
		PrivateKeyDecryptor decryptor = decryptorFor(cipher, configured);

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> decryptor.decrypt(envelope));

		assertTrue(refused.getMessage().contains(written.getAlgorithm()), refused.getMessage());
		assertTrue(refused.getMessage().contains("set to " + configured.getAlgorithm()),
			refused.getMessage());
	}

	/**
	 * A damaged envelope, how it is damaged, and what the refusal names
	 *
	 * @param description
	 *            how the envelope is damaged
	 * @param damage
	 *            turns an intact envelope into the damaged one
	 * @param named
	 *            a part of the message the refusal must contain
	 */
	record Damage(String description, UnaryOperator<byte[]> damage, String named) {
		@Override
		public String toString()
		{
			return description;
		}
	}

	private static byte[] withByte(final byte[] envelope, final int offset, final int value)
	{
		byte[] damaged = envelope.clone();
		damaged[offset] = (byte)value;
		return damaged;
	}

	static Stream<Damage> damages()
	{
		return Stream.of(new Damage("no byte at all", e -> new byte[0], "truncated"),
			new Damage("cut inside the magic", e -> Arrays.copyOf(e, 3), "truncated"),
			new Damage("a changed magic", e -> withByte(e, 0, 'X'), "magic"),
			new Damage("a newer envelope version", e -> withByte(e, 4, 2), "newer"),
			new Damage("envelope version 0", e -> withByte(e, 4, 0), "version 0"),
			new Damage("an unknown key transport", e -> withByte(e, TRANSPORT_OFFSET, 0x7F),
				"key transport 127"),
			new Damage("key transport 0", e -> withByte(e, TRANSPORT_OFFSET, 0), "key transport 0"),
			new Damage("an unknown cipher", e -> withByte(e, CIPHER_OFFSET, 0x7F), "cipher 127"),
			new Damage("cut after the magic", e -> Arrays.copyOf(e, 4), "truncated"),
			new Damage("cut after the version", e -> Arrays.copyOf(e, 5), "truncated"),
			new Damage("cut inside the header", e -> Arrays.copyOf(e, 8), "truncated"),
			new Damage("cut inside the encrypted key", e -> Arrays.copyOf(e, KEY_OFFSET + 10),
				"truncated"),
			new Damage("an encrypted key of length 0",
				e -> withByte(withByte(e, KEY_LENGTH_OFFSET, 0), KEY_LENGTH_OFFSET + 1, 0),
				"encrypted key"),
			new Damage("a nonce length the cipher does not use",
				e -> withByte(e, nonceLengthOffset(e), 16), "nonce"),
			new Damage("cut inside the nonce", e -> Arrays.copyOf(e, nonceOffset(e) + 5),
				"truncated"),
			new Damage("nothing after the header", e -> Arrays.copyOf(e, headerLength(e)),
				"ciphertext"));
	}

	static Stream<Arguments> damagedEnvelopes()
	{
		return ciphers().map(arguments -> (Algorithm)arguments.get()[0])
			.flatMap(cipher -> damages().map(damage -> Arguments.of(cipher, damage)));
	}

	@ParameterizedTest(name = "{0}: {1}")
	@MethodSource("damagedEnvelopes")
	@DisplayName("a damaged envelope is refused with a message that names the damage")
	void decrypt_refusesADamagedEnvelope_withAMessageNamingTheDamage(final Algorithm cipher,
		final Damage damage) throws Exception
	{
		byte[] damaged = damage.damage().apply(encrypt(cipher));
		PrivateKeyDecryptor decryptor = decryptorFor(cipher);

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> decryptor.decrypt(damaged));

		assertTrue(refused.getMessage().contains(damage.named()),
			"the message names the damage (" + damage.named() + "): " + refused.getMessage());
	}

	/**
	 * Bytes that are no binary envelope and do not start with both bytes of the stream magic
	 * {@code AC ED}: one of the two alone does not send them to the Java deserialization
	 */
	static Stream<Arguments> withoutBothBytesOfTheStreamMagic()
	{
		return Stream.of(
			Arguments.of("AC, then 00 and more",
				new byte[] { (byte)0xAC, 0x00, 0x05, 0x73, 0x72, 0x00 }),
			Arguments.of("00, then ED and more",
				new byte[] { 0x00, (byte)0xED, 0x00, 0x05, 0x73, 0x72 }),
			Arguments.of("AC alone", new byte[] { (byte)0xAC }),
			Arguments.of("ED, then AC and more",
				new byte[] { (byte)0xED, (byte)0xAC, 0x00, 0x05, 0x73, 0x72 }));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("withoutBothBytesOfTheStreamMagic")
	@DisplayName("bytes without both bytes of the stream magic are read as the binary envelope, whose magic refuses them")
	void decrypt_readsBytesWithoutBothStreamMagicBytes_asTheBinaryEnvelope(final String described,
		final byte[] bytes) throws Exception
	{
		PrivateKeyDecryptor decryptor = decryptorFor(MysticSymmetricAlgorithm.AES_GCM_NO_PADDING);

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> decryptor.decrypt(bytes));

		assertTrue(refused.getMessage().contains("magic"),
			"the binary envelope refuses them by its magic: " + refused.getMessage());
	}

	@Test
	@DisplayName("the two bytes of the stream magic alone go to the legacy reader, whose stream ends there")
	void decrypt_readsTheTwoStreamMagicBytesAlone_asALegacyEnvelope() throws Exception
	{
		PrivateKeyDecryptor decryptor = decryptorFor(MysticSymmetricAlgorithm.AES_GCM_NO_PADDING);

		assertThrows(EOFException.class,
			() -> decryptor.decrypt(new byte[] { (byte)0xAC, (byte)0xED }));
	}

	static Stream<Arguments> otherCiphers()
	{
		return Stream.of(
			Arguments.of(MysticSymmetricAlgorithm.CHACHA20_POLY1305,
				MysticSymmetricAlgorithm.AES_GCM_NO_PADDING),
			Arguments.of(MysticSymmetricAlgorithm.AES_GCM_NO_PADDING,
				MysticSymmetricAlgorithm.CHACHA20_POLY1305));
	}

	@ParameterizedTest(name = "written with {0}, opened with {1}")
	@MethodSource("otherCiphers")
	@DisplayName("an envelope written with one cipher is refused by a decryptor set to another")
	void decrypt_refusesAnEnvelopeOfAnotherCipher_namingBoth(final Algorithm written,
		final Algorithm configured) throws Exception
	{
		byte[] envelope = encrypt(written);
		PrivateKeyDecryptor decryptor = decryptorFor(configured);

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> decryptor.decrypt(envelope));

		assertTrue(refused.getMessage().contains("written with " + written.getAlgorithm()),
			refused.getMessage());
		assertTrue(refused.getMessage().contains("set to " + configured.getAlgorithm()),
			refused.getMessage());
	}

	/**
	 * A part of the header that a forger seals the content with instead of the whole header
	 *
	 * @param description
	 *            which part
	 * @param from
	 *            where the part starts in the header
	 * @param upToTheNonce
	 *            whether the part ends before the nonce instead of at the end of the header
	 */
	record HeaderPart(String description, int from, boolean upToTheNonce) {
		@Override
		public String toString()
		{
			return description;
		}

		byte[] of(final byte[] envelope)
		{
			return Arrays.copyOfRange(envelope, from,
				upToTheNonce ? nonceOffset(envelope) : headerLength(envelope));
		}
	}

	static Stream<HeaderPart> headerParts()
	{
		return Stream.of(new HeaderPart("the header without its magic", 4, false),
			new HeaderPart("the header without magic, version, transport and cipher",
				KEY_LENGTH_OFFSET, false),
			new HeaderPart("the encrypted key and the nonce only", KEY_OFFSET, false),
			new HeaderPart("the header without its nonce", 0, true));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("headerParts")
	@DisplayName("content sealed with only a part of the header as authenticated data does not open")
	void decrypt_refusesContentSealedWithOnlyAPartOfItsHeader(final HeaderPart part)
		throws Exception
	{
		Algorithm cipher = MysticSymmetricAlgorithm.AES_GCM_NO_PADDING;
		byte[] envelope = encrypt(cipher);
		Cipher sealer = contentCipherByHand(cipher, envelope, Cipher.ENCRYPT_MODE);
		sealer.updateAAD(part.of(envelope));
		byte[] sealed = sealer.doFinal(PAYLOAD);
		byte[] forged = Arrays.copyOf(envelope, headerLength(envelope) + sealed.length);
		System.arraycopy(sealed, 0, forged, headerLength(envelope), sealed.length);

		assertThrows(AEADBadTagException.class, () -> decryptorFor(cipher).decrypt(forged));
	}

	@Test
	@DisplayName("content sealed without the header as authenticated data does not open")
	void decrypt_refusesContentThatWasNotSealedWithItsHeader() throws Exception
	{
		Algorithm cipher = MysticSymmetricAlgorithm.AES_GCM_NO_PADDING;
		byte[] envelope = encrypt(cipher);
		byte[] sealedWithoutHeader = contentCipherByHand(cipher, envelope, Cipher.ENCRYPT_MODE)
			.doFinal(PAYLOAD);
		byte[] forged = Arrays.copyOf(envelope,
			headerLength(envelope) + sealedWithoutHeader.length);
		System.arraycopy(sealedWithoutHeader, 0, forged, headerLength(envelope),
			sealedWithoutHeader.length);

		assertThrows(AEADBadTagException.class, () -> decryptorFor(cipher).decrypt(forged));
	}

	static Stream<Arguments> changedContents()
	{
		Stream<Arguments> changes = Stream.of(
			Arguments.of("a changed first byte of the ciphertext",
				(UnaryOperator<byte[]>)e -> withByte(e, headerLength(e), e[headerLength(e)] ^ 1)),
			Arguments.of("a changed last byte of the tag",
				(UnaryOperator<byte[]>)e -> withByte(e, e.length - 1, e[e.length - 1] ^ 1)),
			Arguments.of("a byte appended",
				(UnaryOperator<byte[]>)e -> Arrays.copyOf(e, e.length + 1)));
		return changes.flatMap(change -> aeadCiphers()
			.map(cipher -> Arguments.of(cipher, change.get()[0], change.get()[1])));
	}

	@ParameterizedTest(name = "{0}: {1}")
	@MethodSource("changedContents")
	@DisplayName("a changed or lengthened ciphertext fails the tag of an AEAD cipher")
	void decrypt_refusesAChangedCiphertext(final Algorithm cipher, final String description,
		final UnaryOperator<byte[]> change) throws Exception
	{
		byte[] changed = change.apply(encrypt(cipher));

		assertThrows(AEADBadTagException.class, () -> decryptorFor(cipher).decrypt(changed));
	}
}
