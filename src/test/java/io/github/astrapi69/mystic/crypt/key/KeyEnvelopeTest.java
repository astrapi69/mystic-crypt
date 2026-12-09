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

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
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
import io.github.astrapi69.crypt.data.factory.CipherFactory;
import io.github.astrapi69.crypt.data.factory.SecretKeyFactoryExtensions;
import io.github.astrapi69.crypt.data.model.CryptModel;
import io.github.astrapi69.mystic.crypt.algorithm.MysticSymmetricAlgorithm;

/**
 * The envelope that {@link PublicKeyEncryptor} writes around the hybrid ciphertext since 14.0
 * (#343), read back by {@link PrivateKeyDecryptor}. The layout is a persisted format, so these
 * tests pin it byte by byte:
 *
 * <pre>
 * offset     length  field
 * 0          4       magic "MCKE"
 * 4          1       envelope version, 1
 * 5          1       cipher of the content: 1 AES/GCM/NoPadding, 2 ChaCha20-Poly1305, 3 AES
 * 6          2       length n of the encrypted content key, unsigned big-endian
 * 8          n       the content key, encrypted with the public key
 * 8+n        1       length m of the nonce: 12 for the two AEAD ciphers, 0 for AES
 * 9+n        m       the nonce
 * 9+n+m      rest    the ciphertext of the content, with its tag for an AEAD cipher
 * </pre>
 *
 * For an AEAD cipher the header, every byte before the ciphertext, is the additional authenticated
 * data of the content. The legacy envelope, a Java-serialized object, stays readable
 * ({@link PublishedEnvelopesStillOpenTest}); only bytes that start with its stream magic
 * {@code AC ED} are read as one.
 */
class KeyEnvelopeTest
{

	private static final byte[] PAYLOAD = "<vault>a stand-in for the encrypted XML of a vault</vault>"
		.getBytes(StandardCharsets.UTF_8);

	/** The offset of the length of the encrypted content key */
	private static final int KEY_LENGTH_OFFSET = 6;

	/** The offset of the encrypted content key */
	private static final int KEY_OFFSET = 8;

	/** The length of the nonce of both AEAD ciphers */
	private static final int NONCE_LENGTH = 12;

	private static KeyPair keyPair;

	@BeforeAll
	static void generateAThrowawayKeyPair() throws Exception
	{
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
		Cipher rsa = CipherFactory.newCipher(
			KeyPairWithModeAndPaddingAlgorithm.RSA_ECB_OAEPWithSHA1AndMGF1Padding.getAlgorithm());
		rsa.init(Cipher.DECRYPT_MODE, keyPair.getPrivate());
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
			Arguments.of(MysticSymmetricAlgorithm.CHACHA20_POLY1305, 2, NONCE_LENGTH),
			Arguments.of(AesAlgorithm.AES, 3, 0));
	}

	static Stream<Algorithm> aeadCiphers()
	{
		return Stream.of(MysticSymmetricAlgorithm.AES_GCM_NO_PADDING,
			MysticSymmetricAlgorithm.CHACHA20_POLY1305);
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("ciphers")
	@DisplayName("the envelope starts with its magic, version, cipher and lengths, and opens again")
	void encrypt_writesTheEnvelope_andDecryptOpensIt(final Algorithm cipher, final int cipherId,
		final int nonceLength) throws Exception
	{
		byte[] envelope = encrypt(cipher);

		assertArrayEquals("MCKE".getBytes(StandardCharsets.US_ASCII),
			Arrays.copyOfRange(envelope, 0, 4), "the magic");
		assertEquals(1, envelope[4], "the envelope version");
		assertEquals(cipherId, envelope[5], "the cipher of the content");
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

		assertEquals(1, envelope[5], "the cipher of the content");
		assertArrayEquals(PAYLOAD, decryptorFor(cipher).decrypt(envelope));
	}

	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = { "AES/ECB/PKCS5Padding", "AES/CBC/PKCS5Padding" })
	@DisplayName("a content cipher the envelope cannot name is refused before anything is encrypted")
	void encrypt_refusesACipherTheEnvelopeCannotName(final String transformation) throws Exception
	{
		PublicKeyEncryptor encryptor = encryptorFor(() -> transformation);

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> encryptor.encrypt(PAYLOAD));

		assertTrue(refused.getMessage().contains(transformation), refused.getMessage());
		assertTrue(refused.getMessage().contains("AES/GCM/NoPadding"), refused.getMessage());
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
	 * @param needsANonce
	 *            whether the damage reaches into a nonce, which only the AEAD ciphers have
	 */
	record Damage(String description, UnaryOperator<byte[]> damage, String named,
		boolean needsANonce) {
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
		return Stream.of(new Damage("no byte at all", e -> new byte[0], "truncated", false),
			new Damage("cut inside the magic", e -> Arrays.copyOf(e, 3), "truncated", false),
			new Damage("a changed magic", e -> withByte(e, 0, 'X'), "magic", false),
			new Damage("a newer envelope version", e -> withByte(e, 4, 2), "newer", false),
			new Damage("envelope version 0", e -> withByte(e, 4, 0), "version 0", false),
			new Damage("an unknown cipher", e -> withByte(e, 5, 0x7F), "127", false),
			new Damage("cut after the magic", e -> Arrays.copyOf(e, 4), "truncated", false),
			new Damage("cut inside the header", e -> Arrays.copyOf(e, 7), "truncated", false),
			new Damage("cut inside the encrypted key", e -> Arrays.copyOf(e, KEY_OFFSET + 10),
				"truncated", false),
			new Damage("an encrypted key of length 0",
				e -> withByte(withByte(e, KEY_LENGTH_OFFSET, 0), KEY_LENGTH_OFFSET + 1, 0),
				"encrypted key", false),
			new Damage("a nonce length the cipher does not use",
				e -> withByte(e, nonceLengthOffset(e), 16), "nonce", false),
			new Damage("cut inside the nonce", e -> Arrays.copyOf(e, nonceOffset(e) + 5),
				"truncated", true),
			new Damage("nothing after the header", e -> Arrays.copyOf(e, headerLength(e)),
				"ciphertext", false));
	}

	static Stream<Arguments> damagedEnvelopes()
	{
		return ciphers().map(arguments -> (Algorithm)arguments.get()[0])
			.flatMap(cipher -> damages()
				.filter(damage -> !damage.needsANonce() || cipher != AesAlgorithm.AES)
				.map(damage -> Arguments.of(cipher, damage)));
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

	static Stream<Arguments> otherCiphers()
	{
		return Stream.of(
			Arguments.of(MysticSymmetricAlgorithm.CHACHA20_POLY1305,
				MysticSymmetricAlgorithm.AES_GCM_NO_PADDING),
			Arguments.of(MysticSymmetricAlgorithm.AES_GCM_NO_PADDING, AesAlgorithm.AES),
			Arguments.of(AesAlgorithm.AES, MysticSymmetricAlgorithm.AES_GCM_NO_PADDING));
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
			new HeaderPart("the header without magic, version and cipher", KEY_LENGTH_OFFSET,
				false),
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
