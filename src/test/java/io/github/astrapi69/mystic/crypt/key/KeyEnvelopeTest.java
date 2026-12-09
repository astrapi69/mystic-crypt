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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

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
 * ({@link PublishedEnvelopesStillOpenTest}).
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

	private static byte[] encrypt(final Algorithm cipher) throws Exception
	{
		CryptModel<Cipher, PublicKey, byte[]> publicKeyModel = CryptModel
			.<Cipher, PublicKey, byte[]> builder().key(keyPair.getPublic()).build();
		return new PublicKeyEncryptor(publicKeyModel, contentKeyModel(cipher)).encrypt(PAYLOAD);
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

	static Stream<Arguments> ciphers()
	{
		return Stream.of(Arguments.of(MysticSymmetricAlgorithm.AES_GCM_NO_PADDING, 1, NONCE_LENGTH),
			Arguments.of(MysticSymmetricAlgorithm.CHACHA20_POLY1305, 2, NONCE_LENGTH),
			Arguments.of(AesAlgorithm.AES, 3, 0));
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

	/**
	 * A damaged envelope, how it is damaged, and what the refusal names
	 *
	 * @param description
	 *            how the envelope is damaged
	 * @param damage
	 *            turns an intact AES-GCM envelope into the damaged one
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
		return Stream.of(new Damage("a newer envelope version", e -> withByte(e, 4, 2), "newer"),
			new Damage("envelope version 0", e -> withByte(e, 4, 0), "version 0"),
			new Damage("an unknown cipher", e -> withByte(e, 5, 0x7F), "127"),
			new Damage("cut after the magic", e -> Arrays.copyOf(e, 4), "truncated"),
			new Damage("cut inside the header", e -> Arrays.copyOf(e, 7), "truncated"),
			new Damage("cut inside the encrypted key", e -> Arrays.copyOf(e, KEY_OFFSET + 10),
				"truncated"),
			new Damage("an encrypted key of length 0",
				e -> withByte(withByte(e, KEY_LENGTH_OFFSET, 0), KEY_LENGTH_OFFSET + 1, 0),
				"encrypted key"),
			new Damage("a nonce length the cipher does not use",
				e -> withByte(e, nonceLengthOffset(e), 16), "nonce"),
			new Damage("cut inside the nonce", e -> Arrays.copyOf(e, nonceLengthOffset(e) + 1 + 5),
				"truncated"),
			new Damage("nothing after the header",
				e -> Arrays.copyOf(e, nonceLengthOffset(e) + 1 + NONCE_LENGTH), "ciphertext"));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("damages")
	@DisplayName("a damaged envelope is refused with a message that names the damage")
	void decrypt_refusesADamagedEnvelope_withAMessageNamingTheDamage(final Damage damage)
		throws Exception
	{
		byte[] damaged = damage.damage()
			.apply(encrypt(MysticSymmetricAlgorithm.AES_GCM_NO_PADDING));
		PrivateKeyDecryptor decryptor = decryptorFor(MysticSymmetricAlgorithm.AES_GCM_NO_PADDING);

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> decryptor.decrypt(damaged));

		assertTrue(refused.getMessage().contains(damage.named()),
			"the message names the damage (" + damage.named() + "): " + refused.getMessage());
	}

	@Test
	@DisplayName("an envelope written with one cipher is refused by a decryptor set to another")
	void decrypt_refusesAnEnvelopeOfAnotherCipher_namingBoth() throws Exception
	{
		byte[] envelope = encrypt(MysticSymmetricAlgorithm.CHACHA20_POLY1305);
		PrivateKeyDecryptor decryptor = decryptorFor(MysticSymmetricAlgorithm.AES_GCM_NO_PADDING);

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> decryptor.decrypt(envelope));

		assertTrue(refused.getMessage().contains("ChaCha20-Poly1305"), refused.getMessage());
		assertTrue(refused.getMessage().contains("AES/GCM/NoPadding"), refused.getMessage());
	}

	@Test
	@DisplayName("content sealed without the header as authenticated data does not open")
	void decrypt_refusesContentThatWasNotSealedWithItsHeader() throws Exception
	{
		byte[] envelope = encrypt(MysticSymmetricAlgorithm.AES_GCM_NO_PADDING);
		int nonceOffset = nonceLengthOffset(envelope) + 1;
		int headerLength = nonceOffset + NONCE_LENGTH;
		Cipher rsa = CipherFactory.newCipher(
			KeyPairWithModeAndPaddingAlgorithm.RSA_ECB_OAEPWithSHA1AndMGF1Padding.getAlgorithm());
		rsa.init(Cipher.DECRYPT_MODE, keyPair.getPrivate());
		byte[] contentKey = rsa
			.doFinal(Arrays.copyOfRange(envelope, KEY_OFFSET, nonceLengthOffset(envelope)));
		Cipher withoutHeader = Cipher.getInstance("AES/GCM/NoPadding");
		withoutHeader.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(contentKey, "AES"),
			new GCMParameterSpec(128, Arrays.copyOfRange(envelope, nonceOffset, headerLength)));
		byte[] sealedWithoutHeader = withoutHeader.doFinal(PAYLOAD);
		byte[] forged = Arrays.copyOf(envelope, headerLength + sealedWithoutHeader.length);
		System.arraycopy(sealedWithoutHeader, 0, forged, headerLength, sealedWithoutHeader.length);

		assertThrows(AEADBadTagException.class,
			() -> decryptorFor(MysticSymmetricAlgorithm.AES_GCM_NO_PADDING).decrypt(forged));
	}
}
