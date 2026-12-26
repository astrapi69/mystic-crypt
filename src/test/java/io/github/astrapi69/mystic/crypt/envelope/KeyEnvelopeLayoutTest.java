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
package io.github.astrapi69.mystic.crypt.envelope;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.stream.Stream;

import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The layout of {@link KeyEnvelope} and the numbers of {@link KeyTransport} and
 * {@link EnvelopeCipher}, without any cryptography: the bytes the envelope stores are filler of the
 * right lengths, so the bounds of the two length fields can be reached that a real key never
 * reaches.
 */
class KeyEnvelopeLayoutTest
{

	private static final byte[] CIPHERTEXT = { 1, 2, 3 };

	private static byte[] filler(final int length, final int value)
	{
		byte[] bytes = new byte[length];
		Arrays.fill(bytes, (byte)value);
		return bytes;
	}

	@Test
	@DisplayName("the numbers of the ciphers are part of the persisted format and do not change")
	void cipherIds_arePinned()
	{
		assertEquals(1, EnvelopeCipher.AES_GCM.id());
		assertEquals(2, EnvelopeCipher.CHACHA20_POLY1305.id());
		assertEquals(2, EnvelopeCipher.values().length,
			"the envelope names the two authenticated ciphers and nothing else");
	}

	@Test
	@DisplayName("the numbers of the key transports and their parameters are part of the persisted format")
	void keyTransports_arePinned()
	{
		assertEquals(1, KeyTransport.RSA_OAEP_SHA1.id());
		assertEquals(2, KeyTransport.RSA_OAEP_SHA256.id());
		assertEquals(2, KeyTransport.values().length);
		assertParameters("SHA-1", MGF1ParameterSpec.SHA1, KeyTransport.RSA_OAEP_SHA1.parameters());
		assertParameters("SHA-256", MGF1ParameterSpec.SHA256,
			KeyTransport.RSA_OAEP_SHA256.parameters());
		assertEquals("RSA/ECB/OAEPPadding", KeyTransport.TRANSFORMATION);
	}

	private static void assertParameters(final String hash, final MGF1ParameterSpec maskHash,
		final OAEPParameterSpec parameters)
	{
		assertEquals(hash, parameters.getDigestAlgorithm(), "the hash of the label");
		assertEquals("MGF1", parameters.getMGFAlgorithm());
		assertEquals(maskHash.getDigestAlgorithm(),
			((MGF1ParameterSpec)parameters.getMGFParameters()).getDigestAlgorithm(),
			"the hash of MGF1");
		assertArrayEquals(new byte[0], ((PSource.PSpecified)parameters.getPSource()).getValue(),
			"the empty label");
	}

	@ParameterizedTest(name = "an encrypted key of {0} bytes")
	@ValueSource(ints = { 1, 255, 256, 65535 })
	@DisplayName("an encrypted key from 1 to 65535 bytes is written big-endian and read back")
	void header_writesTheKeyLengthBigEndian_andReadGivesThePartsBack(final int keyLength)
	{
		byte[] encryptedKey = filler(keyLength, 0x5A);
		byte[] nonce = filler(12, 0x3C);
		byte[] header = KeyEnvelope.header(KeyTransport.RSA_OAEP_SHA256, EnvelopeCipher.AES_GCM,
			encryptedKey, nonce);

		KeyEnvelope envelope = KeyEnvelope.read(KeyEnvelope.write(header, CIPHERTEXT));

		assertEquals(2, header[5], "the key transport");
		assertEquals(1, header[6], "the cipher of the content");
		assertEquals(keyLength >>> 8, header[7] & 0xFF, "the high byte of the key length");
		assertEquals(keyLength & 0xFF, header[8] & 0xFF, "the low byte of the key length");
		assertSame(KeyTransport.RSA_OAEP_SHA256, envelope.transport());
		assertSame(EnvelopeCipher.AES_GCM, envelope.cipher());
		assertArrayEquals(encryptedKey, envelope.encryptedKey());
		assertArrayEquals(nonce, envelope.nonce());
		assertArrayEquals(header, envelope.header());
		assertArrayEquals(CIPHERTEXT, envelope.ciphertext());
	}

	@Test
	@DisplayName("an envelope cut anywhere before its ciphertext is refused, never read past its end")
	void read_refusesAnEnvelopeCutAnywhereBeforeItsCiphertext()
	{
		byte[] header = KeyEnvelope.header(KeyTransport.RSA_OAEP_SHA256, EnvelopeCipher.AES_GCM,
			filler(32, 0x5A), filler(12, 0x3C));

		for (int length = 0; length <= header.length; length++)
		{
			byte[] cut = Arrays.copyOf(header, length);
			assertThrows(IllegalArgumentException.class, () -> KeyEnvelope.read(cut),
				"cut to " + length + " of the header's " + header.length + " bytes");
		}
	}

	@ParameterizedTest(name = "an encrypted key of {0} bytes")
	@ValueSource(ints = { 0, 65536 })
	@DisplayName("an encrypted key the two length bytes cannot store is refused")
	void header_refusesAnEncryptedKeyOutsideTheLengthField(final int keyLength)
	{
		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> KeyEnvelope.header(KeyTransport.RSA_OAEP_SHA1, EnvelopeCipher.AES_GCM,
				filler(keyLength, 1), filler(12, 2)));

		assertTrue(refused.getMessage().contains("1 to 65535"), refused.getMessage());
		assertTrue(refused.getMessage().contains(String.valueOf(keyLength)), refused.getMessage());
	}

	static Stream<Arguments> wrongNonces()
	{
		return Stream.of(Arguments.of(EnvelopeCipher.AES_GCM, 0),
			Arguments.of(EnvelopeCipher.CHACHA20_POLY1305, 16),
			Arguments.of(EnvelopeCipher.AES_GCM, 13));
	}

	@ParameterizedTest(name = "{0} with a nonce of {1} bytes")
	@MethodSource("wrongNonces")
	@DisplayName("a nonce of another length than the cipher takes is refused")
	void header_refusesANonceOfAnotherLength(final EnvelopeCipher cipher, final int nonceLength)
	{
		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> KeyEnvelope.header(KeyTransport.RSA_OAEP_SHA1, cipher, filler(256, 1),
				filler(nonceLength, 2)));

		assertTrue(refused.getMessage().contains("nonce of " + nonceLength), refused.getMessage());
	}

	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = { "AES/GCM/NoPadding", "aes/gcm/nopadding", "Aes/Gcm/NoPadding" })
	@DisplayName("a transformation is matched without regard to case, as the JCA matches it")
	void ofTransformation_ignoresCase(final String transformation)
	{
		assertSame(EnvelopeCipher.AES_GCM, EnvelopeCipher.ofTransformation(transformation));
	}

	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = { "AES", "AES/ECB/PKCS5Padding", "AES/CBC/PKCS5Padding", "DESede" })
	@DisplayName("a transformation the envelope cannot name is refused, naming the ones it can")
	void ofTransformation_refusesATransformationTheEnvelopeCannotName(final String transformation)
	{
		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> EnvelopeCipher.ofTransformation(transformation));

		assertTrue(refused.getMessage().contains(transformation), refused.getMessage());
		assertTrue(refused.getMessage().contains("1 AES/GCM/NoPadding"), refused.getMessage());
		assertTrue(refused.getMessage().contains("2 ChaCha20-Poly1305"), refused.getMessage());
	}

	@ParameterizedTest(name = "cipher {0}")
	@ValueSource(ints = { 0, 3, 255 })
	@DisplayName("a cipher number no cipher has is refused")
	void ofId_refusesAnUnknownNumber(final int id)
	{
		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> EnvelopeCipher.ofId(id));

		assertTrue(refused.getMessage().contains("cipher " + id), refused.getMessage());
	}

	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = { "RSA/ECB/OAEPWithSHA1AndMGF1Padding",
			"RSA/ECB/OAEPWithSHA-1AndMGF1Padding", "rsa/ecb/oaepwithsha1andmgf1padding" })
	@DisplayName("both spellings of SHA-1 name the SHA-1 transport, without regard to case")
	void keyTransportOfTransformation_namesSha1(final String transformation)
	{
		assertSame(KeyTransport.RSA_OAEP_SHA1,
			KeyTransport.ofTransformation(transformation).orElseThrow());
	}

	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = { "RSA/ECB/OAEPWithSHA256AndMGF1Padding",
			"RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "RSA/ECB/OAEPWITHSHA-256ANDMGF1PADDING" })
	@DisplayName("both spellings of SHA-256 name the SHA-256 transport, without regard to case")
	void keyTransportOfTransformation_namesSha256(final String transformation)
	{
		assertSame(KeyTransport.RSA_OAEP_SHA256,
			KeyTransport.ofTransformation(transformation).orElseThrow());
	}

	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = { "RSA/ECB/PKCS1Padding", "RSA/ECB/NoPadding", "RSA/ECB/OAEPPadding",
			"RSA/ECB/OAEPWithSHA-384AndMGF1Padding", "RSA" })
	@DisplayName("a transformation the envelope cannot name as its key transport names none")
	void keyTransportOfTransformation_namesNoneForAnotherTransformation(final String transformation)
	{
		assertTrue(KeyTransport.ofTransformation(transformation).isEmpty(), transformation);
	}

	@ParameterizedTest(name = "key transport {0}")
	@ValueSource(ints = { 0, 3, 255 })
	@DisplayName("a key transport number no transport has is refused, naming the known ones")
	void keyTransportOfId_refusesAnUnknownNumber(final int id)
	{
		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> KeyTransport.ofId(id));

		assertTrue(refused.getMessage().contains("key transport " + id), refused.getMessage());
		assertTrue(
			refused.getMessage().contains(
				"1 RSA/ECB/OAEPWithSHA1AndMGF1Padding, 2 RSA/ECB/OAEPWithSHA256AndMGF1Padding"),
			refused.getMessage());
	}
}
