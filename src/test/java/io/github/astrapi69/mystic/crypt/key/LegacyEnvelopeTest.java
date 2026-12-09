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

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.util.stream.Stream;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.crypt.api.algorithm.AesAlgorithm;
import io.github.astrapi69.crypt.api.algorithm.Algorithm;
import io.github.astrapi69.crypt.data.factory.SecretKeyFactoryExtensions;
import io.github.astrapi69.crypt.data.model.CryptModel;
import io.github.astrapi69.mystic.crypt.algorithm.MysticSymmetricAlgorithm;
import io.github.astrapi69.mystic.crypt.provider.SecurityProviderSupport;

/**
 * The legacy envelope, which the releases before 14.0 wrote, is read through
 * {@link PrivateKeyDecryptor} with the content cipher the decryptor is set to, for each of the
 * three ciphers those releases wrote: {@code AES/GCM/NoPadding}, the default since 11.0.0,
 * {@code ChaCha20-Poly1305} since 11.0.0, and the bare {@code AES} before that (#343). The
 * envelopes are built by hand ({@link LegacyEnvelopes}), so the test does not depend on what
 * {@link PublicKeyEncryptor} writes today; {@link PublishedEnvelopesStillOpenTest} checks the
 * envelopes the published releases themselves write.
 */
class LegacyEnvelopeTest
{

	private static final byte[] PAYLOAD = "<vault>a stand-in for the encrypted XML of a vault</vault>"
		.getBytes(StandardCharsets.UTF_8);

	private static KeyPair keyPair;

	@BeforeAll
	static void generateAThrowawayKeyPair() throws Exception
	{
		SecurityProviderSupport.ensureBouncyCastle();
		KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(2048);
		keyPair = generator.generateKeyPair();
	}

	private static PrivateKeyDecryptor decryptorFor(final Algorithm cipher) throws Exception
	{
		CryptModel<Cipher, PrivateKey, byte[]> privateKeyModel = CryptModel
			.<Cipher, PrivateKey, byte[]> builder().key(keyPair.getPrivate()).build();
		return new PrivateKeyDecryptor(privateKeyModel, cipher);
	}

	private static byte[] sealed(final String transformation) throws Exception
	{
		SecretKey contentKey = SecretKeyFactoryExtensions
			.newSecretKey(AesAlgorithm.AES.getAlgorithm(), 256);
		return LegacyEnvelopes.sealed(keyPair.getPublic(), transformation, contentKey, PAYLOAD);
	}

	static Stream<Arguments> legacyCiphers()
	{
		return Stream.of(
			Arguments.of(MysticSymmetricAlgorithm.AES_GCM_NO_PADDING, "AES/GCM/NoPadding"),
			Arguments.of(MysticSymmetricAlgorithm.CHACHA20_POLY1305, "ChaCha20-Poly1305"),
			Arguments.of(AesAlgorithm.AES, "AES"));
	}

	@ParameterizedTest(name = "{1}")
	@MethodSource("legacyCiphers")
	@DisplayName("a legacy envelope opens with the cipher it was written with")
	void decrypt_opensALegacyEnvelope_withTheCipherItWasWrittenWith(final Algorithm cipher,
		final String transformation) throws Exception
	{
		byte[] envelope = sealed(transformation);

		assertEquals((byte)0xAC, envelope[0], "the stream magic");
		assertArrayEquals(PAYLOAD, decryptorFor(cipher).decrypt(envelope));
	}

	static Stream<Arguments> otherCases()
	{
		return Stream.of(Arguments.of("aes/gcm/nopadding", "AES/GCM/NoPadding"),
			Arguments.of("AES/Gcm/NoPadding", "AES/GCM/NoPadding"),
			Arguments.of("CHACHA20-POLY1305", "ChaCha20-Poly1305"), Arguments.of("aes", "AES"));
	}

	@ParameterizedTest(name = "set to {0}, written with {1}")
	@MethodSource("otherCases")
	@DisplayName("a decryptor set to the cipher in another case opens a legacy envelope, as it opens the binary one")
	void decrypt_opensALegacyEnvelope_withTheCipherInAnotherCase(final String configured,
		final String written) throws Exception
	{
		Algorithm cipher = () -> configured;

		assertArrayEquals(PAYLOAD, decryptorFor(cipher).decrypt(sealed(written)));
	}
}
