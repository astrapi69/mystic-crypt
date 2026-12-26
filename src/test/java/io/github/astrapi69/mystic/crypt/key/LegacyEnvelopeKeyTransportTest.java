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
import java.security.spec.MGF1ParameterSpec;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.OAEPParameterSpec;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.crypt.api.algorithm.AesAlgorithm;
import io.github.astrapi69.crypt.api.algorithm.Algorithm;
import io.github.astrapi69.crypt.data.factory.SecretKeyFactoryExtensions;
import io.github.astrapi69.crypt.data.model.CryptModel;
import io.github.astrapi69.mystic.crypt.algorithm.MysticSymmetricAlgorithm;
import io.github.astrapi69.mystic.crypt.provider.SecurityProviderSupport;

/**
 * The key transport of the legacy envelope, which the releases before 14.0 wrote. The envelope
 * names none: {@link PrivateKeyDecryptor} decrypts its content key with the cipher of its own
 * model, and reads the envelope only when that cipher is an RSA cipher with an OAEP padding, of
 * whatever digest; with a cipher created with any other transformation it refuses a legacy
 * envelope. The provider that answers the transformation sets the parameters of the padding, so two
 * spellings of one digest can be two transports: with SHA-256 the JDK answers the spelling with the
 * hyphen and Bouncy Castle the one without, each with its own mask hash. The envelopes are built by
 * hand ({@link LegacyEnvelopes}), each with its content key encrypted under the transformation the
 * test names and its content under {@code AES/GCM/NoPadding}.
 */
class LegacyEnvelopeKeyTransportTest
{

	private static final byte[] PAYLOAD = "<vault>a stand-in for the encrypted XML of a vault</vault>"
		.getBytes(StandardCharsets.UTF_8);

	private static final String CONTENT_CIPHER = "AES/GCM/NoPadding";

	private static KeyPair keyPair;

	@BeforeAll
	static void generateAThrowawayKeyPair() throws Exception
	{
		SecurityProviderSupport.ensureBouncyCastle();
		KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(2048);
		keyPair = generator.generateKeyPair();
	}

	private static PrivateKeyDecryptor decryptorSetTo(final String keyTransformation)
		throws Exception
	{
		Algorithm keyTransport = () -> keyTransformation;
		CryptModel<Cipher, PrivateKey, byte[]> privateKeyModel = CryptModel
			.<Cipher, PrivateKey, byte[]> builder().key(keyPair.getPrivate())
			.algorithm(keyTransport).build();
		return new PrivateKeyDecryptor(privateKeyModel,
			MysticSymmetricAlgorithm.AES_GCM_NO_PADDING);
	}

	private static byte[] sealedUnder(final String keyTransformation) throws Exception
	{
		SecretKey contentKey = SecretKeyFactoryExtensions
			.newSecretKey(AesAlgorithm.AES.getAlgorithm(), 256);
		return LegacyEnvelopes.sealedUnder(keyTransformation, keyPair.getPublic(), CONTENT_CIPHER,
			contentKey, PAYLOAD);
	}

	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = { "RSA/ECB/OAEPWithSHA1AndMGF1Padding",
			"RSA/ECB/OAEPWithSHA-1AndMGF1Padding", "RSA/ECB/OAEPWithSHA256AndMGF1Padding",
			"RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "RSA/ECB/OAEPWithSHA-512AndMGF1Padding",
			"RSA/ECB/OAEPWithSHA-512/256AndMGF1Padding", "RSA/ECB/OAEPPadding",
			"rsa/ecb/oaepwithsha-256andmgf1padding" })
	@DisplayName("a legacy envelope opens with the RSA-OAEP key transport its content key was encrypted under")
	void decrypt_opensALegacyEnvelope_withTheRsaOaepKeyTransportItWasWrittenWith(
		final String keyTransformation) throws Exception
	{
		byte[] envelope = sealedUnder(keyTransformation);

		assertEquals((byte)0xAC, envelope[0], "the stream magic");
		assertArrayEquals(PAYLOAD, decryptorSetTo(keyTransformation).decrypt(envelope));
	}

	@ParameterizedTest(name = "written with {0}, read with {1}")
	@CsvSource({ "RSA/ECB/OAEPWithSHA256AndMGF1Padding, RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
			"RSA/ECB/OAEPWithSHA-256AndMGF1Padding, RSA/ECB/OAEPWithSHA256AndMGF1Padding" })
	@DisplayName("the two spellings of RSA-OAEP with SHA-256 are two key transports: a legacy envelope written with one does not open with the other")
	void decrypt_failsOnTheContentKey_whenTheEnvelopeWasWrittenWithTheOtherSpellingOfSha256(
		final String written, final String read) throws Exception
	{
		byte[] envelope = sealedUnder(written);
		PrivateKeyDecryptor decryptor = decryptorSetTo(read);

		assertThrows(BadPaddingException.class, () -> decryptor.decrypt(envelope));
	}

	@ParameterizedTest(name = "{0} masks with MGF1 over {1}")
	@CsvSource({ "RSA/ECB/OAEPWithSHA256AndMGF1Padding, SHA-256",
			"RSA/ECB/OAEPWithSHA-256AndMGF1Padding, SHA-1" })
	@DisplayName("the provider that answers a spelling of RSA-OAEP with SHA-256 sets the mask hash: MGF1 over SHA-256 without the hyphen, MGF1 over SHA-1 with it")
	void theCipherOfTheModel_hasTheMaskHashOfTheProviderThatAnswersTheSpelling(
		final String keyTransformation, final String maskHash) throws Exception
	{
		Cipher keyCipher = decryptorSetTo(keyTransformation).getModel().getCipher();

		OAEPParameterSpec parameters = keyCipher.getParameters()
			.getParameterSpec(OAEPParameterSpec.class);

		assertEquals("SHA-256", parameters.getDigestAlgorithm());
		assertEquals(maskHash,
			((MGF1ParameterSpec)parameters.getMGFParameters()).getDigestAlgorithm());
	}

	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = { "AES", "AES/GCM/NoPadding", "RSA/ECB/NoPadding" })
	@DisplayName("the check is on the cipher that decrypts the content key: a model given a cipher that is no RSA cipher with an OAEP padding refuses a legacy envelope and names the cipher")
	void decrypt_refusesALegacyEnvelope_whenTheCipherOfTheModelIsNoRsaOaepCipher(
		final String cipherOfTheModel) throws Exception
	{
		String rsaOaep = "RSA/ECB/OAEPWithSHA1AndMGF1Padding";
		byte[] envelope = sealedUnder(rsaOaep);
		PrivateKeyDecryptor decryptor = decryptorSetTo(rsaOaep);
		decryptor.getModel().setCipher(Cipher.getInstance(cipherOfTheModel));

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> decryptor.decrypt(envelope));

		assertTrue(refused.getMessage().contains("RSA-OAEP"), refused.getMessage());
		assertTrue(refused.getMessage().contains("set to " + cipherOfTheModel),
			refused.getMessage());
	}
}
