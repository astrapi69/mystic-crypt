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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InvalidObjectException;
import java.io.ObjectOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.util.function.Function;
import java.util.stream.Stream;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;

import org.apache.commons.lang3.SerializationUtils;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.crypt.api.algorithm.AesAlgorithm;
import io.github.astrapi69.crypt.api.algorithm.key.KeyPairGeneratorAlgorithm;
import io.github.astrapi69.crypt.data.factory.KeyPairFactory;
import io.github.astrapi69.crypt.data.factory.SecretKeyFactoryExtensions;
import io.github.astrapi69.crypt.data.key.PrivateKeyExtensions;
import io.github.astrapi69.crypt.data.key.reader.PrivateKeyReader;
import io.github.astrapi69.crypt.data.model.AesRsaCryptModel;
import io.github.astrapi69.crypt.data.model.CryptModel;
import io.github.astrapi69.file.search.PathFinder;
import io.github.astrapi69.mystic.crypt.algorithm.MysticSymmetricAlgorithm;
import io.github.astrapi69.random.object.RandomStringFactory;

/**
 * The unit test class for the class {@link PrivateKeyDecryptor}
 */
public class PrivateKeyDecryptorTest
{

	/**
	 * Sets up method will be invoked before every unit test method in this class
	 */
	@BeforeEach
	protected void setUp()
	{
		Security.addProvider(new BouncyCastleProvider());
	}

	/**
	 * One constructor-variant case: the round trip is identical, only how encryptor and decryptor
	 * are constructed (bare keys vs {@link CryptModel} objects) differs.
	 */
	record ConstructorCase(String description,
		ThrowingFunction<PublicKey, PublicKeyEncryptor> encryptorFactory,
		ThrowingFunction<PrivateKey, PrivateKeyDecryptor> decryptorFactory) {
	}

	static Stream<ConstructorCase> constructorCases()
	{
		return Stream.of(
			new ConstructorCase("bare key constructors", PublicKeyEncryptor::new,
				PrivateKeyDecryptor::new),
			new ConstructorCase("CryptModel constructors", publicKey -> {
				CryptModel<Cipher, PublicKey, byte[]> encryptModel = CryptModel
					.<Cipher, PublicKey, byte[]> builder().key(publicKey).build();
				SecretKey symmetricKey = SecretKeyFactoryExtensions
					.newSecretKey(AesAlgorithm.AES.getAlgorithm(), 256);
				CryptModel<Cipher, SecretKey, String> symmetricKeyModel = CryptModel
					.<Cipher, SecretKey, String> builder().key(symmetricKey)
					.algorithm(MysticSymmetricAlgorithm.CHACHA20_POLY1305)
					.operationMode(Cipher.ENCRYPT_MODE).build();
				return new PublicKeyEncryptor(encryptModel, symmetricKeyModel);
			}, privateKey -> new PrivateKeyDecryptor(
				CryptModel.<Cipher, PrivateKey, byte[]> builder().key(privateKey).build(),
				MysticSymmetricAlgorithm.CHACHA20_POLY1305)));
	}

	/**
	 * Test method for the {@link PublicKeyEncryptor}/{@link PrivateKeyDecryptor} round trip over
	 * every constructor variant
	 *
	 * @param testCase
	 *            the constructor-variant case
	 * @throws Exception
	 *             is thrown if instantiation of the cipher object fails.
	 */
	@ParameterizedTest
	@MethodSource("constructorCases")
	public void testEncryptDecryptRoundTrip(ConstructorCase testCase) throws Exception
	{
		String plainText = RandomStringFactory.newRandomLongString(10000000);
		byte[] testBytes = plainText.getBytes("UTF-8");

		File derDir = new File(PathFinder.getSrcTestResourcesDir(), "der");
		PrivateKey privateKey = PrivateKeyReader.readPrivateKey(new File(derDir, "private.der"));
		PublicKey publicKey = PrivateKeyExtensions.generatePublicKey(privateKey);

		PublicKeyEncryptor encryptor = testCase.encryptorFactory().apply(publicKey);
		assertNotNull(encryptor);
		byte[] encrypted = encryptor.encrypt(testBytes);

		PrivateKeyDecryptor decryptor = testCase.decryptorFactory().apply(privateKey);
		assertNotNull(decryptor);
		byte[] decrypted = decryptor.decrypt(encrypted);
		assertNotNull(decrypted);
		assertEquals(plainText, new String(decrypted, "UTF-8"), testCase.description());
	}

	/** A factory whose construction may throw - the cipher constructors declare exceptions. */
	@FunctionalInterface
	interface ThrowingFunction<T, R>
	{
		R apply(T input) throws Exception;
	}

	/**
	 * Test method for {@link PrivateKeyDecryptor#decrypt(byte[])}: a symmetric blob of the legacy
	 * serialized envelope of exactly the nonce length is <em>not</em> rejected by the length guard
	 * (it fails later during GCM decryption). This pins the boundary of the
	 * {@code symmetricBlob.length < NONCE_LENGTH} check so a {@code <=} mutant is caught. The
	 * envelope is built here the way the releases before 14.0 wrote it, with the content key
	 * encrypted by the public key, so the test does not depend on what {@link PublicKeyEncryptor}
	 * writes today.
	 *
	 * @throws Exception
	 *             is thrown if an error occurs
	 */
	@Test
	public void decrypt_withASymmetricBlobOfExactlyTheNonceLength_isNotRejectedByTheLengthGuard()
		throws Exception
	{
		File derDir = new File(PathFinder.getSrcTestResourcesDir(), "der");
		File privatekeyDerFile = new File(derDir, "private.der");
		PrivateKey privateKey = PrivateKeyReader.readPrivateKey(privatekeyDerFile);
		PublicKey publicKey = PrivateKeyExtensions.generatePublicKey(privateKey);

		// a valid RSA-encrypted symmetric key and a symmetric blob of exactly the nonce length
		// (12 bytes), leaving an empty ciphertext region
		byte[] tamperedBytes = SerializationUtils
			.serialize(legacyEnvelope(publicKey, new byte[12]));

		PrivateKeyDecryptor decryptor = new PrivateKeyDecryptor(privateKey);
		Exception exception = assertThrows(Exception.class, () -> decryptor.decrypt(tamperedBytes));
		assertFalse(exception instanceof IllegalArgumentException,
			"a blob of exactly the nonce length must pass the length guard, not be rejected by it");
	}

	/**
	 * Test method for {@link PrivateKeyDecryptor#decrypt(byte[])} with a stream that holds null
	 * where the envelope is expected: it is refused as a stream that is not an envelope, over every
	 * constructor variant
	 *
	 * @param testCase
	 *            the constructor-variant case
	 * @throws Exception
	 *             is thrown if an error occurs
	 */
	@ParameterizedTest
	@MethodSource("constructorCases")
	public void decrypt_ofAStreamThatHoldsNull_isRefused(ConstructorCase testCase) throws Exception
	{
		PrivateKeyDecryptor decryptor = testCase.decryptorFactory()
			.apply(newKeyPair().getPrivate());
		byte[] nothing = SerializationUtils.serialize(null);

		InvalidObjectException refused = assertThrows(InvalidObjectException.class,
			() -> decryptor.decrypt(nothing), testCase.description());

		assertEquals(
			"expected a " + AesRsaCryptModel.class.getName() + " but the stream gives null",
			refused.getMessage(), testCase.description());
	}

	/**
	 * Test method for {@link PrivateKeyDecryptor#decrypt(byte[])} with an envelope whose stream
	 * holds null in the place of the encrypted key: it is refused before a cipher sees it, over
	 * every constructor variant
	 *
	 * @param testCase
	 *            the constructor-variant case
	 * @throws Exception
	 *             is thrown if an error occurs
	 */
	@ParameterizedTest
	@MethodSource("constructorCases")
	public void decrypt_ofAnEnvelopeWithoutItsEncryptedKey_isRefused(ConstructorCase testCase)
		throws Exception
	{
		KeyPair keyPair = newKeyPair();
		AesRsaCryptModel envelope = legacyEnvelope(keyPair.getPublic(), PAYLOAD);
		byte[] withoutItsKey = serializedWithout(envelope, envelope.getEncryptedKey());
		PrivateKeyDecryptor decryptor = testCase.decryptorFactory().apply(keyPair.getPrivate());

		InvalidObjectException refused = assertThrows(InvalidObjectException.class,
			() -> decryptor.decrypt(withoutItsKey), testCase.description());

		assertEquals("the envelope holds no encrypted key", refused.getMessage(),
			testCase.description());
	}

	/**
	 * Test method for {@link PrivateKeyDecryptor#decrypt(byte[])} with an envelope whose stream
	 * holds null in the place of the encrypted content: it is refused before a cipher sees it, over
	 * every constructor variant
	 *
	 * @param testCase
	 *            the constructor-variant case
	 * @throws Exception
	 *             is thrown if an error occurs
	 */
	@ParameterizedTest
	@MethodSource("constructorCases")
	public void decrypt_ofAnEnvelopeWithoutItsContent_isRefused(ConstructorCase testCase)
		throws Exception
	{
		KeyPair keyPair = newKeyPair();
		AesRsaCryptModel envelope = legacyEnvelope(keyPair.getPublic(), PAYLOAD);
		byte[] withoutItsContent = serializedWithout(envelope,
			envelope.getSymmetricKeyEncryptedObject());
		PrivateKeyDecryptor decryptor = testCase.decryptorFactory().apply(keyPair.getPrivate());

		InvalidObjectException refused = assertThrows(InvalidObjectException.class,
			() -> decryptor.decrypt(withoutItsContent), testCase.description());

		assertEquals("the envelope holds no encrypted content", refused.getMessage(),
			testCase.description());
	}

	/**
	 * One part of another type: which of the two byte arrays of the envelope the stream replaces,
	 * what stands in its place, and the constructor variant the decryptor is made with
	 */
	record PartOfAnotherType(String description, Function<AesRsaCryptModel, byte[]> part,
		Object inItsPlace, ConstructorCase constructors) {
	}

	static Stream<PartOfAnotherType> partsOfAnotherType()
	{
		return constructorCases().flatMap(constructors -> Stream.of(
			new PartOfAnotherType(
				"a string in the place of the encrypted key, " + constructors.description(),
				AesRsaCryptModel::getEncryptedKey, "no bytes", constructors),
			new PartOfAnotherType(
				"a string in the place of the encrypted content, " + constructors.description(),
				AesRsaCryptModel::getSymmetricKeyEncryptedObject, "no bytes", constructors),
			new PartOfAnotherType(
				"an envelope in the place of the encrypted key, " + constructors.description(),
				AesRsaCryptModel::getEncryptedKey, anotherEnvelope(), constructors),
			new PartOfAnotherType(
				"an envelope in the place of the encrypted content, " + constructors.description(),
				AesRsaCryptModel::getSymmetricKeyEncryptedObject, anotherEnvelope(),
				constructors)));
	}

	/**
	 * Test method for {@link PrivateKeyDecryptor#decrypt(byte[])} with an envelope whose stream
	 * holds an object of another type in the place of one of its two byte arrays: a string, or an
	 * envelope, both of which the allow-list lets through. It is refused as bytes that are no
	 * envelope, with the {@link ClassCastException} of the field assignment as the cause, over
	 * every constructor variant
	 *
	 * @param testCase
	 *            the part, what stands in its place and the constructor variant
	 * @throws Exception
	 *             is thrown if an error occurs
	 */
	@ParameterizedTest
	@MethodSource("partsOfAnotherType")
	public void decrypt_ofAnEnvelopeWithAPartOfAnotherType_isRefused(PartOfAnotherType testCase)
		throws Exception
	{
		KeyPair keyPair = newKeyPair();
		AesRsaCryptModel envelope = legacyEnvelope(keyPair.getPublic(), PAYLOAD);
		byte[] withAnotherType = serializedWith(envelope, testCase.part().apply(envelope),
			testCase.inItsPlace());
		PrivateKeyDecryptor decryptor = testCase.constructors().decryptorFactory()
			.apply(keyPair.getPrivate());

		InvalidObjectException refused = assertThrows(InvalidObjectException.class,
			() -> decryptor.decrypt(withAnotherType), testCase.description());

		assertEquals("the stream holds a value of another type than the field it stands for",
			refused.getMessage(), testCase.description());
		assertInstanceOf(ClassCastException.class, refused.getCause(), testCase.description());
	}

	/** An envelope of its own two byte arrays, to stand where a byte array belongs */
	private static AesRsaCryptModel anotherEnvelope()
	{
		return new AesRsaCryptModel(new byte[] { 1 }, new byte[] { 2 });
	}

	/** A key pair made for this run */
	private static KeyPair newKeyPair() throws Exception
	{
		return KeyPairFactory.newKeyPair(KeyPairGeneratorAlgorithm.RSA, 2048);
	}

	/** A few bytes in the place of the encrypted content of a legacy envelope */
	private static final byte[] PAYLOAD = "payload".getBytes(StandardCharsets.UTF_8);

	/**
	 * An envelope the way the releases before 14.0 wrote it ({@link LegacyEnvelopes}): a fresh
	 * content key encrypted by the given public key, beside the given content
	 */
	private static AesRsaCryptModel legacyEnvelope(final PublicKey publicKey, final byte[] content)
		throws Exception
	{
		return LegacyEnvelopes.of(publicKey,
			SecretKeyFactoryExtensions.newSecretKey(AesAlgorithm.AES.getAlgorithm(), 128), content);
	}

	/**
	 * The given envelope as a stream that holds null in the place of the given part. The envelope
	 * refuses to be built without one of its parts; a stream does not ask it
	 */
	private static byte[] serializedWithout(final AesRsaCryptModel envelope, final byte[] part)
		throws IOException
	{
		return serializedWith(envelope, part, null);
	}

	/**
	 * The given envelope as a stream that holds the given object in the place of the given part,
	 * whatever its type: the stream writes what it is handed, and only reading it assigns the field
	 */
	private static byte[] serializedWith(final AesRsaCryptModel envelope, final byte[] part,
		final Object inItsPlace) throws IOException
	{
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		try (ObjectOutputStream out = new ObjectOutputStream(bytes)
		{
			{
				enableReplaceObject(true);
			}

			@Override
			protected Object replaceObject(final Object object)
			{
				return object == part ? inItsPlace : object;
			}
		})
		{
			out.writeObject(envelope);
		}
		return bytes.toByteArray();
	}

}
