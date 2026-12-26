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

import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;

import org.apache.commons.lang3.ArrayUtils;
import org.apache.commons.lang3.SerializationUtils;

import io.github.astrapi69.crypt.api.algorithm.key.KeyPairWithModeAndPaddingAlgorithm;
import io.github.astrapi69.crypt.data.factory.CipherFactory;
import io.github.astrapi69.crypt.data.model.AesRsaCryptModel;

/**
 * Envelopes the way the releases before 14.0 wrote them, built by hand: a Java-serialized
 * {@link AesRsaCryptModel} that holds the content key, encrypted with the public key under
 * {@code RSA/ECB/OAEPWithSHA1AndMGF1Padding} or under the transformation a test names, beside the
 * content, with its nonce in front for an AEAD cipher and no additional authenticated data. The
 * tests of the legacy path build their envelopes here so that they do not depend on what
 * {@link PublicKeyEncryptor} writes today (#343).
 */
public final class LegacyEnvelopes
{

	/** The length of the nonce both AEAD ciphers took, in bytes */
	private static final int NONCE_LENGTH = 12;

	private LegacyEnvelopes()
	{
	}

	/**
	 * The content key, encrypted with the public key as the releases before 14.0 encrypted it
	 *
	 * @param publicKey
	 *            the public key
	 * @param contentKey
	 *            the content key
	 * @return the encrypted content key
	 * @throws GeneralSecurityException
	 *             if the key cannot be encrypted
	 */
	public static byte[] encryptedKey(final PublicKey publicKey, final SecretKey contentKey)
		throws GeneralSecurityException
	{
		return encryptedKey(publicKey,
			KeyPairWithModeAndPaddingAlgorithm.RSA_ECB_OAEPWithSHA1AndMGF1Padding.getAlgorithm(),
			contentKey);
	}

	/**
	 * The content key, encrypted with the public key under the given transformation, as a release
	 * before 14.0 encrypted it whose encryptor was set to that transformation
	 *
	 * @param publicKey
	 *            the public key
	 * @param keyTransformation
	 *            the transformation of the RSA cipher
	 * @param contentKey
	 *            the content key
	 * @return the encrypted content key
	 * @throws GeneralSecurityException
	 *             if the key cannot be encrypted
	 */
	public static byte[] encryptedKey(final PublicKey publicKey, final String keyTransformation,
		final SecretKey contentKey) throws GeneralSecurityException
	{
		Cipher keyCipher = CipherFactory.newCipher(keyTransformation);
		keyCipher.init(Cipher.ENCRYPT_MODE, publicKey);
		return keyCipher.doFinal(contentKey.getEncoded());
	}

	/**
	 * An envelope of the given parts, as an object, so a test can serialize it as it likes
	 *
	 * @param publicKey
	 *            the public key the content key is encrypted with
	 * @param contentKey
	 *            the content key
	 * @param encryptedContent
	 *            the encrypted content, with its nonce in front for an AEAD cipher
	 * @return the envelope
	 * @throws GeneralSecurityException
	 *             if the content key cannot be encrypted
	 */
	public static AesRsaCryptModel of(final PublicKey publicKey, final SecretKey contentKey,
		final byte[] encryptedContent) throws GeneralSecurityException
	{
		return new AesRsaCryptModel(encryptedKey(publicKey, contentKey), encryptedContent);
	}

	/**
	 * The serialized envelope of the given content, encrypted with the given transformation:
	 * {@code AES/GCM/NoPadding} and {@code ChaCha20-Poly1305} with a fresh nonce in front of the
	 * ciphertext, any other transformation, the bare {@code AES} among them, without one
	 *
	 * @param publicKey
	 *            the public key the content key is encrypted with
	 * @param transformation
	 *            the transformation of the content, as the releases before 14.0 named it
	 * @param contentKey
	 *            the content key
	 * @param content
	 *            the content
	 * @return the serialized envelope, starting with the stream magic {@code AC ED}
	 * @throws GeneralSecurityException
	 *             if the content or the content key cannot be encrypted
	 */
	public static byte[] sealed(final PublicKey publicKey, final String transformation,
		final SecretKey contentKey, final byte[] content) throws GeneralSecurityException
	{
		return SerializationUtils.serialize(
			of(publicKey, contentKey, encryptedContent(transformation, contentKey, content)));
	}

	/**
	 * The serialized envelope of the given content, like
	 * {@link #sealed(PublicKey, String, SecretKey, byte[])}, with its content key encrypted under
	 * the given transformation of the RSA cipher instead of the default of the releases before 14.0
	 *
	 * @param keyTransformation
	 *            the transformation of the RSA cipher the content key is encrypted under
	 * @param publicKey
	 *            the public key the content key is encrypted with
	 * @param transformation
	 *            the transformation of the content, as the releases before 14.0 named it
	 * @param contentKey
	 *            the content key
	 * @param content
	 *            the content
	 * @return the serialized envelope, starting with the stream magic {@code AC ED}
	 * @throws GeneralSecurityException
	 *             if the content or the content key cannot be encrypted
	 */
	public static byte[] sealedUnder(final String keyTransformation, final PublicKey publicKey,
		final String transformation, final SecretKey contentKey, final byte[] content)
		throws GeneralSecurityException
	{
		return SerializationUtils
			.serialize(new AesRsaCryptModel(encryptedKey(publicKey, keyTransformation, contentKey),
				encryptedContent(transformation, contentKey, content)));
	}

	private static byte[] encryptedContent(final String transformation, final SecretKey contentKey,
		final byte[] content) throws GeneralSecurityException
	{
		Cipher contentCipher = Cipher.getInstance(transformation);
		if ("AES/GCM/NoPadding".equalsIgnoreCase(transformation)
			|| "ChaCha20-Poly1305".equalsIgnoreCase(transformation))
		{
			byte[] nonce = new byte[NONCE_LENGTH];
			new SecureRandom().nextBytes(nonce);
			contentCipher.init(Cipher.ENCRYPT_MODE, contentKey,
				"AES/GCM/NoPadding".equalsIgnoreCase(transformation)
					? new GCMParameterSpec(128, nonce)
					: new IvParameterSpec(nonce));
			return ArrayUtils.addAll(nonce, contentCipher.doFinal(content));
		}
		contentCipher.init(Cipher.ENCRYPT_MODE, contentKey);
		return contentCipher.doFinal(content);
	}
}
