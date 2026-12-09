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

import java.io.UnsupportedEncodingException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.util.Objects;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;

import io.github.astrapi69.crypt.api.ByteArrayEncryptor;
import io.github.astrapi69.crypt.api.algorithm.AesAlgorithm;
import io.github.astrapi69.crypt.api.algorithm.key.KeyPairWithModeAndPaddingAlgorithm;
import io.github.astrapi69.crypt.data.factory.CipherFactory;
import io.github.astrapi69.crypt.data.factory.SecretKeyFactoryExtensions;
import io.github.astrapi69.crypt.data.model.CryptModel;
import io.github.astrapi69.mystic.crypt.algorithm.MysticSymmetricAlgorithm;
import io.github.astrapi69.mystic.crypt.core.AbstractEncryptor;
import io.github.astrapi69.mystic.crypt.envelope.EnvelopeCipher;
import io.github.astrapi69.mystic.crypt.envelope.KeyEnvelope;
import io.github.astrapi69.mystic.crypt.secret.SecretRandom;

/**
 * The class {@link PublicKeyEncryptor} can encrypt a byte array with his public key.
 */
public class PublicKeyEncryptor extends AbstractEncryptor<Cipher, PublicKey, byte[]>
	implements
		ByteArrayEncryptor
{

	/** The Constant serialVersionUID. */
	private static final long serialVersionUID = 1L;

	/** The symmetric key model */
	private CryptModel<Cipher, SecretKey, String> symmetricKeyModel;

	/**
	 * Instantiates a new {@link PublicKeyEncryptor} with the given {@link CryptModel} for the
	 * public key and the given {@link CryptModel} for the symmetric key
	 *
	 * @param model
	 *            The crypt model
	 * @param symmetricKeyModel
	 *            The symmetric key model
	 *
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails.
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails.
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails.
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws UnsupportedEncodingException
	 *             is thrown if the named charset is not supported.
	 */
	public PublicKeyEncryptor(final CryptModel<Cipher, PublicKey, byte[]> model,
		final CryptModel<Cipher, SecretKey, String> symmetricKeyModel)
		throws InvalidKeyException, NoSuchAlgorithmException, InvalidKeySpecException,
		NoSuchPaddingException, InvalidAlgorithmParameterException, UnsupportedEncodingException
	{
		super(model);
		Objects.requireNonNull(symmetricKeyModel);
		this.symmetricKeyModel = symmetricKeyModel;
	}

	/**
	 * Instantiates a new {@link PublicKeyEncryptor} object with the given {@link PublicKey}
	 *
	 * @param publicKey
	 *            the public key
	 *
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails.
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails.
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails.
	 * @throws UnsupportedEncodingException
	 *             is thrown if the named charset is not supported.
	 */
	public PublicKeyEncryptor(final PublicKey publicKey)
		throws InvalidKeyException, NoSuchAlgorithmException, InvalidKeySpecException,
		NoSuchPaddingException, InvalidAlgorithmParameterException, UnsupportedEncodingException
	{
		this(CryptModel.<Cipher, PublicKey, byte[]> builder().key(publicKey).build(),
			CryptModel.<Cipher, SecretKey, String> builder()
				.key(SecretKeyFactoryExtensions.newSecretKey(AesAlgorithm.AES.getAlgorithm(), 128))
				.algorithm(MysticSymmetricAlgorithm.AES_GCM_NO_PADDING)
				.operationMode(Cipher.ENCRYPT_MODE).build());
	}

	/**
	 * Encrypts the given bytes in the envelope of version 1 ({@code KeyEnvelope}, #343): a fresh
	 * nonce for an AEAD cipher, the content encrypted with the content key, the content key
	 * encrypted with the public key, behind a header that names the cipher and is the additional
	 * authenticated data of an AEAD cipher. Releases before 14.0 wrote a Java-serialized envelope
	 * instead and cannot read this one; {@link PrivateKeyDecryptor} reads both.
	 * <p>
	 * The content key is the one of the symmetric key model, so one encryptor uses the same key for
	 * every call, each with a fresh random nonce of 96 bits. NIST SP 800-38D, section 8.3, allows
	 * 2^32 encryptions with random nonces under one AES-GCM key.
	 * {@link #PublicKeyEncryptor(PublicKey)} draws a new content key for each encryptor; a caller
	 * who encrypts more than that under one key uses a new encryptor with a new content key.
	 * <p>
	 * The content cipher is one of the three the envelope can name, AES/GCM/NoPadding,
	 * ChaCha20-Poly1305 and AES, compared without regard to case. Any other, AES/ECB/PKCS5Padding
	 * spelled out among them, is refused before anything is encrypted.
	 *
	 * @param toEncrypt
	 *            the bytes to encrypt
	 * @return the envelope
	 * @throws IllegalArgumentException
	 *             if the content cipher is none of AES/GCM/NoPadding, ChaCha20-Poly1305 and AES,
	 *             the ciphers the envelope can name
	 * @throws Exception
	 *             if the content or the content key cannot be encrypted
	 */
	@Override
	public byte[] encrypt(final byte[] toEncrypt) throws Exception
	{
		final SecretKey contentKey = symmetricKeyModel.getKey();
		final EnvelopeCipher contentCipher = EnvelopeCipher
			.ofTransformation(symmetricKeyModel.getAlgorithm().getAlgorithm());
		final byte[] nonce = SecretRandom.bytes(contentCipher.nonceLength());
		final byte[] encryptedKey = getModel().getCipher().doFinal(contentKey.getEncoded());
		final byte[] header = KeyEnvelope.header(contentCipher, encryptedKey, nonce);
		final Cipher cipher = newContentCipher(contentKey, contentCipher, nonce,
			symmetricKeyModel.getOperationMode());
		if (contentCipher.authenticated())
		{
			cipher.updateAAD(header);
		}
		return KeyEnvelope.write(header, cipher.doFinal(toEncrypt));
	}

	/**
	 * {@inheritDoc}
	 */
	@Override
	protected String newAlgorithm()
	{
		if (getModel().getAlgorithm() == null)
		{
			getModel().setAlgorithm(
				KeyPairWithModeAndPaddingAlgorithm.RSA_ECB_OAEPWithSHA1AndMGF1Padding);
		}
		return getModel().getAlgorithm().getAlgorithm();
	}

	/**
	 * {@inheritDoc}
	 */
	@Override
	protected Cipher newCipher(final PublicKey key, final String algorithm, final byte[] salt,
		final int iterationCount, final int operationMode)
		throws NoSuchAlgorithmException, InvalidKeySpecException, NoSuchPaddingException,
		InvalidKeyException, InvalidAlgorithmParameterException, UnsupportedEncodingException
	{
		final Cipher cipher = CipherFactory.newCipher(algorithm);
		cipher.init(Cipher.PUBLIC_KEY, key);
		return cipher;
	}

	private static Cipher newContentCipher(final SecretKey key, final EnvelopeCipher contentCipher,
		final byte[] nonce, final int operationMode) throws NoSuchPaddingException,
		NoSuchAlgorithmException, InvalidKeyException, InvalidAlgorithmParameterException
	{
		final Cipher cipher = Cipher.getInstance(contentCipher.transformation());
		switch (contentCipher)
		{
			case AES_GCM -> cipher.init(operationMode, key,
				new GCMParameterSpec(GCM_TAG_LENGTH_BITS, nonce));
			case CHACHA20_POLY1305 -> cipher.init(operationMode, key, new IvParameterSpec(nonce));
			case AES -> cipher.init(operationMode, key);
		}
		return cipher;
	}

	/** The length in bits of the GCM authentication tag. */
	private static final int GCM_TAG_LENGTH_BITS = 128;

}
