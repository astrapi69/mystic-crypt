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
import io.github.astrapi69.mystic.crypt.envelope.KeyTransport;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;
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
	 *            The symmetric key model, of which the content key and the content cipher are read
	 *            and the operation mode is not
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
	 * nonce, the content encrypted with the content key, the content key encrypted with the public
	 * key, behind a header that names the key transport and the cipher and is the additional
	 * authenticated data of the content. Releases before 14.0 wrote a Java-serialized envelope
	 * instead and cannot read this one; {@link PrivateKeyDecryptor} reads both, the Java-serialized
	 * one with an RSA cipher that has an OAEP padding only.
	 * <p>
	 * The content key is the one of the symmetric key model, so one encryptor uses the same key for
	 * every call, each with a fresh random nonce of 96 bits. NIST SP 800-38D, section 8.3, allows
	 * 2^32 encryptions with random nonces under one AES-GCM key.
	 * {@link #PublicKeyEncryptor(PublicKey)} draws a new content key for each encryptor; a caller
	 * who encrypts more than that under one key uses a new encryptor with a new content key. The
	 * encoded copy of the content key that {@link SecretKey#getEncoded()} hands out is overwritten
	 * once it is encrypted; the key of the model itself is the caller's. The operation mode of the
	 * symmetric key model is not read: the content is always encrypted, whatever mode the model
	 * names or whether it names one at all.
	 * <p>
	 * The content cipher is one of the two the envelope can name, AES/GCM/NoPadding and
	 * ChaCha20-Poly1305, compared without regard to case. The key transport follows the
	 * transformation of the model: RSA-OAEP with SHA-1 and MGF1 over SHA-1 for
	 * RSA/ECB/OAEPWithSHA1AndMGF1Padding, the default, and RSA-OAEP with SHA-256 and MGF1 over
	 * SHA-256 for RSA/ECB/OAEPWithSHA256AndMGF1Padding, each spelled with or without the hyphen;
	 * its parameters are set explicitly, whatever a provider makes of the name. Any other content
	 * cipher, the bare AES among them, and any other transformation of the model,
	 * RSA/ECB/PKCS1Padding among them, are refused before anything is encrypted.
	 *
	 * @param toEncrypt
	 *            the bytes to encrypt
	 * @return the envelope
	 * @throws IllegalArgumentException
	 *             if the content cipher or the key transport is none the envelope can name
	 * @throws Exception
	 *             if the content or the content key cannot be encrypted
	 */
	@Override
	public byte[] encrypt(final byte[] toEncrypt) throws Exception
	{
		final EnvelopeCipher contentCipher = EnvelopeCipher
			.ofTransformation(symmetricKeyModel.getAlgorithm().getAlgorithm());
		final KeyTransport transport = keyTransport();
		final SecretKey contentKey = symmetricKeyModel.getKey();
		final byte[] nonce = SecretRandom.bytes(contentCipher.nonceLength());
		final byte[] encryptedKey;
		try (SecretCopies copies = SecretCopies.open())
		{
			encryptedKey = transport.newCipher(Cipher.ENCRYPT_MODE, getModel().getKey())
				.doFinal(copies.hold(contentKey.getEncoded()));
		}
		final byte[] header = KeyEnvelope.header(transport, contentCipher, encryptedKey, nonce);
		final Cipher cipher = contentCipher.newCipher(Cipher.ENCRYPT_MODE, contentKey, nonce);
		cipher.updateAAD(header);
		return KeyEnvelope.write(header, cipher.doFinal(toEncrypt));
	}

	/**
	 * The key transport the transformation of the model names
	 *
	 * @return the key transport
	 * @throws IllegalArgumentException
	 *             if the envelope cannot name the transformation as its key transport
	 */
	private KeyTransport keyTransport()
	{
		String transformation = getModel().getAlgorithm().getAlgorithm();
		return KeyTransport.ofTransformation(transformation).orElseThrow(
			() -> new IllegalArgumentException("the key envelope cannot name " + transformation
				+ " as the transport of its content key; it names " + KeyTransport.names()));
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
		cipher.init(Cipher.ENCRYPT_MODE, key);
		return cipher;
	}


}
