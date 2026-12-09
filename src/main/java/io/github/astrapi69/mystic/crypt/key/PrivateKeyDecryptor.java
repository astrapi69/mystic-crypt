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

import java.io.IOException;
import java.io.InvalidObjectException;
import java.io.ObjectInputFilter;
import java.io.ObjectStreamConstants;
import java.io.UnsupportedEncodingException;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.spec.InvalidKeySpecException;
import java.util.List;
import java.util.Objects;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.apache.commons.lang3.ArrayUtils;

import io.github.astrapi69.crypt.api.ByteArrayDecryptor;
import io.github.astrapi69.crypt.api.algorithm.AesAlgorithm;
import io.github.astrapi69.crypt.api.algorithm.Algorithm;
import io.github.astrapi69.crypt.api.algorithm.key.KeyPairWithModeAndPaddingAlgorithm;
import io.github.astrapi69.crypt.data.factory.CipherFactory;
import io.github.astrapi69.crypt.data.model.AesRsaCryptModel;
import io.github.astrapi69.crypt.data.model.CryptModel;
import io.github.astrapi69.mystic.crypt.algorithm.MysticSymmetricAlgorithm;
import io.github.astrapi69.mystic.crypt.core.AbstractDecryptor;
import io.github.astrapi69.mystic.crypt.envelope.KeyEnvelope;
import io.github.astrapi69.mystic.crypt.io.FilteredDeserialization;

/**
 * The class {@link PrivateKeyDecryptor} decrypts encrypted byte array the was encrypted with the
 * public key of the pendant private key of this class.
 */
public class PrivateKeyDecryptor extends AbstractDecryptor<Cipher, PrivateKey, byte[]>
	implements
		ByteArrayDecryptor
{

	/**
	 * The types the legacy hybrid envelope of the releases before 14.0 holds: the model and its two
	 * byte arrays. The envelope comes from whoever wrote the bytes, so nothing else is built while
	 * it is read
	 */
	static final ObjectInputFilter ENVELOPE = FilteredDeserialization
		.allowing(List.of(AesRsaCryptModel.class, byte[].class));


	/** The Constant serialVersionUID. */
	private static final long serialVersionUID = 1L;

	/**
	 * The symmetric transformation used to decrypt the payload.
	 */
	// The declared type Algorithm is a plain interface that does not extend Serializable, hence the
	// [serial] warning. It is not a real problem here and must not be fixed with transient: the
	// field is required by decrypt(byte[]), so a transient field would deserialize to null and
	// throw a NullPointerException. Every value ever assigned is an enum constant
	// (MysticSymmetricAlgorithm, AesAlgorithm), and enums are serializable. Beyond that, instances
	// of this class are not serializable in practice anyway - the inherited CryptModel holds a
	// javax.crypto.Cipher and a PrivateKey, neither of which is guaranteed to be serializable.
	@SuppressWarnings("serial")
	private final Algorithm symmetricAlgorithm;

	/**
	 * Instantiates a new {@link PrivateKeyDecryptor} with the given {@link CryptModel}.
	 *
	 * @param model
	 *            The crypt model.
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
	public PrivateKeyDecryptor(final CryptModel<Cipher, PrivateKey, byte[]> model)
		throws InvalidKeyException, NoSuchAlgorithmException, InvalidKeySpecException,
		NoSuchPaddingException, InvalidAlgorithmParameterException, UnsupportedEncodingException
	{
		this(model, MysticSymmetricAlgorithm.AES_GCM_NO_PADDING);
	}

	/**
	 * Instantiates a new {@link PrivateKeyDecryptor} with the given {@link CryptModel} and an
	 * explicit symmetric transformation. Use this to decrypt data whose symmetric leg was encrypted
	 * with an explicitly configured, non-default transformation on {@code PublicKeyEncryptor}'s
	 * {@code symmetricKeyModel} (e.g. the legacy {@link AesAlgorithm#AES}).
	 *
	 * @param model
	 *            The crypt model.
	 * @param symmetricAlgorithm
	 *            the symmetric transformation that was used to encrypt the payload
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
	 * @throws UnsupportedEncodingException
	 *             is thrown if the named charset is not supported.
	 */
	public PrivateKeyDecryptor(final CryptModel<Cipher, PrivateKey, byte[]> model,
		final Algorithm symmetricAlgorithm)
		throws InvalidKeyException, NoSuchAlgorithmException, InvalidKeySpecException,
		NoSuchPaddingException, InvalidAlgorithmParameterException, UnsupportedEncodingException
	{
		super(model);
		Objects.requireNonNull(symmetricAlgorithm);
		this.symmetricAlgorithm = symmetricAlgorithm;
	}

	/**
	 * Instantiates a new {@link PrivateKeyDecryptor} with the given {@link PrivateKey}
	 *
	 * @param privateKey
	 *            The private key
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
	public PrivateKeyDecryptor(final PrivateKey privateKey)
		throws InvalidKeyException, NoSuchAlgorithmException, InvalidKeySpecException,
		NoSuchPaddingException, InvalidAlgorithmParameterException, UnsupportedEncodingException
	{
		this(CryptModel.<Cipher, PrivateKey, byte[]> builder().key(privateKey).build());
	}

	/**
	 * Decrypts an envelope that {@link PublicKeyEncryptor} wrote: the Java-serialized envelope of
	 * the releases before 14.0, recognized by the stream magic {@code AC ED} and read through the
	 * allow-list {@link #ENVELOPE}, or else the binary envelope of version 1 that it writes since
	 * 14.0 (#343), so that bytes which are neither are refused by name and never reach the
	 * deserialization. Either way the content cipher is the one this decryptor was created with,
	 * compared without regard to case; a binary envelope that names another is refused before
	 * anything is decrypted, so a caller who expects an authenticated cipher is never handed
	 * content that was not authenticated. Before 14.0 the configured cipher was applied to whatever
	 * the envelope held.
	 *
	 * @param encrypted
	 *            the envelope
	 * @return the decrypted bytes
	 * @throws IllegalArgumentException
	 *             if the bytes are no envelope, or the binary envelope is damaged, truncated, of a
	 *             newer version or of another content cipher, with a message that says which
	 * @throws Exception
	 *             if the content key or the content cannot be decrypted, an
	 *             {@link javax.crypto.AEADBadTagException} among them when an authenticated content
	 *             or header was changed
	 */
	@Override
	public byte[] decrypt(final byte[] encrypted) throws Exception
	{
		Objects.requireNonNull(encrypted, "encrypted");
		if (startsWithStreamMagic(encrypted))
		{
			return decryptLegacyEnvelope(encrypted);
		}
		return decryptEnvelope(KeyEnvelope.read(encrypted));
	}

	private static boolean startsWithStreamMagic(final byte[] bytes)
	{
		return 2 <= bytes.length && (short)(((bytes[0] & 0xFF) << 8)
			| (bytes[1] & 0xFF)) == ObjectStreamConstants.STREAM_MAGIC;
	}

	private byte[] decryptEnvelope(final KeyEnvelope envelope) throws GeneralSecurityException
	{
		String configured = symmetricAlgorithm.getAlgorithm();
		String transformation = envelope.cipher().transformation();
		if (!transformation.equalsIgnoreCase(configured))
		{
			throw new IllegalArgumentException("the key envelope was written with " + transformation
				+ ", but this decryptor is set to " + configured);
		}
		byte[] contentKey = getModel().getCipher().doFinal(envelope.encryptedKey());
		byte[] nonce = envelope.cipher().nonceLength() == 0 ? null : envelope.nonce();
		Cipher cipher = newSymmetricCipher(contentKey, transformation, nonce, Cipher.DECRYPT_MODE);
		if (envelope.cipher().authenticated())
		{
			cipher.updateAAD(envelope.header());
		}
		return cipher.doFinal(envelope.ciphertext());
	}

	/**
	 * Decrypts the Java-serialized envelope of the releases before 14.0
	 *
	 * @param encrypted
	 *            the serialized envelope
	 * @return the decrypted bytes
	 * @throws Exception
	 *             if the envelope holds a type outside {@link #ENVELOPE} or cannot be decrypted
	 */
	private byte[] decryptLegacyEnvelope(final byte[] encrypted) throws Exception
	{
		AesRsaCryptModel cryptData = readEnvelope(encrypted);
		byte[] decryptedKey = getModel().getCipher().doFinal(cryptData.getEncryptedKey());
		byte[] symmetricBlob = cryptData.getSymmetricKeyEncryptedObject();
		String algorithm = symmetricAlgorithm.getAlgorithm();
		if (needsRandomNonce(algorithm))
		{
			if (symmetricBlob.length < NONCE_LENGTH)
			{
				throw new IllegalArgumentException(
					"encrypted data too short to contain a nonce/initialization vector");
			}
			byte[] iv = ArrayUtils.subarray(symmetricBlob, 0, NONCE_LENGTH);
			byte[] cipherBytes = ArrayUtils.subarray(symmetricBlob, NONCE_LENGTH,
				symmetricBlob.length);
			Cipher cipher = newSymmetricCipher(decryptedKey, algorithm, iv, Cipher.DECRYPT_MODE);
			return cipher.doFinal(cipherBytes);
		}
		Cipher cipher = newSymmetricCipher(decryptedKey, algorithm, null, Cipher.DECRYPT_MODE);
		return cipher.doFinal(symmetricBlob);
	}

	/**
	 * Reads the envelope through the allow-list of its types. An envelope refuses to be built
	 * without one of its parts, but a stream does not ask it: it can hold null in the place of the
	 * envelope and in the place of either part, and each of them is refused here, before a cipher
	 * sees it
	 */
	private static AesRsaCryptModel readEnvelope(final byte[] encrypted)
		throws IOException, ClassNotFoundException
	{
		AesRsaCryptModel envelope = FilteredDeserialization.deserialize(encrypted,
			AesRsaCryptModel.class, ENVELOPE);
		if (envelope.getEncryptedKey() == null)
		{
			throw new InvalidObjectException("the envelope holds no encrypted key");
		}
		if (envelope.getSymmetricKeyEncryptedObject() == null)
		{
			throw new InvalidObjectException("the envelope holds no encrypted content");
		}
		return envelope;
	}

	private Cipher newSymmetricCipher(byte[] decryptedKey, final String algorithm, final byte[] iv,
		final int operationMode) throws NoSuchPaddingException, NoSuchAlgorithmException,
		InvalidKeyException, InvalidAlgorithmParameterException
	{
		SecretKey originalKey = new SecretKeySpec(decryptedKey, 0, decryptedKey.length,
			AesAlgorithm.AES.getAlgorithm());
		final Cipher cipher = Cipher.getInstance(algorithm);
		if (isGcmTransformation(algorithm))
		{
			cipher.init(operationMode, originalKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
		}
		else if (isChaCha20Poly1305Transformation(algorithm))
		{
			cipher.init(operationMode, originalKey, new IvParameterSpec(iv));
		}
		else
		{
			cipher.init(operationMode, originalKey);
		}
		return cipher;
	}

	/**
	 * Checks if the given transformation is the GCM transformation used as the default.
	 *
	 * @param algorithm
	 *            the transformation to check
	 * @return true if it is the GCM transformation
	 */
	private static boolean isGcmTransformation(final String algorithm)
	{
		return MysticSymmetricAlgorithm.AES_GCM_NO_PADDING.getAlgorithm().equals(algorithm);
	}

	/**
	 * Checks if the given transformation is the ChaCha20-Poly1305 transformation.
	 *
	 * @param algorithm
	 *            the transformation to check
	 * @return true if it is the ChaCha20-Poly1305 transformation
	 */
	private static boolean isChaCha20Poly1305Transformation(final String algorithm)
	{
		return MysticSymmetricAlgorithm.CHACHA20_POLY1305.getAlgorithm().equals(algorithm);
	}

	/**
	 * Checks if the given transformation requires a fresh random nonce/IV that was prepended to the
	 * ciphertext.
	 *
	 * @param algorithm
	 *            the transformation to check
	 * @return true if a nonce is required
	 */
	private static boolean needsRandomNonce(final String algorithm)
	{
		return isGcmTransformation(algorithm) || isChaCha20Poly1305Transformation(algorithm);
	}

	/**
	 * The length in bytes of a nonce/initialization vector (96-bit, shared by GCM per NIST SP
	 * 800-38D and by ChaCha20-Poly1305 per RFC 8439).
	 */
	private static final int NONCE_LENGTH = 12;

	/** The length in bits of the GCM authentication tag. */
	private static final int GCM_TAG_LENGTH_BITS = 128;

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
	protected Cipher newCipher(final PrivateKey key, final String algorithm, final byte[] salt,
		final int iterationCount, final int operationMode)
		throws NoSuchAlgorithmException, InvalidKeySpecException, NoSuchPaddingException,
		InvalidKeyException, InvalidAlgorithmParameterException, UnsupportedEncodingException
	{
		final Cipher cipher = CipherFactory.newCipher(algorithm);
		cipher.init(operationMode, key);
		return cipher;
	}

}
