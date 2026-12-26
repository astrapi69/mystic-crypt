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
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import io.github.astrapi69.crypt.api.ByteArrayDecryptor;
import io.github.astrapi69.crypt.api.algorithm.AesAlgorithm;
import io.github.astrapi69.crypt.api.algorithm.Algorithm;
import io.github.astrapi69.crypt.api.algorithm.key.KeyPairWithModeAndPaddingAlgorithm;
import io.github.astrapi69.crypt.data.factory.CipherFactory;
import io.github.astrapi69.crypt.data.model.AesRsaCryptModel;
import io.github.astrapi69.crypt.data.model.CryptModel;
import io.github.astrapi69.mystic.crypt.algorithm.MysticSymmetricAlgorithm;
import io.github.astrapi69.mystic.crypt.core.AbstractDecryptor;
import io.github.astrapi69.mystic.crypt.envelope.EnvelopeCipher;
import io.github.astrapi69.mystic.crypt.envelope.KeyEnvelope;
import io.github.astrapi69.mystic.crypt.envelope.KeyTransport;
import io.github.astrapi69.mystic.crypt.io.FilteredDeserialization;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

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
	 * 14.0 (#343). Bytes that start with neither magic are refused by name and never reach the
	 * deserialization; bytes that start with {@code AC ED} are read as a stream by a decryptor
	 * whose RSA cipher has an OAEP padding, and if they are no envelope the stream's own exception
	 * says why.
	 * <p>
	 * Either way the content cipher is the one this decryptor was created with, compared without
	 * regard to case. A binary envelope names its cipher and its key transport, and one that names
	 * another cipher, or a key transport other than the one the transformation of the model names,
	 * is refused before anything is decrypted, so a caller who expects an authenticated cipher is
	 * never handed content that was not authenticated. The legacy envelope names neither: its
	 * content key is decrypted with the cipher of the model and its content with the configured
	 * cipher, as every release before 14.0 read it, but only when the cipher of the model was
	 * created with a transformation of RSA, a mode and an OAEP padding, of whatever digest: the
	 * provider sets its parameters there, as it did for those releases, where the binary envelope
	 * sets its own. So the spelling of the transformation is part of the key transport there. With
	 * Bouncy Castle registered behind the JDK's providers, as this library registers it, the JDK
	 * answers {@code RSA/ECB/OAEPWithSHA-256AndMGF1Padding} and masks with MGF1 over SHA-1, and
	 * Bouncy Castle answers {@code RSA/ECB/OAEPWithSHA256AndMGF1Padding} and masks with MGF1 over
	 * SHA-256. Both are read, and they are two transports: for a legacy envelope whose content key
	 * was encrypted under one of these two, the decryption of the content key under the other
	 * fails. A decryptor whose cipher was created with any other transformation refuses a legacy
	 * envelope by name before it reads it; an envelope whose content key a release before 14.0
	 * encrypted under another padding is opened with that release. The array that holds the
	 * decrypted content key is overwritten once the content is decrypted; the copy the
	 * {@link SecretKeySpec} takes of it for the cipher stays, since the JCA gives no way to destroy
	 * it.
	 *
	 * @param encrypted
	 *            the envelope
	 * @return the decrypted bytes
	 * @throws NullPointerException
	 *             if the envelope is null
	 * @throws IllegalArgumentException
	 *             if the bytes start with neither magic, or the header of the binary envelope is
	 *             damaged, truncated, of a newer version or names another content cipher or key
	 *             transport, or the bytes start with the stream magic and the cipher of the model
	 *             is no RSA cipher with an OAEP padding, with a message that says which
	 * @throws Exception
	 *             if the content key or the content cannot be decrypted: a
	 *             {@link java.security.GeneralSecurityException} such as a
	 *             {@link javax.crypto.BadPaddingException} or an
	 *             {@link javax.crypto.IllegalBlockSizeException} when the encrypted content key was
	 *             changed, an {@link javax.crypto.AEADBadTagException} when the content, its tag or
	 *             the rest of the header was changed, an {@link java.io.IOException} when bytes
	 *             that start with {@code AC ED} are no legacy envelope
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
		requireTheConfiguredCipher(envelope.cipher());
		requireTheConfiguredTransport(envelope.transport());
		try (SecretCopies copies = SecretCopies.open())
		{
			byte[] contentKey = copies
				.hold(envelope.transport().newCipher(Cipher.DECRYPT_MODE, getModel().getKey())
					.doFinal(envelope.encryptedKey()));
			Cipher cipher = envelope.cipher().newCipher(Cipher.DECRYPT_MODE,
				new SecretKeySpec(contentKey, CONTENT_KEY_ALGORITHM), envelope.nonce());
			cipher.updateAAD(envelope.header());
			return cipher.doFinal(envelope.ciphertext());
		}
	}

	private void requireTheConfiguredCipher(final EnvelopeCipher written)
	{
		String configured = symmetricAlgorithm.getAlgorithm();
		if (!written.transformation().equalsIgnoreCase(configured))
		{
			throw new IllegalArgumentException("the key envelope was written with "
				+ written.transformation() + ", but this decryptor is set to " + configured);
		}
	}

	private void requireTheConfiguredTransport(final KeyTransport written)
	{
		String configured = getModel().getAlgorithm().getAlgorithm();
		if (KeyTransport.ofTransformation(configured).filter(written::equals).isEmpty())
		{
			throw new IllegalArgumentException(
				"the content key of the key envelope was encrypted with key transport " + written
					+ ", but this decryptor is set to " + configured);
		}
	}

	/**
	 * Decrypts the Java-serialized envelope of the releases before 14.0: its content key with the
	 * RSA cipher of the model, which has to have an OAEP padding, its content with
	 * {@link #decryptLegacyContent(SecretKey, byte[])}
	 *
	 * @param encrypted
	 *            the serialized envelope
	 * @return the decrypted bytes
	 * @throws IllegalArgumentException
	 *             if the cipher of the model is no RSA cipher with an OAEP padding
	 * @throws Exception
	 *             if the envelope holds a type outside {@link #ENVELOPE} or cannot be decrypted
	 */
	private byte[] decryptLegacyEnvelope(final byte[] encrypted) throws Exception
	{
		Cipher keyCipher = requireAnRsaOaepCipher();
		AesRsaCryptModel cryptData = readEnvelope(encrypted);
		try (SecretCopies copies = SecretCopies.open())
		{
			byte[] decryptedKey = copies.hold(keyCipher.doFinal(cryptData.getEncryptedKey()));
			return decryptLegacyContent(new SecretKeySpec(decryptedKey, CONTENT_KEY_ALGORITHM),
				cryptData.getSymmetricKeyEncryptedObject());
		}
	}

	/**
	 * The cipher of the model, which decrypts the content key of a legacy envelope, when it is an
	 * RSA cipher with an OAEP padding; any other cipher is refused, before the envelope is read.
	 * The envelope names no key transport, so the transport is checked on the cipher itself, by the
	 * transformation it was created with, and the cipher that was checked is the one the caller
	 * decrypts with
	 *
	 * @return the cipher of the model
	 * @throws IllegalArgumentException
	 *             if the cipher of the model is no RSA cipher with an OAEP padding
	 */
	private Cipher requireAnRsaOaepCipher()
	{
		Cipher keyCipher = getModel().getCipher();
		String configured = String.valueOf(keyCipher.getAlgorithm());
		if (!isRsaOaep(configured))
		{
			throw new IllegalArgumentException("a key envelope of the releases before 14.0 is read"
				+ " with an RSA-OAEP key transport only, but this decryptor is set to "
				+ configured);
		}
		return keyCipher;
	}

	/**
	 * Whether a transformation names RSA with an OAEP padding: the algorithm {@code RSA}, any mode
	 * and a padding that starts with {@code OAEP}, each compared without regard to case, as the JCA
	 * compares the parts of a transformation. The padding is everything after the second slash,
	 * since a digest such as {@code SHA-512/256} brings a slash of its own
	 */
	private static boolean isRsaOaep(final String transformation)
	{
		String[] parts = transformation.split("/", 3);
		return parts.length == 3 && "RSA".equalsIgnoreCase(parts[0].trim())
			&& parts[2].trim().regionMatches(true, 0, "OAEP", 0, 4);
	}

	/**
	 * Decrypts the content of a legacy envelope with the configured cipher: the nonce in front for
	 * AES/GCM/NoPadding and ChaCha20-Poly1305, compared without regard to case, and without one for
	 * any other cipher, the bare AES of the releases before 11.0.0 among them
	 *
	 * @param contentKey
	 *            the decrypted content key
	 * @param symmetricBlob
	 *            the encrypted content, with its nonce in front where the cipher takes one
	 * @return the decrypted bytes
	 * @throws GeneralSecurityException
	 *             if the content cannot be decrypted
	 */
	private byte[] decryptLegacyContent(final SecretKey contentKey, final byte[] symmetricBlob)
		throws GeneralSecurityException
	{
		String algorithm = symmetricAlgorithm.getAlgorithm();
		Optional<EnvelopeCipher> withNonce = EnvelopeCipher.find(algorithm);
		if (withNonce.isEmpty())
		{
			Cipher cipher = Cipher.getInstance(algorithm);
			cipher.init(Cipher.DECRYPT_MODE, contentKey);
			return cipher.doFinal(symmetricBlob);
		}
		int nonceLength = withNonce.get().nonceLength();
		if (symmetricBlob.length < nonceLength)
		{
			throw new IllegalArgumentException(
				"encrypted data too short to contain a nonce/initialization vector");
		}
		Cipher cipher = withNonce.get().newCipher(Cipher.DECRYPT_MODE, contentKey,
			Arrays.copyOf(symmetricBlob, nonceLength));
		return cipher.doFinal(symmetricBlob, nonceLength, symmetricBlob.length - nonceLength);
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

	/** The algorithm of the content key, AES for both content ciphers as the writer draws it */
	private static final String CONTENT_KEY_ALGORITHM = AesAlgorithm.AES.getAlgorithm();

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
