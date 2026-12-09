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

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;

/**
 * The binary envelope around a hybrid ciphertext: the content key encrypted with a public key, the
 * nonce and the ciphertext of the content, behind a header that names what the reader needs. It
 * replaces the Java-serialized {@code AesRsaCryptModel} of the releases before 14.0 (#343), so the
 * reader builds no object the bytes name. The layout, version 1:
 *
 * <pre>
 * offset     length  field
 * 0          4       magic "MCKE"
 * 4          1       envelope version, 1
 * 5          1       key transport, {@link KeyTransport#id()}
 * 6          1       cipher of the content, {@link EnvelopeCipher#id()}
 * 7          2       length n of the encrypted content key, unsigned big-endian, 1 to 65535
 * 9          n       the content key, encrypted with the public key
 * 9+n        1       length m of the nonce, {@link EnvelopeCipher#nonceLength()}
 * 10+n       m       the nonce
 * 10+n+m     rest    the ciphertext of the content, with its tag
 * </pre>
 *
 * The header is every byte before the ciphertext, and it is the additional authenticated data of
 * the content: a header changed after the envelope was written does not open. Most changes are
 * refused before the tag is checked, by name or because the content key no longer decrypts; the tag
 * catches the rest. That proves integrity, not origin: whoever holds the public key writes a valid
 * envelope of any content, so the envelope says nothing about who wrote it. A missing or changed
 * magic, a version, key transport or cipher this release does not know, a nonce of another length
 * than the cipher takes and a header that ends early or has no ciphertext after it are refused with
 * a message that names what is wrong; a ciphertext that was cut or changed fails the tag.
 *
 * @param transport
 *            how the content key was encrypted with the public key
 * @param cipher
 *            the cipher of the content
 * @param encryptedKey
 *            the content key, encrypted with the public key
 * @param nonce
 *            the nonce
 * @param ciphertext
 *            the ciphertext of the content
 */
public record KeyEnvelope(KeyTransport transport, EnvelopeCipher cipher, byte[] encryptedKey,
	byte[] nonce, byte[] ciphertext) {

	/** The version this release writes and the newest it reads */
	public static final int VERSION = 1;

	/** The magic the envelope starts with */
	private static final byte[] MAGIC = "MCKE".getBytes(StandardCharsets.US_ASCII);

	/** The offset of the version */
	private static final int VERSION_OFFSET = MAGIC.length;

	/** The offset of the key transport */
	private static final int TRANSPORT_OFFSET = VERSION_OFFSET + 1;

	/** The offset of the cipher of the content */
	private static final int CIPHER_OFFSET = TRANSPORT_OFFSET + 1;

	/** The offset of the two bytes of the length of the encrypted content key */
	private static final int KEY_LENGTH_OFFSET = CIPHER_OFFSET + 1;

	/** The length of the fixed part of the header: magic, version, transport, cipher, key length */
	private static final int FIXED_LENGTH = KEY_LENGTH_OFFSET + 2;

	/** The largest length of the encrypted content key the two length bytes can store */
	private static final int MAXIMUM_KEY_LENGTH = 0xFFFF;

	/**
	 * The header of this envelope, every byte before the ciphertext, which is also the additional
	 * authenticated data of its content
	 *
	 * @return the header
	 */
	public byte[] header()
	{
		return header(transport, cipher, encryptedKey, nonce);
	}

	/**
	 * The header of an envelope with the given parts, which is also the additional authenticated
	 * data of its content
	 *
	 * @param transport
	 *            how the content key was encrypted with the public key
	 * @param cipher
	 *            the cipher of the content
	 * @param encryptedKey
	 *            the content key, encrypted with the public key
	 * @param nonce
	 *            the nonce, as long as the cipher takes it
	 * @return the header
	 * @throws IllegalArgumentException
	 *             if the encrypted key is empty or longer than 65535 bytes, or the nonce is not as
	 *             long as the cipher takes it
	 */
	public static byte[] header(final KeyTransport transport, final EnvelopeCipher cipher,
		final byte[] encryptedKey, final byte[] nonce)
	{
		Objects.requireNonNull(transport);
		Objects.requireNonNull(cipher);
		Objects.requireNonNull(encryptedKey);
		Objects.requireNonNull(nonce);
		if (encryptedKey.length == 0 || MAXIMUM_KEY_LENGTH < encryptedKey.length)
		{
			throw new IllegalArgumentException("the key envelope stores an encrypted key of 1 to "
				+ MAXIMUM_KEY_LENGTH + " bytes, not " + encryptedKey.length);
		}
		requireNonceLength(cipher, nonce.length);
		byte[] header = new byte[FIXED_LENGTH + encryptedKey.length + 1 + nonce.length];
		System.arraycopy(MAGIC, 0, header, 0, MAGIC.length);
		header[VERSION_OFFSET] = (byte)VERSION;
		header[TRANSPORT_OFFSET] = (byte)transport.id();
		header[CIPHER_OFFSET] = (byte)cipher.id();
		header[KEY_LENGTH_OFFSET] = (byte)(encryptedKey.length >>> 8);
		header[KEY_LENGTH_OFFSET + 1] = (byte)encryptedKey.length;
		System.arraycopy(encryptedKey, 0, header, FIXED_LENGTH, encryptedKey.length);
		header[FIXED_LENGTH + encryptedKey.length] = (byte)nonce.length;
		System.arraycopy(nonce, 0, header, FIXED_LENGTH + encryptedKey.length + 1, nonce.length);
		return header;
	}

	/**
	 * The envelope of the given header and ciphertext
	 *
	 * @param header
	 *            the header, as {@link #header(KeyTransport, EnvelopeCipher, byte[], byte[])}
	 *            writes it
	 * @param ciphertext
	 *            the ciphertext of the content
	 * @return the envelope
	 */
	public static byte[] write(final byte[] header, final byte[] ciphertext)
	{
		byte[] envelope = Arrays.copyOf(header, header.length + ciphertext.length);
		System.arraycopy(ciphertext, 0, envelope, header.length, ciphertext.length);
		return envelope;
	}

	/**
	 * Reads an envelope
	 *
	 * @param envelope
	 *            the bytes of the envelope, starting with its magic
	 * @return the parts of the envelope
	 * @throws IllegalArgumentException
	 *             if the bytes are shorter than the magic or do not start with it, name a version,
	 *             key transport or cipher this release does not know, hold a nonce of another
	 *             length than the cipher takes, or end before the header does or right after it
	 */
	public static KeyEnvelope read(final byte[] envelope)
	{
		Objects.requireNonNull(envelope, "envelope");
		requireLength(envelope, MAGIC.length, "its magic");
		if (!Arrays.equals(envelope, 0, MAGIC.length, MAGIC, 0, MAGIC.length))
		{
			throw new IllegalArgumentException("the key envelope does not start with its magic "
				+ new String(MAGIC, StandardCharsets.US_ASCII));
		}
		requireLength(envelope, VERSION_OFFSET + 1, "its version");
		requireKnownVersion(envelope[VERSION_OFFSET] & 0xFF);
		requireLength(envelope, TRANSPORT_OFFSET + 1, "its key transport");
		KeyTransport transport = KeyTransport.ofId(envelope[TRANSPORT_OFFSET] & 0xFF);
		requireLength(envelope, FIXED_LENGTH, "its fixed header");
		EnvelopeCipher cipher = EnvelopeCipher.ofId(envelope[CIPHER_OFFSET] & 0xFF);
		int keyLength = ((envelope[KEY_LENGTH_OFFSET] & 0xFF) << 8)
			| (envelope[KEY_LENGTH_OFFSET + 1] & 0xFF);
		if (keyLength == 0)
		{
			throw new IllegalArgumentException("the key envelope holds no encrypted key");
		}
		int nonceLengthOffset = FIXED_LENGTH + keyLength;
		requireLength(envelope, nonceLengthOffset + 1,
			"its encrypted key of " + keyLength + " bytes and the length of its nonce");
		int nonceLength = envelope[nonceLengthOffset] & 0xFF;
		requireNonceLength(cipher, nonceLength);
		int headerLength = nonceLengthOffset + 1 + nonceLength;
		requireLength(envelope, headerLength, "its nonce of " + nonceLength + " bytes");
		if (envelope.length == headerLength)
		{
			throw new IllegalArgumentException(
				"the key envelope holds no ciphertext after its header");
		}
		return new KeyEnvelope(transport, cipher,
			Arrays.copyOfRange(envelope, FIXED_LENGTH, nonceLengthOffset),
			Arrays.copyOfRange(envelope, nonceLengthOffset + 1, headerLength),
			Arrays.copyOfRange(envelope, headerLength, envelope.length));
	}

	private static void requireKnownVersion(final int version)
	{
		if (VERSION < version)
		{
			throw new IllegalArgumentException("the key envelope is version " + version
				+ ", newer than version " + VERSION + ", the newest this release reads");
		}
		if (version != VERSION)
		{
			throw new IllegalArgumentException("the key envelope names version " + version
				+ ", which does not exist; the first is version 1");
		}
	}

	private static void requireLength(final byte[] envelope, final int length, final String part)
	{
		if (envelope.length < length)
		{
			throw new IllegalArgumentException("the key envelope is truncated: it ends after "
				+ envelope.length + " bytes, and " + length + " are needed for " + part);
		}
	}

	private static void requireNonceLength(final EnvelopeCipher cipher, final int nonceLength)
	{
		if (nonceLength != cipher.nonceLength())
		{
			throw new IllegalArgumentException("the key envelope holds a nonce of " + nonceLength
				+ " bytes, but " + cipher.transformation() + " takes " + cipher.nonceLength());
		}
	}
}
