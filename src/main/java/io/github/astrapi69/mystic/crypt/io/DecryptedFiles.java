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
package io.github.astrapi69.mystic.crypt.io;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.util.Objects;

import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;

/**
 * Writes the decryption of a file to another file, and fails when the cipher refuses it.
 * <p>
 * A padded cipher checks the padding of the last block only at the end. A
 * {@link CipherOutputStream} does that check in {@link CipherOutputStream#close()}, which swallows
 * the {@code BadPaddingException} and the {@code IllegalBlockSizeException} of it, so a decryption
 * written through one ends without an error when the key is wrong or the file is damaged, with
 * every block but the last. A {@link CipherInputStream} read to its end throws an
 * {@link IOException} with that exception as its cause, which is the stream read here.
 */
public final class DecryptedFiles
{

	private DecryptedFiles()
	{
	}

	/**
	 * Decrypts the given ciphertext into the given file. When the decryption fails after the file
	 * was opened, the file is deleted, so that no part of a refused decryption is left to be taken
	 * for the plaintext
	 *
	 * @param ciphertext
	 *            the encrypted bytes, read to their end and closed
	 * @param cipher
	 *            the cipher, initialized for decryption
	 * @param decrypted
	 *            the file the plaintext is written to, created or overwritten
	 * @param encrypted
	 *            the file the ciphertext comes from, named in the message of a refusal
	 * @throws IOException
	 *             if the cipher refuses the ciphertext, with the cipher's
	 *             {@link GeneralSecurityException} as its cause and a message that names the
	 *             encrypted file; or if the ciphertext cannot be read or the plaintext cannot be
	 *             written, as the stream threw it
	 */
	public static void write(final InputStream ciphertext, final Cipher cipher,
		final File decrypted, final File encrypted) throws IOException
	{
		Objects.requireNonNull(ciphertext);
		Objects.requireNonNull(cipher);
		Objects.requireNonNull(decrypted);
		Objects.requireNonNull(encrypted);
		OutputStream plaintextOut = new FileOutputStream(decrypted);
		try
		{
			try (plaintextOut;
				InputStream plaintext = new CryptoCipherInputStream(ciphertext, cipher))
			{
				plaintext.transferTo(plaintextOut);
			}
		}
		catch (IOException failed)
		{
			IOException reported = refusalOf(failed, encrypted);
			deleteAfter(reported, decrypted);
			throw reported;
		}
	}

	private static IOException refusalOf(final IOException failed, final File encrypted)
	{
		if (failed.getCause()instanceof GeneralSecurityException refusal)
		{
			return new IOException(
				encrypted + " does not decrypt: the cipher refuses its last"
					+ " block, so the key or the password is wrong, or the file is damaged",
				refusal);
		}
		return failed;
	}

	private static void deleteAfter(final IOException reported, final File decrypted)
	{
		try
		{
			Files.deleteIfExists(decrypted.toPath());
		}
		catch (IOException notDeleted)
		{
			reported.addSuppressed(notDeleted);
		}
	}
}
