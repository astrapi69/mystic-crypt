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
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.FileSystemException;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Objects;

import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;

/**
 * Writes the decryption of a file to another file, and fails when the cipher refuses it; replaces a
 * decrypted file by one with other content.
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
	 * Decrypts the given ciphertext into the given file.
	 * <p>
	 * The plaintext is written into a new file in the directory of the target first, named a dot, a
	 * random part and {@code .partial}, created with the POSIX permissions {@code rw-------} where
	 * the file system takes them, which the umask can narrow, and with the access control list the
	 * directory passes on where it knows none, as on Windows. Once the decryption succeeded that
	 * file is moved onto the target in one step, which replaces a file of that name, so the result
	 * has the permissions of the new file and not those of the one it replaced. A file at the
	 * target that is read-only is refused, and so is what is neither a file nor a directory, such
	 * as a pipe or a device; a link is replaced itself. Where the target cannot be replaced, as a
	 * directory cannot, the move fails, and the decryption with it. This assumes that no other
	 * process renames or removes entries of the directory, or of a directory above it, while the
	 * file is written. When the decryption fails, only the new file is deleted: a file that was at
	 * the target before stays as it was, and where there was none there is none. A process that
	 * ends while it decrypts leaves the new file behind, with what was decrypted so far
	 *
	 * @param ciphertext
	 *            the encrypted bytes, read to their end and closed
	 * @param cipher
	 *            the cipher, initialized for decryption
	 * @param decrypted
	 *            the file the plaintext is written to, created or replaced
	 * @param encrypted
	 *            the file the ciphertext comes from, named in the message of a refusal
	 * @throws IllegalArgumentException
	 *             if the target is the encrypted file, which stays as it is
	 * @throws FileSystemException
	 *             if the target is read-only, or neither a file nor a directory
	 * @throws IOException
	 *             if the cipher refuses the ciphertext, with the cipher's
	 *             {@link GeneralSecurityException} as its cause and a message that names the
	 *             encrypted file; or if the ciphertext cannot be read, or the plaintext cannot be
	 *             written or moved onto the target, as it was thrown
	 */
	public static void write(final InputStream ciphertext, final Cipher cipher,
		final File decrypted, final File encrypted) throws IOException
	{
		Objects.requireNonNull(ciphertext);
		Objects.requireNonNull(cipher);
		Objects.requireNonNull(decrypted);
		Objects.requireNonNull(encrypted);
		SourceFiles.refuseAsTarget(encrypted, decrypted);
		Path target = decrypted.toPath();
		OwnersFile.refusePipeOrDevice(target, "decrypted");
		OwnersFile.refuseReadOnly(target, LinkOption.NOFOLLOW_LINKS);
		Path partial = OwnersFile.partialBeside(target);
		OutputStream plaintextOut = OwnersFile.createNew(partial);
		try
		{
			try (plaintextOut;
				InputStream plaintext = new CryptoCipherInputStream(ciphertext, cipher))
			{
				plaintext.transferTo(plaintextOut);
			}
			OwnersFile.moveOnto(partial, target);
		}
		catch (IOException failed)
		{
			IOException reported = refusalOf(failed, encrypted);
			OwnersFile.deleteAfter(reported, partial);
			throw reported;
		}
		catch (RuntimeException | Error failed)
		{
			OwnersFile.deleteAfter(failed, partial);
			throw failed;
		}
	}

	/**
	 * Replaces the given decrypted file by a new one with the given content, the way {@link #write}
	 * writes a decryption: into a new file beside it first, which is moved onto it once the content
	 * is written, under the same conditions as there. When the content cannot be written or moved,
	 * only the new file is deleted and the file stays as it was
	 *
	 * @param decrypted
	 *            the decrypted file
	 * @param content
	 *            what the file holds afterwards
	 * @throws IOException
	 *             if the content cannot be written or moved onto the file, as it was thrown
	 */
	public static void replace(final File decrypted, final byte[] content) throws IOException
	{
		Objects.requireNonNull(decrypted);
		Objects.requireNonNull(content);
		Path target = decrypted.toPath();
		OwnersFile.refusePipeOrDevice(target, "decrypted");
		OwnersFile.refuseReadOnly(target, LinkOption.NOFOLLOW_LINKS);
		OwnersFile.newFileInPlaceOf(target, content, false);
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
}
