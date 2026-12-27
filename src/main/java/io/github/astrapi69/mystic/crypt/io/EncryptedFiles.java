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
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Objects;

/**
 * Writes an encrypted file, which is there with its whole content or not at all.
 * <p>
 * An encrypted file is meant to be stored elsewhere or given to somebody, so it is an ordinary file
 * with the permissions every new file gets, unlike a decrypted one, see {@link DecryptedFiles}.
 */
public final class EncryptedFiles
{

	private EncryptedFiles()
	{
	}

	/** What goes into an encrypted file */
	@FunctionalInterface
	public interface Content
	{
		/**
		 * Writes the encrypted bytes
		 *
		 * @param encryptedOut
		 *            the stream that writes the encrypted file, which may be closed or left open
		 * @throws IOException
		 *             if the bytes cannot be made or written
		 */
		void writeTo(OutputStream encryptedOut) throws IOException;
	}

	/**
	 * Writes the content into the given file.
	 * <p>
	 * The content is written into a new file in the directory of the target first, named a dot, a
	 * random part and {@code .partial}. Once all of it is written that file is moved onto the
	 * target in one step, which replaces a file of that name. The new file belongs to the user and
	 * has the group and the permissions of any new file, so those the umask leaves; where it
	 * replaces a file, it gets no POSIX permission which that file did not have. Where the file
	 * system knows no POSIX permissions, as on Windows, it gets the access control list the
	 * directory passes on.
	 * <p>
	 * A file at the target that is read-only is refused, and so is what is neither a file nor a
	 * directory, such as a pipe; a link is replaced itself. Where the target cannot be replaced, as
	 * a directory cannot, the move fails, and the encryption with it. This assumes that no other
	 * process renames or removes entries of the directory, or of a directory above it, while the
	 * file is written. When the encryption fails, only the new file is deleted: a file that was at
	 * the target before stays as it was, and where there was none there is none. A process that
	 * ends while it encrypts leaves the new file behind
	 *
	 * @param encrypted
	 *            the file the content is written to, created or replaced
	 * @param content
	 *            what the file holds afterwards
	 * @throws IOException
	 *             if the content cannot be made, as it was thrown, or if it cannot be written or
	 *             moved onto the target
	 */
	public static void write(final File encrypted, final Content content) throws IOException
	{
		Objects.requireNonNull(encrypted);
		Objects.requireNonNull(content);
		write(encrypted.toPath().toAbsolutePath(), content);
	}

	static void write(final Path target, final Content content) throws IOException
	{
		OwnersFile.refusePipeOrDevice(target, "encrypted");
		OwnersFile.refuseReadOnly(target, LinkOption.NOFOLLOW_LINKS);
		Path partial = OwnersFile.partialBeside(target);
		OutputStream encryptedOut = OwnersFile.createBeside(target, partial,
			permissionsOfAFileAt(target));
		try
		{
			try (encryptedOut)
			{
				content.writeTo(encryptedOut);
			}
			OwnersFile.moveOnto(partial, target);
		}
		catch (IOException | RuntimeException | Error failed)
		{
			OwnersFile.deleteAfter(failed, partial);
			throw failed;
		}
	}

	/**
	 * What the new file is created with, of which the umask takes away what it does from every new
	 * file: the permissions of the file at the target, and nothing where there is none. A link is
	 * no file here
	 */
	private static FileAttribute<?>[] permissionsOfAFileAt(final Path target) throws IOException
	{
		return Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)
			&& OwnersFile.knowsPosixPermissions(target)
				? new FileAttribute<?>[] { PosixFilePermissions.asFileAttribute(
					Files.getPosixFilePermissions(target, LinkOption.NOFOLLOW_LINKS)) }
				: new FileAttribute<?>[0];
	}
}
