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
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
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
	 * target in one step, which replaces a file of that name. Where there was a file, the new one
	 * gets its owner, its group and its POSIX permissions; an owner the user may not set is left
	 * out, and so is a group, which gets no permissions then. Where there was none, it gets the
	 * permissions the umask leaves a new file. Where the file system knows no POSIX permissions, as
	 * on Windows, it gets the access control list the directory passes on.
	 * <p>
	 * A file at the target that is read-only is refused, a link is replaced itself. Where the
	 * target cannot be replaced, as a directory cannot, the move fails, and the encryption with it.
	 * What is neither a file nor a directory, such as a pipe, is not replaced: the content goes
	 * into it. This assumes that no other process renames or removes entries of the directory, or
	 * of a directory above it, while the file is written. When the encryption fails, only the new
	 * file is deleted: a file that was at the target before stays as it was, and where there was
	 * none there is none. A process that ends while it encrypts leaves the new file behind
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
		BasicFileAttributes there = Files.exists(target, LinkOption.NOFOLLOW_LINKS)
			? attributesOf(target)
			: null;
		if (there != null && there.isOther())
		{
			writeInto(target, content);
			return;
		}
		OwnersFile.refuseReadOnly(target, LinkOption.NOFOLLOW_LINKS);
		writeNewFileInPlaceOf(target, content,
			there instanceof PosixFileAttributes replaced && replaced.isRegularFile()
				? replaced
				: null);
	}

	/** Writes the content into what is there and is no file, such as a pipe */
	private static void writeInto(final Path target, final Content content) throws IOException
	{
		try (OutputStream encryptedOut = Files.newOutputStream(target, StandardOpenOption.WRITE,
			LinkOption.NOFOLLOW_LINKS))
		{
			content.writeTo(encryptedOut);
		}
	}

	/**
	 * Writes the content into a new file beside the target and moves it onto the target
	 *
	 * @param replaced
	 *            whose owner, group and permissions the new file gets, null for those of a new
	 *            file. They are given to it once it is written, until then it is for its owner
	 *            alone
	 */
	private static void writeNewFileInPlaceOf(final Path target, final Content content,
		final PosixFileAttributes replaced) throws IOException
	{
		Path partial = OwnersFile.partialBeside(target);
		OutputStream encryptedOut = OwnersFile.createBeside(target, partial, replaced != null);
		try
		{
			try (encryptedOut)
			{
				content.writeTo(encryptedOut);
			}
			if (replaced != null)
			{
				OwnersFile.giveTo(partial, replaced);
			}
			OwnersFile.moveOnto(partial, target);
		}
		catch (IOException | RuntimeException | Error failed)
		{
			OwnersFile.deleteAfter(failed, partial);
			throw failed;
		}
	}

	/** What is at the target itself, a link and not the file it names */
	private static BasicFileAttributes attributesOf(final Path target) throws IOException
	{
		return OwnersFile.knowsPosixPermissions(target)
			? Files.readAttributes(target, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS)
			: Files.readAttributes(target, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
	}
}
