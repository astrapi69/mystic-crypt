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

import java.io.IOException;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Objects;
import java.util.Set;

/**
 * Creates a new file that is readable and writable for its owner alone, as far as the file system
 * lets the one who creates it decide that.
 * <p>
 * Where the file system knows POSIX permissions the file is created with {@code rw-------}, which
 * the umask can narrow. A file system that takes the permissions of its files from the options it
 * was mounted with, such as vfat or CIFS, does not take these, and an access control list that the
 * directory passes on to new files, as macOS has them, still applies. Where the file system knows
 * no POSIX permissions, as on Windows, the file is an ordinary one and gets the access control list
 * the directory passes on.
 * <p>
 * Only {@link DecryptedFiles} creates such files so far, which is why the class is not public.
 */
final class OwnersFile
{

	private static final Set<PosixFilePermission> READ_AND_WRITTEN_BY_ITS_OWNER = Set
		.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);

	private OwnersFile()
	{
	}

	/**
	 * Creates the file, only if its name is not taken, and opens it for writing. The permissions
	 * are given to the file as it is created, so it never has wider ones
	 *
	 * @param file
	 *            the file
	 * @return the stream that writes the content of the file, to be closed by the caller
	 * @throws java.nio.file.FileAlreadyExistsException
	 *             if something of that name is there, which stays as it is
	 * @throws IOException
	 *             if the file cannot be created
	 */
	static OutputStream createNew(final Path file) throws IOException
	{
		Objects.requireNonNull(file);
		return Channels.newOutputStream(Files.newByteChannel(file,
			Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE), attributesOf(file)));
	}

	private static FileAttribute<?>[] attributesOf(final Path file)
	{
		return file.getFileSystem().supportedFileAttributeViews().contains("posix")
			? new FileAttribute<?>[] {
					PosixFilePermissions.asFileAttribute(READ_AND_WRITTEN_BY_ITS_OWNER) }
			: new FileAttribute<?>[0];
	}
}
