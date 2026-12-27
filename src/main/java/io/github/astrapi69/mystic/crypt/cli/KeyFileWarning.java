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
package io.github.astrapi69.mystic.crypt.cli;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Says when other accounts can read a file that holds a private key or a key store, and how to
 * change it, as {@code ssh} does for its private keys. It is a remark: the command that opened the
 * file goes on, and the file stays as it is.
 */
final class KeyFileWarning
{

	private static final Set<PosixFilePermission> READ_BY_OTHERS = Set
		.of(PosixFilePermission.GROUP_READ, PosixFilePermission.OTHERS_READ);

	/** Names of open descriptors, not of files whose permissions somebody chose */
	private static final List<Path> DESCRIPTORS = List.of(Path.of("/dev/stdin"), Path.of("/dev/fd"),
		Path.of("/proc"));

	private KeyFileWarning()
	{
	}

	/**
	 * Reports on standard error that other accounts can read the given file, if they can
	 *
	 * @param file
	 *            the file a private key or a key store was read from
	 */
	static void report(final File file)
	{
		of(file.toPath()).ifPresent(CliSupport::report);
	}

	/**
	 * The warning for the given file: none where only its owner can read it, for anything but a
	 * regular file, for a name of an open descriptor such as {@code /dev/stdin}, and on a file
	 * system without POSIX permissions. None either where the permissions cannot be read, since a
	 * remark about the file must not end the command that has read it.
	 *
	 * @param file
	 *            the file a private key or a key store was read from
	 * @return the warning on one line, or empty
	 */
	static Optional<String> of(final Path file)
	{
		PosixFileAttributeView view = Files.getFileAttributeView(file,
			PosixFileAttributeView.class);
		if (view == null || DESCRIPTORS.stream().anyMatch(file::startsWith))
		{
			return Optional.empty();
		}
		try
		{
			PosixFileAttributes attributes = view.readAttributes();
			Set<PosixFilePermission> permissions = attributes.permissions();
			if (!attributes.isRegularFile() || Collections.disjoint(permissions, READ_BY_OTHERS))
			{
				return Optional.empty();
			}
			String name = quoted(file);
			return Optional.of("warning: other accounts can read " + name + " ("
				+ PosixFilePermissions.toString(permissions)
				+ "); to keep it to yourself run: chmod 600 " + name);
		}
		catch (IOException unreadable)
		{
			return Optional.empty();
		}
	}

	/** The name as a shell takes it literally, and as a terminal can show it */
	private static String quoted(final Path file)
	{
		return "'" + CliSupport.printable(file.toString()).replace("'", "'\\''") + "'";
	}
}
