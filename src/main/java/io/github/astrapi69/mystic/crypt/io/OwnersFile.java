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
import java.nio.file.AccessDeniedException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import io.github.astrapi69.mystic.crypt.secret.SecretRandom;

/**
 * Writes the files that belong to the user alone, such as a private key, a key store or a decrypted
 * file. A new file is readable and writable for its owner alone.
 * <p>
 * This holds where the file system knows POSIX permissions: a file is created with
 * {@code rw-------}, which the umask can narrow. A file system that takes the permissions of its
 * files from the options it was mounted with, such as vfat or CIFS, does not take these, and an
 * access control list that the directory passes on to new files, as macOS has them, still applies.
 * Where the file system knows no POSIX permissions, as on Windows, nothing is restricted: the file
 * is an ordinary one and gets the access control list the directory passes on.
 * <p>
 * {@link #write} writes into a file that is there and takes the permissions of everybody but its
 * owner, {@link #update} puts a new file in its place that keeps them. Both follow a link to the
 * file it names, and write into what is neither a file nor a directory, such as a pipe.
 * {@link #writeNew} refuses a name that is taken. All three assume that no other process creates,
 * renames, replaces or removes entries of the directory, or of a directory above it, meanwhile.
 */
public final class OwnersFile
{

	private static final Set<PosixFilePermission> READ_AND_WRITTEN_BY_ITS_OWNER = Set
		.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);

	private static final Set<PosixFilePermission> OF_THE_OWNER = Set.of(
		PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
		PosixFilePermission.OWNER_EXECUTE);

	private static final Set<PosixFilePermission> OF_THE_GROUP = Set.of(
		PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE,
		PosixFilePermission.GROUP_EXECUTE);

	/** The number of random bytes in the name of a file that is written before it is moved */
	private static final int RANDOM_PART_BYTES = 8;

	private OwnersFile()
	{
	}

	/**
	 * Writes the content into the file, for its owner alone. A new file is created that way; a file
	 * that is there keeps its owner and loses the permissions of its group and of all others before
	 * the content goes into it. A program that had the file open for reading before can go on
	 * reading it. When the writing fails, or the process ends while it writes, the old content is
	 * gone and the file is cut off
	 *
	 * @param file
	 *            the file
	 * @param content
	 *            what the file holds afterwards
	 * @throws AccessDeniedException
	 *             if the file is there and cannot be written
	 * @throws IOException
	 *             if the file cannot be created or written; or if it is there and its permissions
	 *             cannot be changed, as only its owner and an administrator can, in which case it
	 *             stays as it was
	 */
	public static void write(final Path file, final byte[] content) throws IOException
	{
		Objects.requireNonNull(file);
		Objects.requireNonNull(content);
		if (Files.isRegularFile(file))
		{
			refuseReadOnly(file);
			takeFromEverybodyElse(file);
		}
		try (OutputStream contentOut = open(file, StandardOpenOption.CREATE,
			StandardOpenOption.TRUNCATE_EXISTING))
		{
			contentOut.write(content);
		}
	}

	/**
	 * Writes the content into a new file, for its owner alone, and refuses a name that is taken.
	 * The content goes into a new file in the same directory first, which then gets the name in one
	 * step, so the file is there with all of its content or not at all. A file that another process
	 * creates under the name meanwhile is replaced
	 *
	 * @param file
	 *            the file
	 * @param content
	 *            what the file holds afterwards
	 * @throws FileAlreadyExistsException
	 *             if something of that name is there, a link that names no file included; it stays
	 *             as it is
	 * @throws IOException
	 *             if the file cannot be written
	 */
	public static void writeNew(final Path file, final byte[] content) throws IOException
	{
		Objects.requireNonNull(content);
		if (Files.exists(file, LinkOption.NOFOLLOW_LINKS))
		{
			throw new FileAlreadyExistsException(file.toString(), null,
				"it is there already and is not overwritten: give the name of a new file");
		}
		newFileInPlaceOf(file, content, false);
	}

	/**
	 * Puts a new file with the content in the place of the file and gives it the owner, the group
	 * and the permissions of the file that was there, for a file that is changed, such as a key
	 * store with one more entry. An owner the user may not set is left out, and the file belongs to
	 * the user then; so is a group, which gets no permissions then. An access control list of the
	 * file is not taken over; where there was one, the group gets what the list allowed at most.
	 * Where there is no regular file, this is {@link #write}.
	 * <p>
	 * The content goes into a new file in the same directory first, which is moved onto the file in
	 * one step, so the file has either the content it had or the new one, also when it is
	 * read-only: the move asks for the permission to write the directory. A process that ends
	 * before the move leaves the new file behind, named a dot, a random part and {@code .partial}
	 *
	 * @param file
	 *            the file
	 * @param content
	 *            what the file holds afterwards
	 * @return what was left out, one sentence each, for the user to read; empty when the file kept
	 *         its owner and its group
	 * @throws IOException
	 *             if the content cannot be written or moved onto the file; a regular file stays as
	 *             it was then
	 */
	public static List<String> update(final Path file, final byte[] content) throws IOException
	{
		Objects.requireNonNull(file);
		Objects.requireNonNull(content);
		if (!Files.isRegularFile(file))
		{
			write(file, content);
			return List.of();
		}
		return newFileInPlaceOf(file.toRealPath(), content, true);
	}

	/**
	 * Writes the content into a new file beside the target and moves it onto the target. A link at
	 * the target is replaced itself, the file it names stays as it is
	 *
	 * @param target
	 *            the name the new file gets
	 * @param content
	 *            the content of the new file
	 * @param keepsPermissions
	 *            whether the new file gets the owner, the group and the permissions of the target
	 * @return what of them was left out, one sentence each
	 * @throws IOException
	 *             if one of the steps fails, in which case the new file is deleted
	 */
	static List<String> newFileInPlaceOf(final Path target, final byte[] content,
		final boolean keepsPermissions) throws IOException
	{
		Path partial = partialBeside(target);
		OutputStream contentOut = createBeside(target, partial, attributesOf(partial));
		try
		{
			try (contentOut)
			{
				contentOut.write(content);
			}
			List<String> leftOut = keepsPermissions
				? takeOverPermissions(target, partial)
				: List.of();
			moveOnto(partial, target);
			return leftOut;
		}
		catch (IOException | RuntimeException | Error failed)
		{
			deleteAfter(failed, partial);
			throw failed;
		}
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
		return open(file, StandardOpenOption.CREATE_NEW);
	}

	/**
	 * Refuses a file that is there and cannot be written, which a move onto its name would not
	 * notice: that asks for the permission to write the directory alone
	 *
	 * @param file
	 *            the file
	 * @param links
	 *            whether a link counts as the file it names, which it does without an option
	 * @throws AccessDeniedException
	 *             if the file is there and cannot be written
	 */
	static void refuseReadOnly(final Path file, final LinkOption... links)
		throws AccessDeniedException
	{
		if (Files.isRegularFile(file, links) && !Files.isWritable(file))
		{
			throw new AccessDeniedException(file.toString(), null, "the file is read-only");
		}
	}

	/**
	 * Refuses what is neither a file nor a directory, such as a pipe or a device, which a move onto
	 * its name would replace by a file. A link counts as itself and is not refused
	 *
	 * @param file
	 *            the name
	 * @param kind
	 *            what kind of file would replace it, a word for the message
	 * @throws FileSystemException
	 *             if something like that is there
	 * @throws IOException
	 *             if the file system cannot tell what is there
	 */
	static void refusePipeOrDevice(final Path file, final String kind) throws IOException
	{
		if (Files.exists(file, LinkOption.NOFOLLOW_LINKS) && Files
			.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).isOther())
		{
			throw new FileSystemException(file.toString(), null,
				"neither a file nor a directory, but something like a pipe or a device, which the "
					+ kind + " file would replace: give the name of a file");
		}
	}

	/** A new name in the directory of the target: a dot, a random part and {@code .partial} */
	static Path partialBeside(final Path target)
	{
		return target.resolveSibling(
			"." + HexFormat.of().formatHex(SecretRandom.bytes(RANDOM_PART_BYTES)) + ".partial");
	}

	static void moveOnto(final Path partial, final Path target) throws IOException
	{
		Files.move(partial, target, StandardCopyOption.ATOMIC_MOVE,
			StandardCopyOption.REPLACE_EXISTING);
	}

	static void deleteAfter(final Throwable reported, final Path partial)
	{
		try
		{
			Files.deleteIfExists(partial);
		}
		catch (IOException notDeleted)
		{
			reported.addSuppressed(notDeleted);
		}
	}

	/**
	 * Creates the new file beside the target. A refusal names the target in its message, since
	 * nobody chose the name of the new file
	 *
	 * @param target
	 *            the target
	 * @param partial
	 *            the new file
	 * @param given
	 *            the permissions the new file is created with, nothing for those every new file
	 *            gets
	 * @return the stream that writes the content of the new file, to be closed by the caller
	 * @throws FileSystemException
	 *             if the new file cannot be created
	 */
	static OutputStream createBeside(final Path target, final Path partial,
		final FileAttribute<?>... given) throws IOException
	{
		try
		{
			return Channels.newOutputStream(Files.newByteChannel(partial,
				Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE), given));
		}
		catch (FileSystemException refused)
		{
			FileSystemException named = new FileSystemException(target.toString(), null,
				"no new file can be created in its directory (" + refused.getClass().getSimpleName()
					+ ")");
			named.initCause(refused);
			throw named;
		}
	}

	private static void takeFromEverybodyElse(final Path file) throws IOException
	{
		PosixFileAttributeView given = Files.getFileAttributeView(file,
			PosixFileAttributeView.class);
		if (given == null)
		{
			return;
		}
		try
		{
			Set<PosixFilePermission> permissions = new HashSet<>(
				given.readAttributes().permissions());
			permissions.retainAll(OF_THE_OWNER);
			given.setPermissions(permissions);
		}
		catch (FileSystemException refused)
		{
			FileSystemException named = new FileSystemException(file.toString(), null,
				"nothing was written, since the permissions others have to the file cannot be"
					+ " taken away: give another file, or delete this one first");
			named.initCause(refused);
			throw named;
		}
	}

	private static List<String> takeOverPermissions(final Path previous, final Path file)
		throws IOException
	{
		PosixFileAttributeView given = Files.getFileAttributeView(previous,
			PosixFileAttributeView.class);
		return given == null ? List.of() : giveTo(file, given.readAttributes());
	}

	/**
	 * Gives the file the owner, the group and the permissions. A link at the name of the file is
	 * not followed where the file system can open a file relative to its directory: the ordinary
	 * view of a file follows it when it sets the permissions, whatever it is told
	 *
	 * @param file
	 *            the new file
	 * @param wanted
	 *            what it gets
	 * @return what was left out, one sentence each
	 * @throws IOException
	 *             if the directory cannot be read or the permissions cannot be set
	 */
	static List<String> giveTo(final Path file, final PosixFileAttributes wanted) throws IOException
	{
		try (DirectoryStream<Path> directory = Files.newDirectoryStream(file.getParent()))
		{
			return giveTo(directory instanceof SecureDirectoryStream<Path> opened
				? opened.getFileAttributeView(file.getFileName(), PosixFileAttributeView.class,
					LinkOption.NOFOLLOW_LINKS)
				: Files.getFileAttributeView(file, PosixFileAttributeView.class), wanted);
		}
	}

	/** The permissions last, so those of a group never go to another one */
	private static List<String> giveTo(final PosixFileAttributeView own,
		final PosixFileAttributes wanted) throws IOException
	{
		List<String> leftOut = new ArrayList<>();
		Set<PosixFilePermission> permissions = new HashSet<>(wanted.permissions());
		try
		{
			own.setGroup(wanted.group());
		}
		catch (FileSystemException notAMember)
		{
			permissions.removeAll(OF_THE_GROUP);
			leftOut.add("the group '" + wanted.group().getName()
				+ "' could not be kept and has no permission to the file any more");
		}
		try
		{
			own.setOwner(wanted.owner());
		}
		catch (FileSystemException notTheAdministrator)
		{
			leftOut.add("the owner '" + wanted.owner().getName()
				+ "' could not be kept, the file belongs to the user who wrote it now");
		}
		own.setPermissions(permissions);
		return leftOut;
	}

	private static OutputStream open(final Path file, final OpenOption... howToOpen)
		throws IOException
	{
		Set<OpenOption> options = new HashSet<>(Set.of(howToOpen));
		options.add(StandardOpenOption.WRITE);
		return Channels.newOutputStream(Files.newByteChannel(file, options, attributesOf(file)));
	}

	/** Whether the file system of the file has POSIX permissions, which Windows has not */
	static boolean knowsPosixPermissions(final Path file)
	{
		return file.getFileSystem().supportedFileAttributeViews().contains("posix");
	}

	private static FileAttribute<?>[] attributesOf(final Path file)
	{
		return knowsPosixPermissions(file)
			? new FileAttribute<?>[] {
					PosixFilePermissions.asFileAttribute(READ_AND_WRITTEN_BY_ITS_OWNER) }
			: new FileAttribute<?>[0];
	}
}
