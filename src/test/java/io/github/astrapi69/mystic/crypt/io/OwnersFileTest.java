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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystem;
import java.nio.file.FileSystemException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * {@link OwnersFile} on the default file system, and on a zip file system, which knows no POSIX
 * permissions unless it is asked to
 */
class OwnersFileTest
{

	private static final byte[] CONTENT = { 1, 2, 3 };

	@TempDir
	Path directory;

	private static void write(final Path file) throws IOException
	{
		try (OutputStream content = OwnersFile.createNew(file))
		{
			content.write(CONTENT);
		}
	}

	@Test
	void createNew_writesTheContentIntoANewFile() throws Exception
	{
		Path file = directory.resolve("owned");

		write(file);

		assertArrayEquals(CONTENT, Files.readAllBytes(file));
	}

	@Test
	void createNew_ofANameThatIsTaken_isRefused_andLeavesTheFileAsItWas() throws Exception
	{
		Path file = Files.write(directory.resolve("owned"), new byte[] { 4, 5 });

		assertThrows(FileAlreadyExistsException.class, () -> OwnersFile.createNew(file));

		assertArrayEquals(new byte[] { 4, 5 }, Files.readAllBytes(file));
	}

	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void createNew_whereThereArePosixPermissions_givesTheFileToItsOwnerAlone() throws Exception
	{
		Path file = directory.resolve("owned");

		write(file);

		assertEquals(PosixFilePermissions.fromString("rw-------"),
			Files.getPosixFilePermissions(file));
	}

	@Test
	void createNew_whereThereAreNoPosixPermissions_createsTheFile() throws Exception
	{
		try (FileSystem zip = FileSystems.newFileSystem(directory.resolve("files.zip"),
			Map.of("create", "true")))
		{
			assertFalse(zip.supportedFileAttributeViews().contains("posix"));
			Path file = zip.getPath("/owned");

			write(file);

			assertArrayEquals(CONTENT, Files.readAllBytes(file));
		}
	}

	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void writeNew_writesTheContentIntoANewFile_forItsOwnerAlone() throws Exception
	{
		Path file = directory.resolve("owned");

		OwnersFile.writeNew(file, CONTENT);

		assertArrayEquals(CONTENT, Files.readAllBytes(file));
		assertEquals("rw-------", permissionsOf(file));
		assertEquals(1, entries());
	}

	@Test
	void writeNew_ofANameThatIsTaken_isRefused_andLeavesTheFileAsItWas() throws Exception
	{
		Path file = Files.write(directory.resolve("owned"), new byte[] { 4, 5 });

		FileAlreadyExistsException refused = assertThrows(FileAlreadyExistsException.class,
			() -> OwnersFile.writeNew(file, CONTENT));

		assertEquals(file.toString(), refused.getFile());
		assertArrayEquals(new byte[] { 4, 5 }, Files.readAllBytes(file));
		assertEquals(1, entries());
	}

	/** A link that names no file is a name that is taken too: nothing is written where it points */
	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "creating a link there needs a privilege")
	void writeNew_ofALinkToNoFile_isRefused_andWritesNothing() throws Exception
	{
		Path nowhere = directory.resolve("nowhere");
		Path link = Files.createSymbolicLink(directory.resolve("link"), nowhere);

		assertThrows(FileAlreadyExistsException.class, () -> OwnersFile.writeNew(link, CONTENT));

		assertFalse(Files.exists(nowhere));
		assertTrue(Files.isSymbolicLink(link));
	}

	private static final byte[] BEFORE = { 4, 5 };

	private Path givenFile(final String permissions) throws IOException
	{
		Path file = Files.write(directory.resolve("given"), BEFORE);
		return Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(permissions));
	}

	private static String permissionsOf(final Path file) throws IOException
	{
		return PosixFilePermissions.toString(Files.getPosixFilePermissions(file));
	}

	/** How many entries the directory has, so a new file that stayed behind is noticed */
	private long entries() throws IOException
	{
		try (Stream<Path> files = Files.list(directory))
		{
			return files.count();
		}
	}

	/** The two ways to write a file */
	enum Way
	{
		WRITE, UPDATE;

		void write(final Path file, final byte[] content) throws IOException
		{
			switch (this)
			{
				case WRITE -> OwnersFile.write(file, content);
				case UPDATE -> OwnersFile.update(file, content);
			}
		}
	}

	@ParameterizedTest
	@EnumSource(Way.class)
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void everyWay_whereThereIsNoFile_createsItForItsOwnerAlone(final Way way) throws Exception
	{
		Path file = directory.resolve("new");

		way.write(file, CONTENT);

		assertArrayEquals(CONTENT, Files.readAllBytes(file));
		assertEquals("rw-------", permissionsOf(file));
		assertEquals(1, entries());
	}

	@ParameterizedTest
	@CsvSource({ "WRITE, rw-------", "UPDATE, rw-r-----" })
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void everyWay_ofAFileThatIsThere_decidesItsPermissions(final Way way, final String expected)
		throws Exception
	{
		Path file = givenFile("rw-r-----");

		way.write(file, CONTENT);

		assertArrayEquals(CONTENT, Files.readAllBytes(file));
		assertEquals(expected, permissionsOf(file));
		assertEquals(1, entries());
	}

	@ParameterizedTest
	@EnumSource(Way.class)
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "creating a link there needs a privilege")
	void everyWay_ofALinkToAFile_writesTheFile_andLeavesTheLink(final Way way) throws Exception
	{
		Path file = givenFile("rw-------");
		Path link = Files.createSymbolicLink(directory.resolve("link"), file);

		way.write(link, CONTENT);

		assertTrue(Files.isSymbolicLink(link));
		assertArrayEquals(CONTENT, Files.readAllBytes(file));
		assertEquals(2, entries());
	}

	@ParameterizedTest
	@EnumSource(Way.class)
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "creating a link there needs a privilege")
	void everyWay_ofALinkToNothing_createsTheFileItNames(final Way way) throws Exception
	{
		Path file = directory.resolve("not-there");
		Path link = Files.createSymbolicLink(directory.resolve("link"), file);

		way.write(link, CONTENT);

		assertTrue(Files.isSymbolicLink(link));
		assertArrayEquals(CONTENT, Files.readAllBytes(file));
		assertEquals("rw-------", permissionsOf(file));
	}

	@ParameterizedTest
	@ValueSource(strings = { "r--------", "r--r--r--" })
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void write_ofAReadOnlyFile_isRefused_andLeavesItAsItWas(final String permissions)
		throws Exception
	{
		Path file = givenFile(permissions);

		assertThrows(AccessDeniedException.class, () -> OwnersFile.write(file, CONTENT));

		assertArrayEquals(BEFORE, Files.readAllBytes(file));
		assertEquals(permissions, permissionsOf(file));
		assertEquals(1, entries());
	}

	/** The name of the running program is a file of the kernel, which lets nobody set its mode */
	@Test
	@EnabledOnOs(value = OS.LINUX, disabledReason = "/proc is of Linux")
	void write_ofAFileWhosePermissionsCannotBeSet_isRefused_andLeavesItAsItWas() throws Exception
	{
		Path file = Path.of("/proc/self/comm");
		byte[] before = Files.readAllBytes(file);

		FileSystemException refused = assertThrows(FileSystemException.class,
			() -> OwnersFile.write(file, CONTENT));

		assertEquals(file.toString(), refused.getFile());
		assertTrue(refused.getReason().startsWith("nothing was written"), refused.getReason());
		assertInstanceOf(FileSystemException.class, refused.getCause());
		assertArrayEquals(before, Files.readAllBytes(file));
	}

	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void update_ofAReadOnlyFile_replacesIt_andKeepsItReadOnly() throws Exception
	{
		Path file = givenFile("r--------");

		OwnersFile.update(file, CONTENT);

		assertArrayEquals(CONTENT, Files.readAllBytes(file));
		assertEquals("r--------", permissionsOf(file));
	}

	@ParameterizedTest
	@EnumSource(Way.class)
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "there is no mkfifo")
	void everyWay_ofAPipe_writesIntoIt(final Way way) throws Exception
	{
		Path pipe = directory.resolve("pipe");
		assertEquals(0,
			new ProcessBuilder("mkfifo", pipe.toString()).inheritIO().start().waitFor());
		CompletableFuture<byte[]> read = CompletableFuture.supplyAsync(() -> {
			try
			{
				return Files.readAllBytes(pipe);
			}
			catch (IOException notRead)
			{
				throw new UncheckedIOException(notRead);
			}
		});

		way.write(pipe, CONTENT);

		assertArrayEquals(CONTENT, read.get(1, TimeUnit.MINUTES));
		assertFalse(Files.isRegularFile(pipe));
		assertEquals(1, entries());
	}

	@Test
	void newFileInPlaceOf_inADirectoryThatIsNotThere_namesTheFile()
	{
		Path file = directory.resolve("not-there").resolve("file");

		FileSystemException refused = assertThrows(FileSystemException.class,
			() -> OwnersFile.newFileInPlaceOf(file, CONTENT, false));

		assertEquals(file + ": no new file can be created in its directory (NoSuchFileException)",
			refused.getMessage());
		assertInstanceOf(NoSuchFileException.class, refused.getCause());
	}

	/** A name that leads to the same file, such as a second hard link, leads to the new content */
	@Test
	void write_keepsTheFile_soAnotherNameOfItHasTheNewContent() throws Exception
	{
		Path file = Files.write(directory.resolve("given"), BEFORE);
		Path other = Files.createLink(directory.resolve("other"), file);

		OwnersFile.write(file, CONTENT);

		assertArrayEquals(CONTENT, Files.readAllBytes(other));
	}

	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void write_leavesTheOwnerThePermissionToRunTheFile() throws Exception
	{
		Path file = givenFile("rwxr-xr-x");

		OwnersFile.write(file, CONTENT);

		assertEquals("rwx------", permissionsOf(file));
	}

	@Test
	void update_ofAFileOfTheUser_leavesNothingOut() throws Exception
	{
		Path file = Files.write(directory.resolve("given"), BEFORE);

		assertEquals(List.of(), OwnersFile.update(file, CONTENT));
	}

	/** The owner and the group of a file of the system stand for ones the user may not set */
	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void giveTo_ofAnOwnerAndAGroupTheUserMayNotSet_saysSo_andGivesTheGroupNothing() throws Exception
	{
		Path ofTheSystem = Path.of("/etc/passwd");
		assumeFalse(Files.isWritable(ofTheSystem), "an administrator may set every owner");
		PosixFileAttributes wanted = Files.readAttributes(ofTheSystem, PosixFileAttributes.class);
		Path file = givenFile("rw-------");

		List<String> leftOut = OwnersFile.giveTo(file, wanted);

		assertEquals(2, leftOut.size(), leftOut.toString());
		assertTrue(leftOut.get(0).contains(wanted.group().getName()), leftOut.get(0));
		assertTrue(leftOut.get(1).contains(wanted.owner().getName()), leftOut.get(1));
		assertEquals("rw----r--", permissionsOf(file));
	}

	@Test
	void update_inAZipFileWithPosixPermissions_keepsThem() throws Exception
	{
		try (FileSystem zip = FileSystems.newFileSystem(directory.resolve("files.zip"),
			Map.of("create", "true", "enablePosixFileAttributes", "true")))
		{
			Path file = Files.write(zip.getPath("/given"), BEFORE);
			Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r-----"));

			OwnersFile.update(file, CONTENT);

			assertArrayEquals(CONTENT, Files.readAllBytes(file));
			assertEquals("rw-r-----", permissionsOf(file));
		}
	}

	@Test
	@EnabledOnOs(value = OS.LINUX, disabledReason = "a directory cannot be opened there")
	void giveTo_ofALink_leavesTheFileItNames() throws Exception
	{
		Path file = givenFile("rw-------");
		Path link = Files.createSymbolicLink(directory.resolve("link"), file);
		Path open = Files.createFile(directory.resolve("open"),
			PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-r-----")));

		assertThrows(IOException.class,
			() -> OwnersFile.giveTo(link, Files.readAttributes(open, PosixFileAttributes.class)));

		assertEquals("rw-------", permissionsOf(file));
	}

	@ParameterizedTest
	@EnumSource(Way.class)
	void everyWay_ofADirectory_isRefused(final Way way) throws Exception
	{
		Path there = Files.createDirectory(directory.resolve("there"));

		assertThrows(IOException.class, () -> way.write(there, CONTENT));

		assertTrue(Files.isDirectory(there));
		assertEquals(1, entries());
	}

	@ParameterizedTest
	@EnumSource(Way.class)
	void everyWay_whereThereAreNoPosixPermissions_writesTheFile(final Way way) throws Exception
	{
		try (FileSystem zip = FileSystems.newFileSystem(directory.resolve("files.zip"),
			Map.of("create", "true")))
		{
			Path file = Files.write(zip.getPath("/given"), BEFORE);

			way.write(file, CONTENT);

			assertArrayEquals(CONTENT, Files.readAllBytes(file));
		}
	}
}
