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
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystem;
import java.nio.file.FileSystemException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * {@link EncryptedFiles} on the default file system, and on a zip file system, which knows no POSIX
 * permissions
 */
class EncryptedFilesTest
{

	private static final byte[] CONTENT = { 1, 2, 3 };

	private static final byte[] BEFORE = { 4, 5 };

	@TempDir
	Path directory;

	private static void write(final Path encrypted) throws IOException
	{
		EncryptedFiles.write(encrypted.toFile(), encryptedOut -> encryptedOut.write(CONTENT));
	}

	private Path givenFile(final String permissions) throws IOException
	{
		Path file = Files.write(directory.resolve("given.enc"), BEFORE);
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

	/** An encrypted file is an ordinary one, so it has the permissions of any other new file */
	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void write_whereThereIsNoFile_createsOneWithThePermissionsOfANewFile() throws Exception
	{
		Path encrypted = directory.resolve("new.enc");

		write(encrypted);

		assertArrayEquals(CONTENT, Files.readAllBytes(encrypted));
		assertEquals(1, entries());
		assertEquals(permissionsOf(Files.createFile(directory.resolve("ordinary"))),
			permissionsOf(encrypted));
	}

	@ParameterizedTest
	@ValueSource(strings = { "rw-------", "rw-rw-rw-", "rwxr-x---" })
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void write_ofAFileThatIsThere_replacesTheContent_andKeepsThePermissions(
		final String permissions) throws Exception
	{
		Path encrypted = givenFile(permissions);

		write(encrypted);

		assertArrayEquals(CONTENT, Files.readAllBytes(encrypted));
		assertEquals(permissions, permissionsOf(encrypted));
		assertEquals(1, entries());
	}

	/** While it is written, the file that takes the place of another one is for its owner alone */
	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void write_ofAFileThatIsThere_leavesItAsItWas_untilTheContentIsWritten() throws Exception
	{
		Path encrypted = givenFile("rw-------");

		EncryptedFiles.write(encrypted.toFile(), encryptedOut -> {
			encryptedOut.write(CONTENT);
			assertArrayEquals(BEFORE, Files.readAllBytes(encrypted));
			try (Stream<Path> files = Files.list(directory))
			{
				Path partial = files.filter(file -> !file.equals(encrypted)).findFirst()
					.orElseThrow();
				assertEquals("rw-------", permissionsOf(partial));
			}
		});

		assertArrayEquals(CONTENT, Files.readAllBytes(encrypted));
	}

	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void write_ofAReadOnlyFile_isRefused_andLeavesItAsItWas() throws Exception
	{
		Path encrypted = givenFile("r--------");

		assertThrows(AccessDeniedException.class, () -> write(encrypted));

		assertArrayEquals(BEFORE, Files.readAllBytes(encrypted));
		assertEquals("r--------", permissionsOf(encrypted));
		assertEquals(1, entries());
	}

	/** What ends the writing of a content: a checked exception, an unchecked one and an error */
	static Stream<Arguments> failures()
	{
		return Stream.of(Arguments.argumentSet("a checked exception", new IOException("checked")),
			Arguments.argumentSet("an unchecked exception", new IllegalStateException("unchecked")),
			Arguments.argumentSet("an error", new AssertionError("error")));
	}

	private static void failWith(final Throwable failure) throws IOException
	{
		switch (failure)
		{
			case IOException checked -> throw checked;
			case RuntimeException unchecked -> throw unchecked;
			default -> throw (Error)failure;
		}
	}

	@ParameterizedTest
	@MethodSource("failures")
	void write_ofAContentThatFails_leavesTheFileThatWasThere(final Throwable failure)
		throws Exception
	{
		Path encrypted = Files.write(directory.resolve("given.enc"), BEFORE);

		Throwable thrown = assertThrows(Throwable.class,
			() -> EncryptedFiles.write(encrypted.toFile(), encryptedOut -> {
				encryptedOut.write(CONTENT);
				failWith(failure);
			}));

		assertSame(failure, thrown);
		assertArrayEquals(BEFORE, Files.readAllBytes(encrypted));
		assertEquals(1, entries());
	}

	@Test
	void write_ofAContentThatFails_whereThereWasNoFile_leavesNone() throws Exception
	{
		assertThrows(IOException.class,
			() -> EncryptedFiles.write(directory.resolve("new.enc").toFile(), encryptedOut -> {
				encryptedOut.write(CONTENT);
				throw new IOException("checked");
			}));

		assertEquals(0, entries());
	}

	@Test
	void write_ofADirectory_isRefused_andLeavesItAsItWas() throws Exception
	{
		Path there = Files.createDirectory(directory.resolve("there"));

		assertThrows(FileSystemException.class, () -> write(there));

		assertTrue(Files.isDirectory(there));
		assertEquals(1, entries());
	}

	@Test
	void write_inADirectoryThatIsNotThere_namesTheFile()
	{
		Path encrypted = directory.resolve("not-there").resolve("new.enc");

		FileSystemException refused = assertThrows(FileSystemException.class,
			() -> write(encrypted));

		assertEquals(encrypted.toString(), refused.getFile());
		assertInstanceOf(NoSuchFileException.class, refused.getCause());
	}

	/** A name without a directory is a file of the working directory, here it is there already */
	@Test
	void write_ofANameWithoutADirectory_replacesTheFileInTheWorkingDirectory() throws Exception
	{
		Path encrypted = Files.createTempFile(Path.of(""), "encrypted-files-test", ".enc")
			.getFileName();
		try
		{
			write(encrypted);

			assertArrayEquals(CONTENT, Files.readAllBytes(encrypted));
		}
		finally
		{
			Files.delete(encrypted);
		}
	}

	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "there is no mkfifo")
	void write_ofAPipe_writesIntoIt() throws Exception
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

		write(pipe);

		assertArrayEquals(CONTENT, read.get(1, TimeUnit.MINUTES));
		assertFalse(Files.isRegularFile(pipe));
		assertEquals(1, entries());
	}

	@Test
	void write_whereThereAreNoPosixPermissions_replacesTheFile() throws Exception
	{
		try (FileSystem zip = FileSystems.newFileSystem(directory.resolve("files.zip"),
			Map.of("create", "true")))
		{
			Path encrypted = Files.write(zip.getPath("/given.enc"), BEFORE);

			EncryptedFiles.write(encrypted, encryptedOut -> encryptedOut.write(CONTENT));

			assertArrayEquals(CONTENT, Files.readAllBytes(encrypted));
		}
	}
}
