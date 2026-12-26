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
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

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
}
