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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@link DecryptedFiles#replace}: the content goes into a new file that is moved onto the decrypted
 * one
 */
class DecryptedFilesReplaceTest
{

	private static final byte[] CONTENT = { 7, 8, 9, 10 };

	private static final byte[] BEFORE = { 1, 2, 3 };

	@TempDir
	Path directory;

	/** The files of the directory that a replacement writes into before it moves them */
	private List<Path> partialFiles() throws IOException
	{
		try (Stream<Path> files = Files.list(directory))
		{
			return files.filter(file -> file.getFileName().toString().endsWith(".partial"))
				.toList();
		}
	}

	@Test
	void replace_ofAFileThatIsThere_writesTheContent_andLeavesNoNewFileBehind() throws Exception
	{
		Path decrypted = Files.write(directory.resolve("plain.decrypted"), BEFORE);

		DecryptedFiles.replace(decrypted.toFile(), CONTENT);

		assertArrayEquals(CONTENT, Files.readAllBytes(decrypted));
		assertEquals(List.of(), partialFiles());
	}

	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void replace_ofAReadOnlyFile_isRefused_andLeavesItAsItWas() throws Exception
	{
		Path decrypted = Files.write(directory.resolve("plain.decrypted"), BEFORE);
		Files.setPosixFilePermissions(decrypted, PosixFilePermissions.fromString("r--------"));

		assertThrows(AccessDeniedException.class,
			() -> DecryptedFiles.replace(decrypted.toFile(), CONTENT));

		assertArrayEquals(BEFORE, Files.readAllBytes(decrypted));
		assertEquals(List.of(), partialFiles());
	}

	@Test
	@Timeout(value = 1, unit = TimeUnit.MINUTES, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "there is no mkfifo")
	void replace_ofAPipe_isRefused_andLeavesThePipe() throws Exception
	{
		Path pipe = directory.resolve("plain.decrypted");
		assertEquals(0,
			new ProcessBuilder("mkfifo", pipe.toString()).inheritIO().start().waitFor());

		assertThrows(FileSystemException.class,
			() -> DecryptedFiles.replace(pipe.toFile(), CONTENT));

		assertTrue(Files.readAttributes(pipe, BasicFileAttributes.class).isOther());
		assertEquals(List.of(), partialFiles());
	}

	/**
	 * A decrypted file that cannot be replaced, here a directory, stays as it is: the exception of
	 * the move is reported, and the new file is deleted
	 */
	@Test
	void replace_ofAFileThatCannotBeReplaced_reportsItsException_andLeavesNoNewFileBehind()
		throws Exception
	{
		File directoryAsTarget = Files.createDirectory(directory.resolve("plain.decrypted"))
			.toFile();

		assertThrows(FileSystemException.class,
			() -> DecryptedFiles.replace(directoryAsTarget, CONTENT));

		assertTrue(directoryAsTarget.isDirectory());
		assertEquals(List.of(), partialFiles());
	}
}
