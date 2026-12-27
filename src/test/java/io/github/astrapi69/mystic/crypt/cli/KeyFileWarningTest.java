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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * {@link KeyFileWarning} for what is no file somebody chose the permissions of;
 * {@link KeyFilesOthersCanReadCommandTest} runs the commands on key files
 */
class KeyFileWarningTest
{

	@TempDir
	Path directory;

	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a file there has no POSIX mode")
	void aFileOthersCanRead_hasAWarning_alsoThroughALink() throws Exception
	{
		Path file = Files.createFile(directory.resolve("own.key"));
		Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
		Path link = Files.createSymbolicLink(directory.resolve("link.key"), file);

		assertEquals(
			Optional.of("warning: other accounts can read '" + link
				+ "' (rw-r--r--); to keep it to yourself run: chmod 600 '" + link + "'"),
			KeyFileWarning.of(link));
	}

	@Test
	void aFileThatIsNotThere_hasNoWarning()
	{
		assertEquals(Optional.empty(), KeyFileWarning.of(directory.resolve("no-such.key")));
	}

	@Test
	void aDirectory_hasNoWarning()
	{
		assertEquals(Optional.empty(), KeyFileWarning.of(directory.getParent()));
	}

	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "there is no mkfifo")
	void aPipe_hasNoWarning() throws Exception
	{
		Path pipe = directory.resolve("pipe");
		assertEquals(0, new ProcessBuilder("mkfifo", "-m", "644", pipe.toString()).inheritIO()
			.start().waitFor());

		assertEquals(Optional.empty(), KeyFileWarning.of(pipe));
	}

	@Test
	void aFileOnAFileSystemWithoutPosixPermissions_hasNoWarning() throws Exception
	{
		try (FileSystem zip = FileSystems.newFileSystem(directory.resolve("files.zip"),
			Map.of("create", "true")))
		{
			Path file = Files.createFile(zip.getPath("/own.key"));

			assertEquals(Optional.empty(), KeyFileWarning.of(file));
		}
	}

	/** A regular file others can read, so only its name keeps it from a warning */
	@ParameterizedTest
	@ValueSource(strings = { "/proc/self/status", "/proc/version" })
	@EnabledOnOs(value = OS.LINUX, disabledReason = "/proc is of Linux")
	void aNameTheKernelMadeUp_hasNoWarning(final String name) throws Exception
	{
		Path file = Path.of(name);
		assertTrue(
			PosixFilePermissions.toString(Files.getPosixFilePermissions(file)).endsWith("r--"));

		assertEquals(Optional.empty(), KeyFileWarning.of(file));
	}
}
