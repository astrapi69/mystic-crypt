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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@link OwnersFile} given a name that is a symbolic link: the link is never followed, whether it
 * names a file or nothing
 */
@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a symbolic link there needs a privilege")
class OwnersFileLinkTest
{

	@TempDir
	Path directory;

	@Test
	void createNew_ofANameThatIsALinkToAFile_isRefused_andLeavesTheFileAsItWas() throws Exception
	{
		Path named = Files.write(directory.resolve("named"), new byte[] { 4, 5 });
		Path link = Files.createSymbolicLink(directory.resolve("link"), named);

		assertThrows(FileAlreadyExistsException.class, () -> OwnersFile.createNew(link));

		assertTrue(Files.isSymbolicLink(link));
		assertArrayEquals(new byte[] { 4, 5 }, Files.readAllBytes(named));
	}

	@Test
	void createNew_ofANameThatIsALinkToNothing_isRefused_andCreatesNothing() throws Exception
	{
		Path named = directory.resolve("named");
		Path link = Files.createSymbolicLink(directory.resolve("link"), named);

		assertThrows(FileAlreadyExistsException.class, () -> OwnersFile.createNew(link));

		assertTrue(Files.isSymbolicLink(link));
		assertFalse(Files.exists(named, LinkOption.NOFOLLOW_LINKS));
	}
}
