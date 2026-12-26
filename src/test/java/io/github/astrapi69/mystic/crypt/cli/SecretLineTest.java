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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * The line a secret is read from is never a {@link String}: every buffer it went through is
 * overwritten once the characters are handed over, so the caller's array is the only copy the
 * command line makes
 */
class SecretLineTest
{

	/** Two bytes in UTF-8, so a buffer of characters and one of bytes differ in length */
	private static final String LETTER = "\u00e4";

	private InputStream originalIn;

	private final List<Object> overwritten = new ArrayList<>();

	@BeforeEach
	void rememberStandardInput()
	{
		originalIn = System.in;
	}

	@AfterEach
	void restoreStandardInput()
	{
		System.setIn(originalIn);
	}

	@ParameterizedTest(name = "{0} characters")
	@ValueSource(ints = { 1, 31, 32, 33, 64, 1000 })
	@DisplayName("a passphrase from standard input leaves no buffer behind")
	void standardInput_leavesNoBufferBehind(final int characters)
	{
		String line = LETTER.repeat(characters);
		System.setIn(new ByteArrayInputStream((line + "\nrest").getBytes(StandardCharsets.UTF_8)));

		char[] read;
		try (SecretCopies.Watch watching = SecretCopies.watch(overwritten::add))
		{
			read = SecretInput.PASSPHRASE.resolve(null, true);
		}

		assertArrayEquals(line.toCharArray(), read);
		assertTheLineWasHeldAndOverwritten(line);
	}

	@ParameterizedTest(name = "{0} characters")
	@ValueSource(ints = { 1, 31, 32, 33, 64, 1000 })
	@DisplayName("a passphrase from a file leaves no buffer behind")
	void aFile_leavesNoBufferBehind(final int characters, @TempDir final Path directory)
		throws IOException
	{
		String line = LETTER.repeat(characters);
		Path file = Files.writeString(directory.resolve("passphrase"), line + "\nrest");

		char[] read;
		try (SecretCopies.Watch watching = SecretCopies.watch(overwritten::add))
		{
			read = PassphraseCryptSupport.resolvePassphrase(null, false, file.toFile());
		}

		assertArrayEquals(line.toCharArray(), read);
		assertTheLineWasHeldAndOverwritten(line);
	}

	@Test
	@DisplayName("a line longer than the first buffer: the outgrown buffers are overwritten too")
	void everyOutgrownBuffer_isOverwritten() throws IOException
	{
		int room = InputLimit.FIRST_ROOM;
		String line = "x".repeat(2 * room + 1);
		InputStream in = new ByteArrayInputStream(line.getBytes(StandardCharsets.UTF_8));

		try (SecretCopies.Watch watching = SecretCopies.watch(overwritten::add))
		{
			InputLimit.ofThisJvm().firstLine(in, "the stream");
		}

		assertEquals(List.of(room, 2 * room, 4 * room, line.length()),
			overwritten.stream().filter(byte[].class::isInstance).map(byte[].class::cast)
				.map(array -> array.length).toList());
		assertTheLineWasHeldAndOverwritten(line);
	}

	@ParameterizedTest(name = "a limit of {0} bytes")
	@ValueSource(ints = { 16, 100 })
	@DisplayName("a line over the limit is refused, and what was read of it is overwritten")
	void aLineOverTheLimit_leavesNoBufferBehind(final int limit)
	{
		InputStream tooLong = new ByteArrayInputStream(
			"x".repeat(limit + 1).getBytes(StandardCharsets.UTF_8));
		InputLimit inputLimit = new InputLimit(limit);

		try (SecretCopies.Watch watching = SecretCopies.watch(overwritten::add))
		{
			assertThrows(IllegalArgumentException.class,
				() -> inputLimit.firstLine(tooLong, "the stream"));
		}

		assertTheLineWasHeldAndOverwritten("x".repeat(limit));
	}

	/**
	 * One of the arrays held has room for the whole line, and none of them has a byte left
	 */
	private void assertTheLineWasHeldAndOverwritten(final String line)
	{
		int bytes = line.getBytes(StandardCharsets.UTF_8).length;
		List<byte[]> arrays = overwritten.stream().filter(byte[].class::isInstance)
			.map(byte[].class::cast).toList();

		assertTrue(arrays.stream().anyMatch(array -> array.length >= bytes),
			"no buffer with room for the " + bytes + " bytes of the line was held: "
				+ arrays.stream().map(array -> array.length).toList());
		for (byte[] array : arrays)
		{
			assertArrayEquals(new byte[array.length], array, "a buffer of the line is left");
		}
	}
}
