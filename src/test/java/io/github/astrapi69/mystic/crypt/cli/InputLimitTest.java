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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.stream.Stream;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The limit of the commands that hold their whole input in memory, measured with limits small
 * enough to reach (#378); what the commands make of it in a small heap is in
 * {@link InputLargerThanTheHeapTest}
 */
class InputLimitTest extends AbstractCliTest
{

	private static final int LIMIT = 16;

	@ParameterizedTest(name = "{0} bytes of a limit of 16 are read")
	@ValueSource(ints = { 0, 1, 15, 16 })
	@DisplayName("a stream up to the limit is read whole")
	void readAll_aStreamUpToTheLimit_isReadWhole(int size) throws Exception
	{
		byte[] content = new byte[size];

		assertArrayEquals(content,
			new InputLimit(LIMIT).readAll(new ByteArrayInputStream(content), "the stream"));
	}

	@ParameterizedTest(name = "a limit of {0} refuses {1} bytes")
	@CsvSource({ "0, 1", "16, 17", "16, 1000" })
	@DisplayName("a stream over the limit is refused, naming the limit")
	void readAll_aStreamOverTheLimit_isRefused(int limit, int size)
	{
		InputLimit inputLimit = new InputLimit(limit);
		InputStream stream = new ByteArrayInputStream(new byte[size]);

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> inputLimit.readAll(stream, "the stream"));

		assertTrue(
			refused.getMessage().startsWith("the stream holds more than " + limit
				+ " bytes, more than the " + limit + " bytes (0 MiB) this command holds in memory"),
			refused.getMessage());
	}

	@Test
	@DisplayName("a file at the limit is read whole, one byte more is refused with its size")
	void readAll_aFileAtTheLimitIsRead_oneByteMoreIsRefused(@TempDir File tempDir) throws Exception
	{
		File atTheLimit = new File(tempDir, "at-the-limit.bin");
		Files.write(atTheLimit.toPath(), new byte[LIMIT]);
		File overTheLimit = new File(tempDir, "over-the-limit.bin");
		Files.write(overTheLimit.toPath(), new byte[LIMIT + 1]);
		InputLimit inputLimit = new InputLimit(LIMIT);

		assertEquals(LIMIT, inputLimit.readAll(atTheLimit).length);
		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> inputLimit.readAll(overTheLimit));
		assertTrue(refused.getMessage().startsWith(overTheLimit.getPath() + " has " + (LIMIT + 1)
			+ " bytes, more than the " + LIMIT + " bytes"), refused.getMessage());
	}

	@Test
	@DisplayName("the conventional - reads standard input, within the limit")
	void readAll_dash_readsStandardInputWithinTheLimit() throws Exception
	{
		InputStream originalIn = System.in;
		try
		{
			System.setIn(new ByteArrayInputStream(new byte[LIMIT]));
			assertEquals(LIMIT, new InputLimit(LIMIT).readAll(new File("-")).length);
			System.setIn(new ByteArrayInputStream(new byte[LIMIT + 1]));
			IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
				() -> new InputLimit(LIMIT).readAll(new File("-")));
			assertTrue(refused.getMessage().startsWith("standard input holds more than"),
				refused.getMessage());
		}
		finally
		{
			System.setIn(originalIn);
		}
	}

	@Test
	@DisplayName("the limit of this JVM is the smaller of the largest array and its share of the heap")
	void ofThisJvm_isTheSmallerOfTheLargestArrayAndTheShareOfTheHeap()
	{
		long maxMemory = Runtime.getRuntime().maxMemory();

		assertEquals(Math.min(InputLimit.LARGEST_ARRAY, maxMemory / InputLimit.HEAP_SHARE),
			InputLimit.ofThisJvm().bytes());
	}

	@ParameterizedTest(name = "{0}")
	@ValueSource(longs = { -1, Integer.MAX_VALUE - 7 })
	@DisplayName("a limit below zero or above the largest array is refused")
	void aLimitOutsideZeroAndTheLargestArray_isRefused(long bytes)
	{
		assertThrows(IllegalArgumentException.class, () -> new InputLimit(bytes));
	}

	@Test
	@DisplayName("the largest array is a limit")
	void theLargestArray_isALimit()
	{
		assertEquals(InputLimit.LARGEST_ARRAY, new InputLimit(InputLimit.LARGEST_ARRAY).bytes());
	}

	/**
	 * Every command refuses a file over the largest array before it reads a byte: the file is
	 * sparse, three GiB long and takes no room on the disk, and the command runs in this JVM, where
	 * the limit is at most the largest array whatever the heap
	 */
	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = { "encrypt -i LARGE -o OUT --passphrase-file PASSPHRASE",
			"decrypt -i LARGE -o OUT --passphrase-file PASSPHRASE",
			"sign --algorithm ed25519 --key NO_KEY --in LARGE --signature OUT",
			"verify-signature --algorithm ed25519 --key NO_KEY --in LARGE --signature SMALL",
			"verify-signature --algorithm ed25519 --key NO_KEY --in SMALL --signature LARGE",
			"share split --file LARGE -t 2 -n 3 -o OUT", "share combine --file LARGE -o OUT",
			"keyx send --recipient LARGE -o OUT", "convert -i LARGE --describe" })
	@DisplayName("a file over the largest array is refused before it is read")
	void aFileOverTheLargestArray_isRefusedBeforeItIsRead(String commandLine, @TempDir File tempDir)
		throws Exception
	{
		long size = 3L << 30;
		File large = sparseFile(tempDir, "large.bin", size);
		File out = new File(tempDir, "out.bin");

		int exitCode = run(arguments(commandLine, tempDir, large, out));

		assertEquals(2, exitCode, err);
		assertTrue(err.contains(large.getPath() + " has " + size + " bytes, more than the "), err);
		assertFalse(out.exists(), "nothing is written");
	}

	@Test
	@DisplayName("a limit with a reason of its own names that reason, not the heap")
	void aLimitWithAReason_namesIt()
	{
		InputLimit inputLimit = new InputLimit(LIMIT, "the format holds");
		InputStream stream = new ByteArrayInputStream(new byte[LIMIT + 1]);

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> inputLimit.readAll(stream, "the stream"));

		assertEquals("the stream holds more than 16 bytes, more than the 16 bytes the format holds",
			refused.getMessage());
	}

	private static String[] arguments(String commandLine, File tempDir, File large, File out)
		throws Exception
	{
		File small = new File(tempDir, "small.bin");
		Files.writeString(small.toPath(), "small");
		File passphrase = new File(tempDir, "passphrase.txt");
		Files.writeString(passphrase.toPath(), java.util.UUID.randomUUID() + "\n");
		return commandLine.replace("LARGE", large.getPath()).replace("SMALL", small.getPath())
			.replace("OUT", out.getPath()).replace("PASSPHRASE", passphrase.getPath())
			.replace("NO_KEY", new File(tempDir, "no-key.pem").getPath()).split(" ");
	}

	private static File sparseFile(File tempDir, String name, long size) throws Exception
	{
		File file = new File(tempDir, name);
		try (java.io.RandomAccessFile access = new java.io.RandomAccessFile(file, "rw"))
		{
			access.setLength(size);
		}
		return file;
	}

	static Stream<Arguments> firstLines()
	{
		return Stream.of(Arguments.of("a line feed ends it", "secret\nrest", "secret"),
			Arguments.of("a carriage return and a line feed end it", "secret\r\nrest", "secret"),
			Arguments.of("a carriage return ends it", "secret\rrest", "secret"),
			Arguments.of("the end of the stream ends it", "secret", "secret"),
			Arguments.of("an empty first line", "\nrest", ""),
			Arguments.of("decoded as UTF-8", "pässwort\n", "pässwort"),
			Arguments.of("a line at the limit", "0123456789abcdef\n", "0123456789abcdef"),
			Arguments.of("a short line before more than the limit", "short\n0123456789abcdef0123",
				"short"));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("firstLines")
	@DisplayName("the first line is read without its line end, up to the limit")
	void firstLine_isReadWithoutItsLineEnd(String name, String content, String expected)
		throws Exception
	{
		InputStream stream = new ByteArrayInputStream(content.getBytes(StandardCharsets.UTF_8));

		assertArrayEquals(expected.toCharArray(),
			new InputLimit(LIMIT).firstLine(stream, "the stream"));
	}

	@Test
	@DisplayName("an empty stream has no first line")
	void firstLine_ofAnEmptyStream_isNull() throws Exception
	{
		assertNull(
			new InputLimit(LIMIT).firstLine(new ByteArrayInputStream(new byte[0]), "the stream"));
	}

	@ParameterizedTest(name = "a buffer of {0} bytes grows to {1}")
	@CsvSource({ "64, 128", "1073741819, 2147483638", "1073741820, 2147483639",
			"1610612736, 2147483639" })
	@DisplayName("the buffer of the first line doubles, up to the largest array")
	void grown_doublesUpToTheLargestArray(int length, int grown)
	{
		assertEquals(grown, InputLimit.grown(length));
	}

	@Test
	@DisplayName("nothing after the first line end is read")
	void firstLine_readsNothingAfterTheLineEnd() throws Exception
	{
		InputStream stream = new ByteArrayInputStream(
			"line\nthe rest".getBytes(StandardCharsets.UTF_8));

		new InputLimit(LIMIT).firstLine(stream, "the stream");

		assertEquals("the rest", new String(stream.readAllBytes(), StandardCharsets.UTF_8));
	}

	@ParameterizedTest(name = "a limit of {0} refuses a first line of {1} bytes")
	@CsvSource({ "0, 1", "16, 17", "16, 1000" })
	@DisplayName("a first line over the limit is refused, naming the limit")
	void firstLine_overTheLimit_isRefused(int limit, int size)
	{
		InputLimit inputLimit = new InputLimit(limit);
		InputStream stream = new ByteArrayInputStream(
			"x".repeat(size).getBytes(StandardCharsets.UTF_8));

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> inputLimit.firstLine(stream, "the stream"));

		assertTrue(
			refused.getMessage().startsWith("the first line of the stream holds more than " + limit
				+ " bytes, more than the " + limit + " bytes (0 MiB) this command holds in memory"),
			refused.getMessage());
	}

	@ParameterizedTest(name = "{0}")
	@CsvSource({ "encrypt", "decrypt", "convert", "obfuscate", "disentangle", "keyx send",
			"keyx receive", "share combine" })
	@DisplayName("the help of every command that holds its input in memory states the limit")
	void theHelp_statesTheLimit(String command)
	{
		assertEquals(0, run((command + " --help").split(" ")));

		assertTrue(out.replaceAll("\\s+", " ").contains(InputLimit.HELP), out);
	}

	@ParameterizedTest(name = "{0}")
	@CsvSource({ "sign", "verify-signature" })
	@DisplayName("the help of sign and verify-signature names the algorithms without a limit")
	void theHelpOfTheSignatureCommands_namesTheAlgorithmsWithoutALimit(String command)
	{
		assertEquals(0, run((command + " --help").split(" ")));

		assertTrue(out.replaceAll("\\s+", " ").contains(InputLimit.HELP_SIGNATURE), out);
		assertTrue(InputLimit.HELP_SIGNATURE.startsWith("With RSA, EC (ECDSA) and DSA"));
	}

	@Test
	@DisplayName("the help of share split states its limit, the most the library splits")
	void theHelpOfShareSplit_statesItsLimit()
	{
		assertEquals(0, run("share", "split", "--help"));

		assertTrue(out.replaceAll("\\s+", " ").contains(ShareCommand.SPLIT_HELP), out);
	}
}
