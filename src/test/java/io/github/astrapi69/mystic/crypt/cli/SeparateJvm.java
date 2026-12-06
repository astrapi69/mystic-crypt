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

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Runs the command line in a JVM of its own with a heap of a given size, for the tests that need to
 * know what a command does with an input its heap cannot hold
 */
final class SeparateJvm
{

	/** One mebibyte, the unit the large files are written in */
	static final int MIB = 1 << 20;

	private SeparateJvm()
	{
	}

	/** What a run of the command line in a JVM of its own answered */
	record Answer(int exitCode, String out, String err) {
	}

	/**
	 * Writes a file of the given number of mebibytes, each filled with its own byte, and feeds
	 * every block to the given consumer as well
	 *
	 * @param file
	 *            the file to write
	 * @param mebibytes
	 *            how many mebibytes the file gets
	 * @param update
	 *            takes each block, for a digest of the whole file
	 * @throws IOException
	 *             if the file cannot be written
	 */
	static void writeFile(File file, int mebibytes, Consumer<byte[]> update) throws IOException
	{
		byte[] block = new byte[MIB];
		try (OutputStream stream = Files.newOutputStream(file.toPath()))
		{
			for (int index = 0; index < mebibytes; index++)
			{
				Arrays.fill(block, (byte)index);
				stream.write(block);
				update.accept(block);
			}
		}
	}

	/**
	 * Runs the command line with the given text on standard input
	 *
	 * @param tempDir
	 *            where the streams of the run go
	 * @param heapMebibytes
	 *            the maximum heap of the JVM, in MiB
	 * @param stdin
	 *            what the run reads from standard input
	 * @param args
	 *            the arguments of the command line
	 * @return what the run answered
	 * @throws Exception
	 *             if the run cannot be started or does not end within two minutes
	 */
	static Answer run(File tempDir, int heapMebibytes, String stdin, String... args)
		throws Exception
	{
		File input = new File(tempDir, "stdin.txt");
		Files.writeString(input.toPath(), stdin, StandardCharsets.UTF_8);
		return run(tempDir, heapMebibytes, input, args);
	}

	/**
	 * Runs the command line with the given file on standard input, so that a large input needs no
	 * writer thread and a run that stops reading early breaks no pipe
	 *
	 * @param tempDir
	 *            where the streams of the run go
	 * @param heapMebibytes
	 *            the maximum heap of the JVM, in MiB
	 * @param stdin
	 *            the file the run reads as its standard input
	 * @param args
	 *            the arguments of the command line
	 * @return what the run answered
	 * @throws Exception
	 *             if the run cannot be started or does not end within two minutes
	 */
	static Answer run(File tempDir, int heapMebibytes, File stdin, String... args) throws Exception
	{
		List<String> command = new ArrayList<>(
			List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
				"-Xmx" + heapMebibytes + "m", "-cp", System.getProperty("java.class.path"),
				MysticCryptCli.class.getName()));
		command.addAll(List.of(args));
		File outFile = new File(tempDir, "jvm-stdout.txt");
		File errFile = new File(tempDir, "jvm-stderr.txt");
		Process process = new ProcessBuilder(command).redirectInput(stdin).redirectOutput(outFile)
			.redirectError(errFile).start();
		assertTrue(process.waitFor(2, TimeUnit.MINUTES), "the run must end within two minutes");
		return new Answer(process.exitValue(), Files.readString(outFile.toPath()),
			Files.readString(errFile.toPath()));
	}
}
