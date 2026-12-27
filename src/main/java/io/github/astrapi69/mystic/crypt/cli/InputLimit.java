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

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.util.Arrays;

import io.github.astrapi69.mystic.crypt.secret.SecretBuffers;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * How much input a command that holds its whole input in memory takes, and the refusal of more
 * before it is read.
 * <p>
 * The library calls behind {@code encrypt}, {@code decrypt}, {@code sign}, {@code verify-signature}
 * and {@code convert} take one array; {@code sign} and {@code verify-signature} read the input in
 * blocks, without this limit, for RSA, EC and DSA (#384). An input the heap cannot hold ended in an
 * {@code OutOfMemoryError} that no handler of the command line answers, with a stack trace and exit
 * code 1. Now it is refused with a line that names its size and the limit, which the commands
 * answer with exit code 2. The limit is the smaller of the largest array the JDK allocates and a
 * share of the JVM's maximum heap; the share leaves room for what a command builds from its input,
 * such as the encrypted bytes, their base64 or a signature engine's own copy of the message.
 * {@code share split} has a fixed limit of its own, the most Shamir's secret sharing splits.
 */
final class InputLimit
{

	/**
	 * The largest array the JDK allocates on every JVM, the {@code SOFT_MAX_ARRAY_LENGTH} of
	 * {@code jdk.internal.util.ArraysSupport}
	 */
	static final long LARGEST_ARRAY = Integer.MAX_VALUE - 8;

	/** The input takes at most this share of the maximum heap: an eighth */
	static final int HEAP_SHARE = 8;

	/** The bytes a first line has room for before its buffer grows, doubling each time */
	static final int FIRST_ROOM = 64;

	/** What the help of a command that holds its input in memory says about it */
	static final String HELP = "The input is held in memory: at most an eighth of the JVM's "
		+ "maximum heap, which -Xmx raises, and never more than 2 GiB. A larger input is refused "
		+ "with exit code 2 before it is read.";

	/**
	 * What the help of {@code sign} and {@code verify-signature} says: RSA, EC (ECDSA) and DSA read
	 * the input in blocks and have no input limit, the others hold it in memory
	 */
	static final String HELP_SIGNATURE = "With RSA, EC (ECDSA) and DSA the input is read in "
		+ "blocks and has no size limit. With Ed25519, ML-DSA and SLH-DSA the algorithm needs "
		+ "the whole input at once: at most an eighth of the JVM's maximum heap, which -Xmx "
		+ "raises, and never more than 2 GiB; a larger input is refused with exit code 2 before "
		+ "it is read.";

	private static final long MIB = 1 << 20;

	private final long bytes;

	private final String reason;

	/**
	 * A limit of the given number of bytes that this JVM's heap sets
	 *
	 * @param bytes
	 *            the most bytes an input may have, at most {@link #LARGEST_ARRAY}
	 */
	InputLimit(final long bytes)
	{
		this(bytes, "(" + bytes / MIB
			+ " MiB) this command holds in memory on this JVM; -Xmx gives the JVM more heap");
	}

	/**
	 * A limit of the given number of bytes, for the given reason
	 *
	 * @param bytes
	 *            the most bytes an input may have, at most {@link #LARGEST_ARRAY}
	 * @param reason
	 *            why the limit is what it is, the end of the refusal after the number of bytes
	 */
	InputLimit(final long bytes, final String reason)
	{
		if (bytes < 0 || bytes > LARGEST_ARRAY)
		{
			throw new IllegalArgumentException(
				"a limit lies between 0 and " + LARGEST_ARRAY + " bytes, not " + bytes);
		}
		this.bytes = bytes;
		this.reason = reason;
	}

	/**
	 * The limit of this JVM for a command that holds its input and a few times as much
	 *
	 * @return the smaller of the largest array and an eighth of the maximum heap
	 */
	static InputLimit ofThisJvm()
	{
		return new InputLimit(
			Math.min(LARGEST_ARRAY, Runtime.getRuntime().maxMemory() / HEAP_SHARE));
	}

	/**
	 * The most bytes an input may have
	 *
	 * @return the limit in bytes
	 */
	long bytes()
	{
		return bytes;
	}

	/**
	 * Refuses a file larger than the limit, without reading it
	 *
	 * @param file
	 *            the file to check
	 * @throws IOException
	 *             if its size cannot be read
	 * @throws IllegalArgumentException
	 *             if it is larger than the limit, naming its size and the limit
	 */
	void requireFits(final File file) throws IOException
	{
		long size = Files.size(file.toPath());
		if (size > bytes)
		{
			throw new IllegalArgumentException(
				refusal(CliSupport.printable(file.getPath()) + " has " + size + " bytes"));
		}
	}

	/**
	 * Reads a file whole, or standard input when the file is the conventional {@code -}
	 *
	 * @param in
	 *            the file, or {@code -} for standard input
	 * @return the bytes read
	 * @throws IOException
	 *             if reading fails
	 * @throws IllegalArgumentException
	 *             if the input is larger than the limit
	 */
	byte[] readAll(final File in) throws IOException
	{
		if (CliSupport.isStandardInput(in))
		{
			return readAll(System.in, "standard input");
		}
		requireFits(in);
		return Files.readAllBytes(in.toPath());
	}

	/**
	 * Reads a stream whole, at most one byte more than the limit, so a larger one is known to be
	 * larger without being held
	 *
	 * @param in
	 *            the stream
	 * @param what
	 *            what the stream is, for the refusal
	 * @return the bytes read
	 * @throws IOException
	 *             if reading fails
	 * @throws IllegalArgumentException
	 *             if the stream holds more than the limit
	 */
	byte[] readAll(final InputStream in, final String what) throws IOException
	{
		byte[] read = in.readNBytes(Math.toIntExact(bytes + 1));
		if (read.length > bytes)
		{
			throw new IllegalArgumentException(
				refusal(what + " holds more than " + bytes + " bytes"));
		}
		return read;
	}

	/**
	 * Reads the first line of a stream, at most to the limit, and nothing after its line end. A
	 * line ends at a line feed or a carriage return, as {@link java.io.BufferedReader#readLine()}
	 * ends it, and is decoded as UTF-8. The line is a secret: it is never a {@link String}, and
	 * every buffer it was read into is overwritten, the outgrown ones too
	 *
	 * @param in
	 *            the stream
	 * @param what
	 *            what the stream is, for the refusal
	 * @return the line without its line end, to be overwritten by the caller, null when the stream
	 *         holds nothing
	 * @throws IOException
	 *             if reading fails
	 * @throws IllegalArgumentException
	 *             if the first line holds more than the limit
	 */
	char[] firstLine(final InputStream in, final String what) throws IOException
	{
		int next = in.read();
		if (next == -1)
		{
			return null;
		}
		try (SecretCopies copies = SecretCopies.open())
		{
			byte[] line = copies.hold(new byte[FIRST_ROOM]);
			int length = 0;
			while (next != -1 && next != '\n' && next != '\r')
			{
				if (length == bytes)
				{
					throw new IllegalArgumentException(refusal(
						"the first line of " + what + " holds more than " + bytes + " bytes"));
				}
				if (length == line.length)
				{
					line = copies.hold(Arrays.copyOf(line, grown(length)));
				}
				line[length++] = (byte)next;
				next = in.read();
			}
			return SecretBuffers.fromUtf8(copies.hold(Arrays.copyOf(line, length)));
		}
	}

	/**
	 * The length of the buffer that takes over from a full one
	 *
	 * @param length
	 *            the length of the full buffer
	 * @return twice as much, at most the largest array
	 */
	static int grown(final int length)
	{
		return (int)Math.min(LARGEST_ARRAY, 2L * length);
	}

	private String refusal(final String measured)
	{
		return measured + ", more than the " + bytes + " bytes " + reason;
	}
}
