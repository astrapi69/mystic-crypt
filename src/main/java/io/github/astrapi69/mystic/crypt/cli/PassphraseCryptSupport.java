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

import java.io.BufferedInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Base64;

import io.github.astrapi69.mystic.crypt.pw.PassphraseCryptor;
import io.github.astrapi69.mystic.crypt.pw.PassphraseEnvelope;
import io.github.astrapi69.mystic.crypt.pw.PassphraseFileFormat;
import io.github.astrapi69.mystic.crypt.secret.SecretBuffers;

/**
 * Shared plumbing of the {@code encrypt} and {@code decrypt} commands: both resolve the same kind
 * of input (a file or a piece of text), the same passphrase sources and the same output target, and
 * differ only in the transformation between them.
 */
final class PassphraseCryptSupport
{

	/**
	 * The marker {@code encrypt} writes since #160: the general envelope under this command's own
	 * name. Files in the released layout, {@link PassphraseCryptor#MAGIC}, stay readable and are
	 * never written again - a migration is an action of the user, not a side effect of reading
	 */
	static final byte[] MAGIC = { 'M', 'C', 'F', 'I', 'L', 'E' };

	private PassphraseCryptSupport()
	{
	}

	/**
	 * Seals the given bytes in the general envelope under {@link #MAGIC}, and overwrites the
	 * passphrase afterwards.
	 * <p>
	 * {@link PassphraseEnvelope} reads the array and leaves it alone, where
	 * {@link PassphraseCryptor} used to overwrite it; the overwriting is therefore done here, on
	 * success and on failure alike
	 *
	 * @param passphrase
	 *            the passphrase, zero-filled when this returns
	 * @param plain
	 *            what to seal
	 * @return the sealed bytes
	 * @throws Exception
	 *             if sealing fails
	 */
	static byte[] seal(final char[] passphrase, final byte[] plain) throws Exception
	{
		try
		{
			return PassphraseEnvelope.encrypt(MAGIC, plain, passphrase);
		}
		finally
		{
			SecretBuffers.wipe(passphrase);
		}
	}

	/**
	 * Opens what {@code encrypt} wrote - in the general envelope since #160, or in the released
	 * {@code MCRYPT} layout before it - and what the file encryption window of mystic-crypt-ui
	 * wrote, {@code MCFILE1} (#306), and overwrites the passphrase afterwards. Opening reads,
	 * nothing more: a file is not rewritten by being opened
	 *
	 * @param passphrase
	 *            the passphrase, zero-filled when this returns
	 * @param encrypted
	 *            the sealed bytes, in any of the formats of {@link PassphraseFileFormat}
	 * @return the plaintext
	 * @throws SecurityException
	 *             if the passphrase is wrong or the data was altered
	 * @throws Exception
	 *             if the bytes are in none of the formats, or cannot be opened for another reason
	 */
	static byte[] open(final char[] passphrase, final byte[] encrypted) throws Exception
	{
		try
		{
			return PassphraseFileFormat.open(encrypted, passphrase);
		}
		finally
		{
			SecretBuffers.wipe(passphrase);
		}
	}

	/**
	 * Resolves the passphrase from standard input, from a prompt in a terminal or - deprecated,
	 * with a warning - from the option value (#214)
	 *
	 * @param passphrase
	 *            the value of {@code --passphrase}, or null
	 * @param stdin
	 *            whether to read the passphrase from standard input
	 * @return the passphrase, to be zeroed by the caller
	 * @throws IllegalArgumentException
	 *             if standard input is empty, or nothing was given and there is no terminal
	 */
	static char[] resolvePassphrase(final String passphrase, final boolean stdin)
	{
		return SecretInput.PASSPHRASE.resolve(passphrase, stdin);
	}

	/**
	 * The passphrase from its one source: the given file (first line), standard input, the
	 * deprecated argument, or a terminal prompt. The file is what lets a script pipe the text AND
	 * keep the passphrase off the process arguments (#291, GnuPG's --passphrase-file); a file
	 * descriptor such as /dev/fd/3 works the same way.
	 *
	 * @param passphrase
	 *            the value of the deprecated argument, or null
	 * @param stdin
	 *            whether the passphrase is to be read from standard input
	 * @param passphraseFile
	 *            the file whose first line is the passphrase, or null
	 * @return the passphrase, to be zeroed by the caller
	 * @throws IllegalArgumentException
	 *             when two sources are given, the file is empty or unreadable, standard input is
	 *             empty, or nothing was given and there is no terminal
	 */
	static char[] resolvePassphrase(final String passphrase, final boolean stdin,
		final File passphraseFile)
	{
		if (passphraseFile == null)
		{
			return resolvePassphrase(passphrase, stdin);
		}
		if (stdin || (passphrase != null && !passphrase.isEmpty()))
		{
			throw new IllegalArgumentException("the passphrase has one source: --passphrase-file"
				+ " cannot be combined with --passphrase-stdin or --passphrase");
		}
		return firstLineOf(passphraseFile);
	}

	private static char[] firstLineOf(final File passphraseFile)
	{
		try
		{
			String firstLine;
			try (InputStream in = new BufferedInputStream(
				Files.newInputStream(passphraseFile.toPath())))
			{
				firstLine = InputLimit.ofThisJvm().firstLine(in,
					CliSupport.printable(passphraseFile.getPath()));
			}
			if (firstLine == null || firstLine.isEmpty())
			{
				throw new IllegalArgumentException(
					"the passphrase file is empty: " + passphraseFile.getPath());
			}
			return firstLine.toCharArray();
		}
		catch (IOException exception)
		{
			throw new IllegalArgumentException("the passphrase file cannot be read: "
				+ passphraseFile.getPath() + " (" + exception.getMessage() + ")", exception);
		}
	}

	/**
	 * Rejects the one option combination that cannot work: two options that both want to consume
	 * standard input. Without this the second read silently returns nothing and the user is left
	 * guessing why the passphrase was empty.
	 *
	 * @param textStdin
	 *            whether the text is to be read from standard input
	 * @param passphraseStdin
	 *            whether the passphrase is to be read from standard input
	 * @throws IllegalArgumentException
	 *             if both are set
	 */
	static void requireOnlyOneStandardInputReader(final boolean textStdin,
		final boolean passphraseStdin)
	{
		if (textStdin && passphraseStdin)
		{
			throw new IllegalArgumentException(
				"--text-stdin and --passphrase-stdin both read standard input, so they cannot be "
					+ "combined: pass the passphrase with --passphrase-file, or the text with --text");
		}
	}

	/**
	 * Reads the bytes to process, either from the given file or from the given text.
	 *
	 * @param in
	 *            the input file, or null when text is used
	 * @param text
	 *            the value of {@code --text}, or null when a file is used
	 * @param textStdin
	 *            whether the text is to be read from standard input
	 * @return the bytes to process
	 * @throws IOException
	 *             if the file cannot be read
	 */
	static byte[] readInput(final File in, final String text, final boolean textStdin)
		throws IOException
	{
		if (in != null)
		{
			return CliSupport.readData(in);
		}
		return CliSupport.resolveText(text, textStdin).getBytes(StandardCharsets.UTF_8);
	}

	/**
	 * Writes the result to the given file, or returns it for printing when no file was given.
	 *
	 * @param out
	 *            the target file, or null to print
	 * @param result
	 *            the bytes to write
	 * @param printable
	 *            how to render the bytes when they are printed rather than written
	 * @return the line to print, or null when the result was written to the file
	 * @throws IOException
	 *             if the file cannot be written
	 */
	static String writeOutput(final File out, final byte[] result, final Printable printable)
		throws IOException
	{
		if (!CliSupport.isStandardOutput(out))
		{
			Files.write(out.toPath(), result);
			return null;
		}
		return printable.render(result);
	}

	/** Renders result bytes for printing to standard output. */
	@FunctionalInterface
	interface Printable
	{
		/**
		 * Renders the given bytes as a line of text.
		 *
		 * @param result
		 *            the bytes to render
		 * @return the text to print
		 */
		String render(byte[] result);
	}

	/** Renders encrypted bytes as base64, the only printable form of arbitrary bytes. */
	static String asBase64(final byte[] result)
	{
		return Base64.getEncoder().encodeToString(result);
	}

	/** Renders decrypted bytes as the UTF-8 text they were before encryption. */
	static String asText(final byte[] result)
	{
		return new String(result, StandardCharsets.UTF_8);
	}
}
