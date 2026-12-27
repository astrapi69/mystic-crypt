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
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HexFormat;

import org.bouncycastle.openssl.jcajce.JcaPEMWriter;

import io.github.astrapi69.crypt.api.algorithm.key.KeyPairGeneratorAlgorithm;
import io.github.astrapi69.crypt.data.key.writer.PublicKeyWriter;
import io.github.astrapi69.mystic.crypt.io.OwnersFile;
import io.github.astrapi69.mystic.crypt.key.KeyFileWriter;
import io.github.astrapi69.mystic.crypt.text.PrintableText;
import picocli.CommandLine.Help.Ansi;

/**
 * Small shared helpers for the CLI subcommands.
 */
final class CliSupport
{

	static final HexFormat HEX = HexFormat.of();

	/** Key algorithms that take a classical key size; everything else has a fixed parameter set. */
	private static final EnumSet<KeyPairGeneratorAlgorithm> SIZE_BASED = EnumSet.of(
		KeyPairGeneratorAlgorithm.RSA, KeyPairGeneratorAlgorithm.DSA,
		KeyPairGeneratorAlgorithm.DIFFIE_HELLMAN, KeyPairGeneratorAlgorithm.DH);

	private CliSupport()
	{
	}

	/**
	 * Parses a {@link KeyPairGeneratorAlgorithm} from a user string, accepting either dashes or
	 * underscores (e.g. {@code ML-KEM-768} or {@code ML_KEM_768}) and any letter case.
	 *
	 * @param value
	 *            the algorithm name
	 * @return the parsed algorithm
	 * @throws IllegalArgumentException
	 *             if the name is not a known algorithm
	 */
	static KeyPairGeneratorAlgorithm parseKeyPairAlgorithm(String value)
	{
		String name = value.trim().replace('-', '_');
		return Arrays.stream(KeyPairGeneratorAlgorithm.values())
			.filter(algorithm -> algorithm.name().equalsIgnoreCase(name)).findFirst()
			.orElseThrow(() -> new IllegalArgumentException("unknown key algorithm '" + value
				+ "'. Use one of the KeyPairGeneratorAlgorithm names, e.g. RSA, Ed25519, X25519, "
				+ "X448, ML_KEM_768, ML_DSA_65."));
	}

	/** Whether the given key algorithm is initialized with a classical key size. */
	static boolean isSizeBased(KeyPairGeneratorAlgorithm algorithm)
	{
		return SIZE_BASED.contains(algorithm);
	}

	/**
	 * Resolves text input from either the {@code --text} value or, when {@code stdin} is set, all
	 * of standard input.
	 *
	 * @param text
	 *            the value of {@code --text} (may be {@code null})
	 * @param stdin
	 *            whether to read the text from standard input instead
	 * @return the resolved text
	 */
	static String resolveText(String text, boolean stdin)
	{
		if (stdin)
		{
			try
			{
				return new String(InputLimit.ofThisJvm().readAll(System.in, "standard input"),
					StandardCharsets.UTF_8);
			}
			catch (java.io.IOException exception)
			{
				throw new IllegalArgumentException(
					"could not read text from standard input: " + exception.getMessage(),
					exception);
			}
		}
		if (text == null)
		{
			throw new IllegalArgumentException("text is required: pass --text or --text-stdin");
		}
		return text;
	}

	/**
	 * Renders an error line for a failed subcommand: the prefix {@code error:} in the colour of an
	 * error, then the message as plain text on one line ({@link #printable(String)}). Only the
	 * prefix goes through picocli's markup, so the message is shown as it is written.
	 *
	 * @param message
	 *            why the subcommand failed
	 * @return the line to print
	 */
	static String error(String message)
	{
		return Ansi.AUTO.string("@|red error:|@ ") + printable(message);
	}

	/**
	 * The text on one line, as {@link PrintableText#neutralize(String)} gives it: {@code ?} for
	 * every character a terminal would act on instead of showing it. The command line and every
	 * consumer of the library use that one replacement
	 *
	 * @param text
	 *            the text to print, may be {@code null}, which prints as {@code null}
	 * @return the text on one line
	 */
	static String printable(final String text)
	{
		return PrintableText.neutralize(String.valueOf(text));
	}

	/**
	 * Answers whether the given output option asks for standard output
	 * <p>
	 * The commands whose result is a stream take {@code -} for it, the same marker the input side
	 * reads standard input from. Leaving the option out means the same thing; the marker exists so
	 * that a required option can still say it (issue #104).
	 *
	 * @param out
	 *            the value of the output option, may be null when the option was left out
	 * @return true if the result is to go to standard output
	 */
	static boolean isStandardOutput(final File out)
	{
		return out == null || "-".equals(out.getPath());
	}

	/**
	 * Answers whether the given input option asks for standard input, which is what the
	 * conventional {@code -} says
	 *
	 * @param in
	 *            the value of the input option, may be null when the option was left out
	 * @return true if the input is to come from standard input
	 */
	static boolean isStandardInput(final File in)
	{
		return in != null && "-".equals(in.getPath());
	}

	/**
	 * Reports what happened, on standard error
	 * <p>
	 * A remark about the result is not the result. It goes to the other stream so that standard
	 * output carries the bytes alone and a pipeline gets exactly them, while the caller still sees
	 * what was done (issue #104).
	 *
	 * @param message
	 *            what to report
	 */
	static void report(final String message)
	{
		System.err.println(message);
	}

	/**
	 * Refuses {@code -} where a path to write to is wanted
	 * <p>
	 * The input side reads standard input from {@code -}, so a caller who learned that convention
	 * reaches for it on the output side too. There it is a plain file name: a file called {@code -}
	 * appears in the working directory, the command reports success, and the bytes the caller
	 * expected in a pipe are on disk instead - a private key among them, for
	 * {@code keygen --out-private}. Standard output is reachable on this side as well, by leaving
	 * the option out, so the dash is refused rather than given a second meaning (issue #101).
	 *
	 * @param file
	 *            the value of the output option, may be null when the option was left out
	 * @param option
	 *            the name of the option, for the message
	 * @param hint
	 *            what the caller should do instead, for the message
	 * @throws IllegalArgumentException
	 *             if the given file is the dash
	 */
	static void refuseDashAsPath(final File file, final String option, final String hint)
	{
		if (file != null && "-".equals(file.getPath()))
		{
			throw new IllegalArgumentException("'-' is not a file name for " + option
				+ "; it would create a file called '-' in the working directory. " + hint);
		}
	}

	/** What to tell a caller whose output option may simply be left out. */
	static final String LEAVE_IT_OUT = "Leave the option out to write to standard output.";

	/** What to tell a caller whose output option is required. */
	static final String PASS_A_PATH = "Pass a real file path.";

	/**
	 * Reads the bytes to process from the given file, or from standard input when the file is the
	 * conventional {@code -}.
	 *
	 * @param in
	 *            the input file, or {@code -} for standard input
	 * @return the bytes read
	 * @throws IOException
	 *             if reading fails
	 * @throws IllegalArgumentException
	 *             if the input is larger than {@link InputLimit#ofThisJvm()} allows
	 */
	static byte[] readData(File in) throws IOException
	{
		return InputLimit.ofThisJvm().readAll(in);
	}

	/**
	 * Opens the given file as a stream, or standard input when the file is the conventional
	 * {@code -}; closing the stream of standard input leaves standard input open. No input limit
	 * applies: the caller reads in blocks.
	 *
	 * @param in
	 *            the input file, or {@code -} for standard input
	 * @return the stream to read
	 * @throws IOException
	 *             if the file cannot be opened
	 */
	static InputStream openData(File in) throws IOException
	{
		if (isStandardInput(in))
		{
			return new FilterInputStream(System.in)
			{
				@Override
				public void close()
				{
					// standard input is the caller's to close, not the command's
				}
			};
		}
		return Files.newInputStream(in.toPath());
	}

	/**
	 * Writes the content of a file: {@code Files::write}, or one of the ways of {@link OwnersFile}
	 */
	@FunctionalInterface
	interface FileWriter
	{
		/**
		 * Writes the content into the file, created where there is none
		 *
		 * @param file
		 *            the file
		 * @param content
		 *            what the file holds afterwards
		 * @throws IOException
		 *             if the file cannot be written
		 */
		void write(Path file, byte[] content) throws IOException;
	}

	/**
	 * Writes a private key in PEM to the given file, or prints it to stdout when {@code out} is
	 * {@code null}. The key is in the traditional form where its algorithm has one, and in PKCS#8
	 * otherwise.
	 *
	 * @param privateKey
	 *            the private key
	 * @param out
	 *            the target file, or {@code null} to print to stdout
	 * @throws IOException
	 *             if writing fails
	 */
	static void writePrivateKeyPem(PrivateKey privateKey, File out) throws IOException
	{
		StringWriter text = new StringWriter();
		try (JcaPEMWriter writer = new JcaPEMWriter(text))
		{
			writer.writeObject(privateKey);
		}
		String pem = text.toString().replace("\r\n", "\n");
		if (out == null)
		{
			System.out.print(pem);
			return;
		}
		OwnersFile.write(out.toPath(), pem.getBytes(StandardCharsets.UTF_8));
	}

	/**
	 * Writes a public key in PEM to the given file, or prints it to stdout when {@code out} is
	 * {@code null}.
	 *
	 * @param publicKey
	 *            the public key
	 * @param out
	 *            the target file, or {@code null} to print to stdout
	 * @throws IOException
	 *             if writing fails
	 */
	static void writePublicKeyPem(PublicKey publicKey, File out) throws IOException
	{
		if (out != null)
		{
			PublicKeyWriter.writeInPemFormat(publicKey, out);
			return;
		}
		File temp = File.createTempFile("mystic-crypt-public", ".pem");
		try
		{
			PublicKeyWriter.writeInPemFormat(publicKey, temp);
			System.out.print(Files.readString(temp.toPath(), StandardCharsets.UTF_8));
		}
		finally
		{
			Files.deleteIfExists(temp.toPath());
		}
	}

	/**
	 * The PEM label the given text carries, read from its first line. This is the honest source for
	 * "what encoding is this": the writer put it there, so it cannot disagree with the bytes below
	 * it the way a second lookup table can.
	 *
	 * @param pem
	 *            the PEM text
	 * @return the label between the BEGIN markers, or the empty string if there is no first line
	 */
	static String pemLabelOf(String pem)
	{
		String firstLine = pem.lines().findFirst().orElse("");
		return firstLine.replace("-----BEGIN ", "").replace("-----", "");
	}

	/**
	 * Refuses a request for PKCS#1 that the key cannot satisfy. RSA, DSA and EC have a traditional
	 * form of their own; RSASSA-PSS, the edwards and montgomery families, Diffie-Hellman and the
	 * post-quantum families have only PKCS#8, and asking for PKCS#1 there used to produce PKCS#8
	 * with a note claiming otherwise. Called with the PEM the writer already produced, so the
	 * decision is read off the result rather than predicted from the algorithm name, and before
	 * anything is written.
	 *
	 * @param privateKeyPem
	 *            the PEM the writer produced for the key
	 * @param privateKey
	 *            the key it was produced from, named in the message
	 * @throws IllegalArgumentException
	 *             if PKCS#8 is what came out
	 */
	static void refusePkcs1WithoutTraditionalForm(String privateKeyPem, PrivateKey privateKey)
	{
		if (KeyFileWriter.PKCS8_LABEL.equals(pemLabelOf(privateKeyPem)))
		{
			throw new IllegalArgumentException(
				"PKCS#1 was asked for, but a '" + privateKey.getAlgorithm()
					+ "' private key has no traditional form - PKCS#8 is the only encoding it has. "
					+ "Ask for pkcs8, or leave the format option out.");
		}
	}
}
