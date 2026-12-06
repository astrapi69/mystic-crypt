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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.concurrent.Callable;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

/**
 * Computes and prints the checksum (message digest) of a file with a chosen JDK digest algorithm.
 * <p>
 * This uses the JDK-native {@link MessageDigest} on purpose: the {@code checksum-up} library's
 * {@code FileChecksumExtensions.getChecksum(File, Algorithm)} pulls a different crypt-api
 * {@code Algorithm} across the module boundary and fails to resolve here. Once a checksum-up
 * release built against the current crypt-api is available, this command can switch to it to also
 * offer the non-cryptographic digests (CRC32, Adler32).
 */
@Command(name = "checksum", mixinStandardHelpOptions = true, //
	description = "Compute the checksum of a file: a plain digest, which answers whether the "
		+ "file changed, or with --hmac a keyed MAC, which answers whether it changed at the "
		+ "hands of someone without the key.")
public class ChecksumCommand implements Callable<Integer>
{

	/**
	 * Instantiates a new {@link ChecksumCommand}.
	 * <p>
	 * Declared explicitly, and public, because picocli builds this subcommand reflectively through
	 * its default factory when {@link MysticCryptCli} dispatches to it; the class must therefore
	 * keep an accessible no-argument constructor.
	 */
	public ChecksumCommand()
	{
	}

	/** The digest used when none is named. */
	private static final String DEFAULT_DIGEST_ALGORITHM = "SHA-256";

	/** The MAC used when --hmac is given without naming one. */
	private static final String DEFAULT_MAC_ALGORITHM = "HmacSHA256";

	/** The size of the blocks the file is read in. */
	private static final int BLOCK_SIZE = 8192;

	@Option(names = { "-a", "--algorithm" }, //
		description = "Digest algorithm (a JDK name), e.g. MD5, SHA-1, SHA-256, SHA-512 "
			+ "(default: SHA-256). With --hmac a MAC name such as HmacSHA256 (default: HmacSHA256).")
	String algorithm;

	@Option(names = "--hmac", description = "Compute a keyed MAC instead of a plain digest, which "
		+ "answers whether the file was changed by someone who does not hold the key.")
	boolean hmac;

	@Option(names = "--key", description = "The MAC key."
		+ " Deprecated, it puts the secret into the process arguments and goes away in 14.0: use --key-stdin, or leave both out to be asked in a terminal.")
	String key;

	@Option(names = "--key-stdin", description = "Read the MAC key from the first line of standard input.")
	boolean keyStdin;

	@Parameters(index = "0", paramLabel = "FILE", description = "The file to checksum.")
	File file;

	@Override
	public Integer call() throws Exception
	{
		try (InputStream content = Files.newInputStream(file.toPath()))
		{
			printChecksumOf(content);
			return 0;
		}
		catch (IllegalArgumentException wrongInput)
		{
			System.err.println(CliSupport.error(wrongInput.getMessage()));
			return 2;
		}
	}

	/**
	 * Computes the keyed or the plain digest of the content and prints it. Kept apart from
	 * {@link #call()} so the try that opens the file has one way out: with two, JaCoCo 0.8.16
	 * counts the null check javac writes before the close as a branch no test can take
	 *
	 * @param content
	 *            the content of the file
	 * @throws IOException
	 *             if the content cannot be read
	 */
	private void printChecksumOf(final InputStream content) throws IOException
	{
		if (hmac)
		{
			String macAlgorithm = algorithm == null ? DEFAULT_MAC_ALGORITHM : algorithm;
			print(keyedDigest(content, macAlgorithm), macAlgorithm + " keyed digest");
			return;
		}
		String digestAlgorithm = algorithm == null ? DEFAULT_DIGEST_ALGORITHM : algorithm;
		print(plainDigest(content, digestAlgorithm), digestAlgorithm + " digest");
	}

	/**
	 * Prints the result the way {@code sha256sum} does, the value first so it stays the first
	 * whitespace-separated field, followed by what question it answers.
	 *
	 * @param result
	 *            the digest or MAC bytes
	 * @param label
	 *            what was computed
	 */
	private void print(final byte[] result, final String label)
	{
		System.out.println(CliSupport.HEX.formatHex(result) + "  " + label + " of "
			+ CliSupport.printable(file.getPath()));
	}

	private static byte[] plainDigest(final InputStream content, final String digestAlgorithm)
		throws IOException
	{
		MessageDigest digest = newDigest(digestAlgorithm);
		readInBlocks(content, digest::update);
		return digest.digest();
	}

	private static MessageDigest newDigest(final String digestAlgorithm)
	{
		try
		{
			return MessageDigest.getInstance(digestAlgorithm);
		}
		catch (NoSuchAlgorithmException unknown)
		{
			throw new IllegalArgumentException("unknown digest algorithm '" + digestAlgorithm
				+ "'. Use a JDK digest name such as MD5, SHA-1, SHA-256 or SHA-512.");
		}
	}

	private byte[] keyedDigest(final InputStream content, final String macAlgorithm)
		throws IOException
	{
		Mac mac = newMac(macAlgorithm);
		readInBlocks(content, mac::update);
		return mac.doFinal();
	}

	private Mac newMac(final String macAlgorithm)
	{
		String macKey = SecretInput.MAC_KEY.resolveText(key, keyStdin);
		try
		{
			Mac mac = Mac.getInstance(macAlgorithm);
			mac.init(new SecretKeySpec(macKey.getBytes(StandardCharsets.UTF_8), macAlgorithm));
			return mac;
		}
		catch (NoSuchAlgorithmException unknown)
		{
			throw new IllegalArgumentException("unknown MAC algorithm '" + macAlgorithm
				+ "'. Use a JDK MAC name such as HmacSHA256, HmacSHA512 or HmacSHA3-256. A plain "
				+ "digest name like SHA-256 is not one: drop --hmac to compute that instead.");
		}
		catch (InvalidKeyException rejected)
		{
			throw new IllegalArgumentException("the MAC key was rejected: " + rejected.getMessage(),
				rejected);
		}
	}

	/**
	 * Feeds the content to the given update block by block, so a file of any size is checksummed
	 * without being held whole: read into one array, a file larger than the heap, and any file over
	 * 2 GiB, ends in an {@link OutOfMemoryError} that no handler of the command line answers
	 *
	 * @param content
	 *            the content to read to its end
	 * @param update
	 *            takes each block
	 * @throws IOException
	 *             if the content cannot be read
	 */
	private static void readInBlocks(final InputStream content, final BlockUpdate update)
		throws IOException
	{
		final byte[] block = new byte[BLOCK_SIZE];
		for (int length = content.read(block); length != -1; length = content.read(block))
		{
			update.update(block, 0, length);
		}
	}

	/** The update of a digest or a MAC with one block of the content */
	@FunctionalInterface
	private interface BlockUpdate
	{
		/**
		 * Takes one block
		 *
		 * @param input
		 *            the array that holds the block
		 * @param offset
		 *            where the block starts
		 * @param length
		 *            how many bytes it holds
		 */
		void update(byte[] input, int offset, int length);
	}
}
