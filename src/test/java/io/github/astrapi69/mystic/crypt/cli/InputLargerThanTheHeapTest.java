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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.util.UUID;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.mystic.crypt.provider.SecurityProviderSupport;

/**
 * What the commands that hold their whole input in memory do with an input their heap cannot hold
 * (#378), and that an input at the limit still gets its answer. Each runs in a JVM of its own with
 * a heap of {@value #SMALL_HEAP_MIB} MiB; the large input has {@value #LARGE_INPUT_MIB} MiB.
 */
class InputLargerThanTheHeapTest
{

	/** The heap of the JVM that runs the command, in MiB */
	private static final int SMALL_HEAP_MIB = 32;

	/** The size of the large input, in MiB: three times the heap */
	private static final int LARGE_INPUT_MIB = 3 * SMALL_HEAP_MIB;

	/** How a refusal names the limit */
	private static final Pattern LIMIT = Pattern.compile("more than the (\\d+) bytes");

	/** The files one case works with: the large input, a small file and the run's directory */
	private record Inputs(File large, File small, File passphrase, File tempDir) {

		String path(String name)
		{
			return new File(tempDir, name).getPath();
		}
	}

	/** One command that reads its input whole, and where the large input goes */
	private record Case(boolean largeOnStandardInput, Function<Inputs, String[]> arguments) {
	}

	@BeforeAll
	static void registerBouncyCastle()
	{
		SecurityProviderSupport.ensureBouncyCastle();
	}

	static Stream<Arguments> commandsThatReadTheirInputWhole()
	{
		return Stream.of(
			Arguments.of("encrypt a file",
				new Case(false,
					in -> new String[] { "encrypt", "-i", in.large().getPath(), "-o",
							in.path("out.bin"), "--passphrase-file", in.passphrase().getPath() })),
			Arguments.of("encrypt standard input",
				new Case(true,
					in -> new String[] { "encrypt", "-i", "-", "-o", in.path("out.bin"),
							"--passphrase-file", in.passphrase().getPath() })),
			Arguments.of("encrypt text from standard input",
				new Case(true,
					in -> new String[] { "encrypt", "--text-stdin", "-o", in.path("out.bin"),
							"--passphrase-file", in.passphrase().getPath() })),
			Arguments.of("decrypt a file",
				new Case(false,
					in -> new String[] { "decrypt", "-i", in.large().getPath(), "-o",
							in.path("out.bin"), "--passphrase-file", in.passphrase().getPath() })),
			Arguments.of("sign a file",
				new Case(false,
					in -> new String[] { "sign", "--algorithm", "ed25519", "--key",
							in.path("no-key.pem"), "--in", in.large().getPath(), "--signature",
							in.path("out.sig") })),
			Arguments.of("verify the signature of a file",
				new Case(false,
					in -> new String[] { "verify-signature", "--algorithm", "ed25519", "--key",
							in.path("no-key.pem"), "--in", in.large().getPath(), "--signature",
							in.small().getPath() })),
			Arguments.of("verify a signature file larger than the heap",
				new Case(false,
					in -> new String[] { "verify-signature", "--algorithm", "ed25519", "--key",
							in.path("no-key.pem"), "--in", in.small().getPath(), "--signature",
							in.large().getPath() })),
			Arguments.of("split a file into shares",
				new Case(false,
					in -> new String[] { "share", "split", "--file", in.large().getPath(), "-t",
							"2", "-n", "3", "-o", in.path("out.txt") })),
			Arguments.of("describe a file as a key",
				new Case(false,
					in -> new String[] { "convert", "-i", in.large().getPath(), "--describe" })),
			Arguments.of("send a message from standard input",
				new Case(true,
					in -> new String[] { "keyx", "send", "-r", in.path("no-key.txt"),
							"--message-stdin" })),
			Arguments.of("send to a recipient key file larger than the heap",
				new Case(false, in -> new String[] { "keyx", "send", "-r", in.large().getPath() })),
			Arguments.of("receive with a key file larger than the heap",
				new Case(false,
					in -> new String[] { "keyx", "receive", "-k", in.large().getPath(), "-s",
							in.small().getPath() })),
			Arguments.of("combine the shares of a file larger than the heap",
				new Case(false, in -> new String[] { "share", "combine", "--file",
						in.large().getPath(), "-o", in.path("out.txt") })));
	}

	static Stream<Arguments> commandsThatReadTheFirstLineOfTheirInput()
	{
		return Stream.of(
			Arguments.of("encrypt with a passphrase file of one line larger than the heap",
				new Case(false,
					in -> new String[] { "encrypt", "-i", in.small().getPath(), "-o",
							in.path("out.bin"), "--passphrase-file", in.large().getPath() })),
			Arguments.of("encrypt with a passphrase line from standard input larger than the heap",
				new Case(true, in -> new String[] { "encrypt", "-i", in.small().getPath(), "-o",
						in.path("out.bin"), "--passphrase-stdin" })));
	}

	/**
	 * The input is refused before it is read: exit code 2, one line that names its size, or that
	 * standard input holds more, and the limit, and no output written. Read whole, it ended in an
	 * OutOfMemoryError that no handler of the command line answers, with a stack trace and exit
	 * code 1, as an input over 2 GiB does on any heap
	 */
	@ParameterizedTest(name = "{0}")
	@MethodSource("commandsThatReadTheirInputWhole")
	void anInputLargerThanTheHeap_isRefusedBeforeItIsRead(String name, Case command,
		@TempDir File tempDir) throws Exception
	{
		Inputs inputs = inputs(tempDir);

		SeparateJvm.Answer answer = SeparateJvm.run(tempDir, SMALL_HEAP_MIB,
			command.largeOnStandardInput() ? inputs.large() : inputs.small(),
			command.arguments().apply(inputs));

		assertEquals(2, answer.exitCode(), "stderr was: '" + answer.err() + "'");
		String measured = command.largeOnStandardInput()
			? "standard input holds more than"
			: "has " + (long)LARGE_INPUT_MIB * SeparateJvm.MIB + " bytes";
		assertTrue(answer.err().contains(measured), "stderr was: '" + answer.err() + "'");
		assertTrue(LIMIT.matcher(answer.err()).find(), "stderr was: '" + answer.err() + "'");
		assertFalse(answer.err().contains("OutOfMemoryError"),
			"stderr was: '" + answer.err() + "'");
		for (String output : new String[] { "out.bin", "out.sig", "out.txt" })
		{
			assertFalse(new File(tempDir, output).exists(), output + " must not be written");
		}
	}

	/**
	 * A first line larger than the limit is refused while it is read: exit code 2, one line that
	 * says so and names the limit, and no output written. Read with a BufferedReader, a line
	 * without a line end was read whole and ended in an OutOfMemoryError with exit code 1
	 */
	@ParameterizedTest(name = "{0}")
	@MethodSource("commandsThatReadTheFirstLineOfTheirInput")
	void aFirstLineLargerThanTheHeap_isRefusedWhileItIsRead(String name, Case command,
		@TempDir File tempDir) throws Exception
	{
		Inputs inputs = inputs(tempDir);

		SeparateJvm.Answer answer = SeparateJvm.run(tempDir, SMALL_HEAP_MIB,
			command.largeOnStandardInput() ? inputs.large() : inputs.small(),
			command.arguments().apply(inputs));

		assertEquals(2, answer.exitCode(), "stderr was: '" + answer.err() + "'");
		String measured = "the first line of "
			+ (command.largeOnStandardInput() ? "standard input" : inputs.large().getPath())
			+ " holds more than";
		assertTrue(answer.err().contains(measured), "stderr was: '" + answer.err() + "'");
		assertTrue(LIMIT.matcher(answer.err()).find(), "stderr was: '" + answer.err() + "'");
		assertFalse(answer.err().contains("OutOfMemoryError"),
			"stderr was: '" + answer.err() + "'");
		assertFalse(new File(tempDir, "out.bin").exists(), "out.bin must not be written");
	}

	/**
	 * A file at the limit is encrypted, printed as base64 too, and decrypted back, in the same
	 * small heap: the limit leaves room for what the commands build from their input
	 */
	@Test
	void encryptAndDecrypt_atTheLimit_answer(@TempDir File tempDir) throws Exception
	{
		Inputs inputs = inputs(tempDir);
		long limit = limitOf(tempDir, "encrypt", "-i", inputs.large().getPath(), "-o",
			inputs.path("refused.bin"), "--passphrase-file", inputs.passphrase().getPath());
		long overhead = encryptionOverhead(tempDir, inputs);
		File plain = fileOf(tempDir, "plain.bin", limit - overhead);
		File atTheLimit = fileOf(tempDir, "at-the-limit.bin", limit);

		SeparateJvm.Answer printed = SeparateJvm.run(tempDir, SMALL_HEAP_MIB, inputs.small(),
			"encrypt", "-i", atTheLimit.getPath(), "--passphrase-file",
			inputs.passphrase().getPath());
		assertEquals(0, printed.exitCode(), "stderr was: '" + printed.err() + "'");
		SeparateJvm.Answer encrypted = SeparateJvm.run(tempDir, SMALL_HEAP_MIB, inputs.small(),
			"encrypt", "-i", plain.getPath(), "-o", inputs.path("encrypted.bin"),
			"--passphrase-file", inputs.passphrase().getPath());
		assertEquals(0, encrypted.exitCode(), "stderr was: '" + encrypted.err() + "'");
		assertEquals(limit, new File(tempDir, "encrypted.bin").length());
		SeparateJvm.Answer decrypted = SeparateJvm.run(tempDir, SMALL_HEAP_MIB, inputs.small(),
			"decrypt", "-i", inputs.path("encrypted.bin"), "-o", inputs.path("decrypted.bin"),
			"--passphrase-file", inputs.passphrase().getPath());

		assertEquals(0, decrypted.exitCode(), "stderr was: '" + decrypted.err() + "'");
		assertEquals(-1L,
			Files.mismatch(plain.toPath(), new File(tempDir, "decrypted.bin").toPath()));
	}

	/**
	 * A file at the limit is signed and its signature verified with Ed25519, whose engine keeps its
	 * own copy of the whole message, in the same small heap
	 */
	@Test
	void signAndVerify_atTheLimit_answer(@TempDir File tempDir) throws Exception
	{
		Inputs inputs = inputs(tempDir);
		long limit = limitOf(tempDir, "sign", "--algorithm", "ed25519", "--key",
			inputs.path("no-key.pem"), "--in", inputs.large().getPath(), "--signature",
			inputs.path("refused.sig"));
		File atTheLimit = fileOf(tempDir, "at-the-limit.bin", limit);
		KeyPair keyPair = SignCommandTest.newKeyPair("Ed25519");
		File[] pem = SignCommandTest.writePemFiles(tempDir, keyPair);

		SeparateJvm.Answer signed = SeparateJvm.run(tempDir, SMALL_HEAP_MIB, inputs.small(), "sign",
			"--algorithm", "ed25519", "--key", pem[0].getPath(), "--in", atTheLimit.getPath(),
			"--signature", inputs.path("signature.sig"));
		assertEquals(0, signed.exitCode(), "stderr was: '" + signed.err() + "'");
		SeparateJvm.Answer verified = SeparateJvm.run(tempDir, SMALL_HEAP_MIB, inputs.small(),
			"verify-signature", "--algorithm", "ed25519", "--key", pem[1].getPath(), "--in",
			atTheLimit.getPath(), "--signature", inputs.path("signature.sig"));

		assertEquals(0, verified.exitCode(), "stderr was: '" + verified.err() + "'");
		assertTrue(verified.out().contains("signature is valid"), verified.out());
	}

	/**
	 * A file at the limit of {@code share split}, the most the library splits, is split in the same
	 * small heap
	 */
	@Test
	void shareSplit_atItsLimit_answers(@TempDir File tempDir) throws Exception
	{
		Inputs inputs = inputs(tempDir);
		long limit = limitOf(tempDir, "share", "split", "--file", inputs.large().getPath(), "-t",
			"2", "-n", "3", "-o", inputs.path("refused.txt"));
		assertEquals(ShareCommand.LARGEST_SECRET, limit);
		File atTheLimit = fileOf(tempDir, "at-the-limit.bin", limit);

		SeparateJvm.Answer split = SeparateJvm.run(tempDir, SMALL_HEAP_MIB, inputs.small(), "share",
			"split", "--file", atTheLimit.getPath(), "-t", "2", "-n", "3", "-o",
			inputs.path("shares.txt"));

		assertEquals(0, split.exitCode(), "stderr was: '" + split.err() + "'");
		assertEquals(3, Files.readAllLines(new File(tempDir, "shares.txt").toPath()).size());
	}

	/**
	 * A file at the limit is read and examined in the same small heap; it is no key, which is the
	 * answer, not a refusal
	 */
	@Test
	void convert_atTheLimit_answersWhatTheFileIs(@TempDir File tempDir) throws Exception
	{
		Inputs inputs = inputs(tempDir);
		long limit = limitOf(tempDir, "convert", "-i", inputs.large().getPath(), "--describe");
		File atTheLimit = fileOf(tempDir, "at-the-limit.bin", limit);

		SeparateJvm.Answer described = SeparateJvm.run(tempDir, SMALL_HEAP_MIB, inputs.small(),
			"convert", "-i", atTheLimit.getPath(), "--describe");

		assertEquals(2, described.exitCode(), "stderr was: '" + described.err() + "'");
		assertFalse(described.err().contains("holds in memory"), described.err());
		assertFalse(described.err().contains("OutOfMemoryError"), described.err());
	}

	/** The limit a run in the small heap names when it refuses the large input */
	private static long limitOf(File tempDir, String... argsWithTheLargeInput) throws Exception
	{
		SeparateJvm.Answer refused = SeparateJvm.run(tempDir, SMALL_HEAP_MIB, "",
			argsWithTheLargeInput);
		Matcher matcher = LIMIT.matcher(refused.err());
		assertTrue(matcher.find(), "stderr was: '" + refused.err() + "'");
		return Long.parseLong(matcher.group(1));
	}

	/** How many bytes encrypting adds to its input, measured on one byte */
	private static long encryptionOverhead(File tempDir, Inputs inputs) throws Exception
	{
		File oneByte = fileOf(tempDir, "one-byte.bin", 1);
		SeparateJvm.Answer encrypted = SeparateJvm.run(tempDir, SMALL_HEAP_MIB, inputs.small(),
			"encrypt", "-i", oneByte.getPath(), "-o", inputs.path("one-byte.enc"),
			"--passphrase-file", inputs.passphrase().getPath());
		assertEquals(0, encrypted.exitCode(), "stderr was: '" + encrypted.err() + "'");
		return new File(tempDir, "one-byte.enc").length() - 1;
	}

	/** A file of the given number of zero bytes */
	private static File fileOf(File tempDir, String name, long size) throws Exception
	{
		File file = new File(tempDir, name);
		try (RandomAccessFile access = new RandomAccessFile(file, "rw"))
		{
			access.setLength(size);
		}
		return file;
	}

	private static Inputs inputs(File tempDir) throws Exception
	{
		File large = new File(tempDir, "large.bin");
		SeparateJvm.writeFile(large, LARGE_INPUT_MIB, block -> {
		});
		File small = new File(tempDir, "small.bin");
		Files.writeString(small.toPath(), "small", StandardCharsets.UTF_8);
		File passphrase = new File(tempDir, "passphrase.txt");
		Files.writeString(passphrase.toPath(), UUID.randomUUID() + "\n", StandardCharsets.UTF_8);
		return new Inputs(large, small, passphrase, tempDir);
	}
}
