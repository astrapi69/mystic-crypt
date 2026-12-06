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

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Stream;

import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * What the commands that hold their whole input in memory do with an input their heap cannot hold
 * (#378). Each runs in a JVM of its own with a heap of {@value #SMALL_HEAP_MIB} MiB, on an input of
 * {@value #LARGE_INPUT_MIB} MiB.
 */
class InputLargerThanTheHeapTest
{

	/** The heap of the JVM that runs the command, in MiB */
	private static final int SMALL_HEAP_MIB = 32;

	/** The size of the large input, in MiB: three times the heap */
	private static final int LARGE_INPUT_MIB = 3 * SMALL_HEAP_MIB;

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
			Arguments.of("describe a file as a key", new Case(false,
				in -> new String[] { "convert", "-i", in.large().getPath(), "--describe" })));
	}

	/**
	 * The input is read into one array before anything else happens, so the heap runs out: an
	 * OutOfMemoryError that no handler of the command line answers, with a stack trace and exit
	 * code 1, as an input over 2 GiB does on any heap
	 */
	@ParameterizedTest(name = "{0}")
	@MethodSource("commandsThatReadTheirInputWhole")
	void anInputLargerThanTheHeap_endsInAnOutOfMemoryError(String name, Case command,
		@TempDir File tempDir) throws Exception
	{
		Inputs inputs = inputs(tempDir);

		SeparateJvm.Answer answer = SeparateJvm.run(tempDir, SMALL_HEAP_MIB,
			command.largeOnStandardInput() ? inputs.large() : inputs.small(),
			command.arguments().apply(inputs));

		assertEquals(1, answer.exitCode(), "stderr was: '" + answer.err() + "'");
		assertTrue(answer.err().contains("java.lang.OutOfMemoryError"),
			"stderr was: '" + answer.err() + "'");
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
