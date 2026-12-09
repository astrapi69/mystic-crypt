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
import java.security.KeyPair;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.mystic.crypt.provider.SecurityProviderSupport;

/**
 * That {@code sign} and {@code verify-signature} answer for an input their heap cannot hold, for
 * the classical families RSA, EC and DSA, which read it in blocks (#384). Each runs in a JVM of its
 * own with a heap of {@value #SMALL_HEAP_MIB} MiB; the large input has {@value #LARGE_INPUT_MIB}
 * MiB.
 */
class ClassicalInputLargerThanTheHeapTest
{

	/** The heap of the JVM that runs the command, in MiB */
	private static final int SMALL_HEAP_MIB = 32;

	/** The size of the large input, in MiB: three times the heap */
	private static final int LARGE_INPUT_MIB = 3 * SMALL_HEAP_MIB;

	@BeforeAll
	static void registerBouncyCastle()
	{
		SecurityProviderSupport.ensureBouncyCastle();
	}

	private static File largeFile(File tempDir) throws Exception
	{
		File large = new File(tempDir, "large.bin");
		SeparateJvm.writeFile(large, LARGE_INPUT_MIB, block -> {
		});
		return large;
	}

	private static File smallFile(File tempDir) throws Exception
	{
		File small = new File(tempDir, "small.bin");
		Files.writeString(small.toPath(), "small", StandardCharsets.UTF_8);
		return small;
	}

	/**
	 * RSA, EC and DSA read the input in blocks: a file three times the heap is signed and its
	 * signature verified, from a file and from standard input alike, and the signature of another
	 * input is still invalid (exit code 1)
	 */
	@ParameterizedTest
	@ValueSource(strings = { "RSA", "EC", "DSA" })
	void signAndVerifyAFileLargerThanTheHeap_answer(String algorithm, @TempDir File tempDir)
		throws Exception
	{
		KeyPair keyPair = ClassicalSignatureCommandTest.newKeyPair(algorithm);
		File[] keys = ClassicalSignatureCommandTest.writePem(tempDir, keyPair);
		File large = largeFile(tempDir);
		File small = smallFile(tempDir);
		File fileSignature = new File(tempDir, "file.sig");
		File stdinSignature = new File(tempDir, "stdin.sig");

		SeparateJvm.Answer signedFile = SeparateJvm.run(tempDir, SMALL_HEAP_MIB, small, "sign",
			"--algorithm", algorithm, "--key", keys[0].getPath(), "--in", large.getPath(),
			"--signature", fileSignature.getPath());
		SeparateJvm.Answer signedStdin = SeparateJvm.run(tempDir, SMALL_HEAP_MIB, large, "sign",
			"--algorithm", algorithm, "--key", keys[0].getPath(), "--in", "-", "--signature",
			stdinSignature.getPath());
		SeparateJvm.Answer verifiedFile = SeparateJvm.run(tempDir, SMALL_HEAP_MIB, small,
			"verify-signature", "--algorithm", algorithm, "--key", keys[1].getPath(), "--in",
			large.getPath(), "--signature", fileSignature.getPath());
		SeparateJvm.Answer verifiedStdin = SeparateJvm.run(tempDir, SMALL_HEAP_MIB, large,
			"verify-signature", "--algorithm", algorithm, "--key", keys[1].getPath(), "--in", "-",
			"--signature", stdinSignature.getPath());
		SeparateJvm.Answer verifiedOther = SeparateJvm.run(tempDir, SMALL_HEAP_MIB, small,
			"verify-signature", "--algorithm", algorithm, "--key", keys[1].getPath(), "--in",
			small.getPath(), "--signature", fileSignature.getPath());

		assertEquals(0, signedFile.exitCode(), "stderr was: '" + signedFile.err() + "'");
		assertEquals(0, signedStdin.exitCode(), "stderr was: '" + signedStdin.err() + "'");
		assertEquals(0, verifiedFile.exitCode(), "stderr was: '" + verifiedFile.err() + "'");
		assertTrue(verifiedFile.out().contains("signature is valid"), verifiedFile.out());
		assertEquals(0, verifiedStdin.exitCode(), "stderr was: '" + verifiedStdin.err() + "'");
		assertTrue(verifiedStdin.out().contains("signature is valid"), verifiedStdin.out());
		assertEquals(1, verifiedOther.exitCode(), "stderr was: '" + verifiedOther.err() + "'");
		assertTrue(verifiedOther.out().contains("signature is invalid"), verifiedOther.out());
	}
}
