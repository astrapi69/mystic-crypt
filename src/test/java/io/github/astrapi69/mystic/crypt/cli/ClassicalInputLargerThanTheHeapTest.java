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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.mystic.crypt.provider.SecurityProviderSupport;

/**
 * What {@code sign} and {@code verify-signature} do with an input their heap cannot hold, for the
 * classical families RSA, EC and DSA (#384). Each runs in a JVM of its own with a heap of
 * {@value #SMALL_HEAP_MIB} MiB; the large input has {@value #LARGE_INPUT_MIB} MiB.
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

	/** Today the large input is refused before it is read, as for every command that holds it */
	@ParameterizedTest
	@ValueSource(strings = { "RSA", "EC", "DSA" })
	void signAndVerifyAFileLargerThanTheHeap_areRefusedToday(String algorithm,
		@TempDir File tempDir) throws Exception
	{
		KeyPair keyPair = ClassicalSignatureCommandTest.newKeyPair(algorithm);
		File[] keys = ClassicalSignatureCommandTest.writePem(tempDir, keyPair);
		File large = largeFile(tempDir);
		File small = smallFile(tempDir);

		SeparateJvm.Answer signed = SeparateJvm.run(tempDir, SMALL_HEAP_MIB, small, "sign",
			"--algorithm", algorithm, "--key", keys[0].getPath(), "--in", large.getPath(),
			"--signature", new File(tempDir, "out.sig").getPath());
		SeparateJvm.Answer verified = SeparateJvm.run(tempDir, SMALL_HEAP_MIB, small,
			"verify-signature", "--algorithm", algorithm, "--key", keys[1].getPath(), "--in",
			large.getPath(), "--signature", small.getPath());

		assertEquals(2, signed.exitCode(), "stderr was: '" + signed.err() + "'");
		assertTrue(signed.err().contains("more than the"), signed.err());
		assertFalse(new File(tempDir, "out.sig").exists(), "out.sig must not be written");
		assertEquals(2, verified.exitCode(), "stderr was: '" + verified.err() + "'");
		assertTrue(verified.err().contains("more than the"), verified.err());
	}
}
