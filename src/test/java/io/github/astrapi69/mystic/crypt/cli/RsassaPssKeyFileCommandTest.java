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
import java.nio.file.Files;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.astrapi69.mystic.crypt.key.KeyFileReader;

/**
 * What the commands write for an RSASSA-PSS private key. PKCS#8 names the algorithm next to the
 * key, PKCS#1 holds only the RSA numbers.
 */
class RsassaPssKeyFileCommandTest extends AbstractCliTest
{

	@Test
	void keygenWritesPkcs1AsAPlainRsaKey(@TempDir File tempDir) throws Exception
	{
		File privateKey = new File(tempDir, "pss.pem");

		assertEquals(0, run("keygen", "-a", "RSASSA_PSS", "-s", "2048", "--format", "pkcs1",
			"--out-private", privateKey.getPath()), "stderr was: '" + err + "'");

		assertEquals("-----BEGIN RSA PRIVATE KEY-----",
			Files.readAllLines(privateKey.toPath()).get(0));
		assertEquals("RSA", KeyFileReader.readPrivateKey(privateKey, "RSA").getAlgorithm());
	}

	@Test
	void convertWritesPkcs1AsAPlainRsaKey(@TempDir File tempDir) throws Exception
	{
		File privateKey = pssKey(tempDir);
		File converted = new File(tempDir, "converted.pem");

		assertEquals(0, run("convert", "--in", privateKey.getPath(), "--to", "pkcs1", "--out",
			converted.getPath()), "stderr was: '" + err + "'");

		assertEquals("-----BEGIN RSA PRIVATE KEY-----",
			Files.readAllLines(converted.toPath()).get(0));
		assertEquals("RSA", KeyFileReader.readPrivateKey(converted, "RSA").getAlgorithm());
	}

	@Test
	void pkcs8KeepsTheAlgorithm(@TempDir File tempDir) throws Exception
	{
		File privateKey = pssKey(tempDir);
		File converted = new File(tempDir, "converted.pem");

		assertEquals(0, run("convert", "--in", privateKey.getPath(), "--to", "pkcs8", "--out",
			converted.getPath()), "stderr was: '" + err + "'");

		assertTrue(Files.readString(converted.toPath()).startsWith("-----BEGIN PRIVATE KEY-----"));
		assertEquals("RSASSA-PSS",
			KeyFileReader.readPrivateKey(converted, "RSASSA-PSS").getAlgorithm());
	}

	private File pssKey(File tempDir)
	{
		File privateKey = new File(tempDir, "pss.pem");
		assertEquals(0,
			run("keygen", "-a", "RSASSA_PSS", "-s", "2048", "--out-private", privateKey.getPath()),
			"stderr was: '" + err + "'");
		return privateKey;
	}
}
