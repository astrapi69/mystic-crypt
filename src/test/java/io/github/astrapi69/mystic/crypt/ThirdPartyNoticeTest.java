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
package io.github.astrapi69.mystic.crypt;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;

/**
 * The runnable jar carries modjenesis, a modified copy of Objenesis. The Apache License 2.0, which
 * Objenesis is under, asks in section 4 for a copy of the license and for its notice; both are in
 * {@code legal/}, which the build packs into the jar under {@code META-INF/}
 */
class ThirdPartyNoticeTest
{

	private static final Path MODJENESIS = Path.of("legal", "third-party", "modjenesis");

	/** The SHA-256 of the Apache License 2.0 as apache.org publishes it, LICENSE-2.0.txt */
	private static final String APACHE_2_0_TEXT_SHA_256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30";

	@Test
	void notice_namesObjenesisWithItsCopyrightAndLicense() throws IOException
	{
		String notice = Files.readString(MODJENESIS.resolve("NOTICE.txt"));

		assertTrue(notice.contains("modified copy of Objenesis"), notice);
		assertTrue(notice.contains("https://github.com/easymock/objenesis"), notice);
		assertTrue(notice.contains("Apache License, Version 2.0"), notice);
		assertTrue(
			notice.contains("Copyright 2006-2022 Joe Walnes, Henri Tremblay, Leonardo Mesquita"),
			notice);
	}

	@Test
	void license_isTheTextApachePublishes() throws IOException, NoSuchAlgorithmException
	{
		byte[] license = Files.readAllBytes(MODJENESIS.resolve("LICENSE-2.0.txt"));

		assertEquals(APACHE_2_0_TEXT_SHA_256,
			HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(license)));
	}

	/**
	 * Fails on the day modjenesis leaves the runtime class path, so that the notice does not name a
	 * library the jar no longer carries
	 */
	@Test
	void notice_isForALibraryTheJarCarries()
	{
		assertDoesNotThrow(() -> Class.forName("io.github.astrapi69.modjenesis.ObjenesisStd"),
			"legal/third-party/modjenesis names a library that is no longer shipped");
	}
}
