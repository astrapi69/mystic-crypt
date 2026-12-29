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
package io.github.astrapi69.mystic.crypt.openpgp.signing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * The names of {@link SigningSubkeyAlgorithm}
 */
class SigningSubkeyAlgorithmTest
{

	@ParameterizedTest
	@CsvSource({ "rsa4096, RSA4096", "ed25519, ED25519" })
	void named_findsTheAlgorithm_byTheNameGpgPrints(final String name,
		final SigningSubkeyAlgorithm algorithm)
	{
		assertEquals(algorithm, SigningSubkeyAlgorithm.named(name));
		assertEquals(name, algorithm.gpgName());
	}

	@Test
	void named_refusesAnyOtherName_andNamesTheOnesThereAre()
	{
		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> SigningSubkeyAlgorithm.named("dsa1024"));

		assertEquals("unknown algorithm 'dsa1024' for a signing subkey. Use rsa4096 or ed25519",
			refused.getMessage());
	}
}
