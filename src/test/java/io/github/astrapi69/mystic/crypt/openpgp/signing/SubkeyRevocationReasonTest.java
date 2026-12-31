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
 * The names of {@link SubkeyRevocationReason}, and the codes RFC 9580 gives them in table 10
 */
class SubkeyRevocationReasonTest
{

	@ParameterizedTest
	@CsvSource({ "superseded, SUPERSEDED, 1", "compromised, COMPROMISED, 2" })
	void named_findsTheReason_byTheNameOfTheCommandLine(final String name,
		final SubkeyRevocationReason reason, final int code)
	{
		assertEquals(reason, SubkeyRevocationReason.named(name));
		assertEquals(name, reason.reasonName());
		assertEquals(code, reason.code());
	}

	@Test
	void named_refusesAnyOtherName_andNamesTheOnesThereAre()
	{
		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> SubkeyRevocationReason.named("retired"));

		assertEquals(
			"unknown reason 'retired' to revoke a subkey for. Use superseded or compromised",
			refused.getMessage());
	}
}
