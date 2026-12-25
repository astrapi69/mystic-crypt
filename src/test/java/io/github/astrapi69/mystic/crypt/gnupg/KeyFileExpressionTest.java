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
package io.github.astrapi69.mystic.crypt.gnupg;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.stream.Stream;

import org.bouncycastle.gpg.SExpression;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * {@link KeyFileExpression} on key files written here as gpg writes them, each byte of the
 * canonical S-expression compared. The key files a real gpg writes are read in
 * {@code SignaturesFromGnuPgHomeTest} and {@link GnuPgHomeTest}
 */
class KeyFileExpressionTest
{

	private static final String NOT_AS_GPG_WRITES = "the Key entry of the key file is not an"
		+ " S-expression as gpg writes one";

	/** The text of a key file, one byte per character */
	private static byte[] bytes(final String text)
	{
		return text.getBytes(StandardCharsets.ISO_8859_1);
	}

	private static String canonicalOf(final String keyFile) throws IOException
	{
		return new String(KeyFileExpression.canonicalOf(bytes(keyFile)),
			StandardCharsets.ISO_8859_1);
	}

	@Test
	void canonicalOf_aKeyFileGpgWrote_isItsKeyInCanonicalNotation() throws IOException
	{
		String keyFile = "Created: 20261224T150000\n"
			+ "Key: (protected-private-key (ecc (curve Ed25519)(flags eddsa)(q #40A\n"
			+ " B#)(protected openpgp-s2k3-ocb-aes ((sha1 \"sa\\\"l\n"
			+ " t\" \"43860992\")#0102#)#7E7F#)\r\n" + "  (protected-at \"20261224T150000\")))\n"
			+ "Label: not part of the key (\n";

		assertEquals(
			"(21:protected-private-key(3:ecc(5:curve7:Ed25519)(5:flags5:eddsa)(1:q2:@\u00ab)"
				+ "(9:protected20:openpgp-s2k3-ocb-aes((4:sha15:sa\"lt8:43860992)2:\u0001\u0002)2:~\u007f)"
				+ "(12:protected-at15:20261224T150000)))",
			canonicalOf(keyFile));
	}

	/**
	 * Why the key goes to Bouncy Castle in canonical notation, measured on it: its parser keeps a
	 * quoted string as text, so a point gpg wrote that way cannot be taken as bytes
	 * (bcgit/bc-java#2628). This test turns red the day a release reads the string as the bytes it
	 * stands for
	 */
	@Test
	void bouncyCastle_keepsAQuotedStringAsText_whereItsBytesAreTaken() throws IOException
	{
		SExpression point = SExpression.parse(bytes("(q \"@a point\")"), 10);

		assertThrows(ClassCastException.class, () -> point.getBytes(1));
	}

	/**
	 * Why, too: Bouncy Castle's parser does not decode the escapes gpg writes in a quoted string,
	 * so a backslash and an n stay two characters (bcgit/bc-java#2628). This test turns red the day
	 * a release decodes them
	 */
	@Test
	void bouncyCastle_keepsAnEscapeAsItIsWritten() throws IOException
	{
		SExpression value = SExpression.parse(bytes("(q \"a\\nb\")"), 10);

		assertEquals("a\\nb", value.getString(1));
	}

	@Test
	void canonicalOf_aKeyFileInCanonicalNotation_isReturnedAsItIs() throws IOException
	{
		String keyFile = "(11:private-key(3:rsa(1:n1:\u0001)(1:e3:\u0001\u0000\u0001)))";

		assertEquals(keyFile, canonicalOf(keyFile));
	}

	@Test
	void canonicalOf_tokens_areTheirCharacters() throws IOException
	{
		assertEquals("(2:AA5:t1-v19:OPENPGP.18:-./_:*+=)",
			canonicalOf("Key: (AA t1-v1 OPENPGP.1 -./_:*+=)\n"));
	}

	@ParameterizedTest(name = "{0} in a quoted string")
	@MethodSource("escapes")
	void canonicalOf_aQuotedString_isTheBytesItStandsFor(final String written, final String decoded)
		throws IOException
	{
		assertEquals("(1:q1:" + decoded + ")", canonicalOf("Key: (q \"" + written + "\")\n"));
	}

	static Stream<Arguments> escapes()
	{
		return Stream.of(Arguments.of("\\b", "\b"), Arguments.of("\\t", "\t"),
			Arguments.of("\\v", "\u000b"), Arguments.of("\\n", "\n"), Arguments.of("\\f", "\f"),
			Arguments.of("\\r", "\r"), Arguments.of("\\\"", "\""), Arguments.of("\\'", "'"),
			Arguments.of("\\\\", "\\"), Arguments.of("\\x7f", "\u007f"),
			Arguments.of("\\xFF", "\u00ff"), Arguments.of("\u00e9", "\u00e9"));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("refusals")
	void canonicalOf_aKeyFileGpgDoesNotWrite_isRefused(final String what, final String keyFile,
		final String message)
	{
		IOException refused = assertThrows(IOException.class,
			() -> KeyFileExpression.canonicalOf(bytes(keyFile)));

		assertEquals(message, refused.getMessage());
	}

	static Stream<Arguments> refusals()
	{
		return Stream.of(
			Arguments.of("a file without a Key entry", "Created: 20261224T150000\n",
				"the key file has no Key entry"),
			Arguments.of("an empty file", "", "the key file has no Key entry"),
			Arguments.of("an empty Key entry", "Key:\n", NOT_AS_GPG_WRITES),
			Arguments.of("a Key entry that is not a list", "Key: private-key\n",
				"the Key entry of the key file is not a list"),
			Arguments.of("an escape gpg does not write", "Key: (q \"\\q\")\n",
				"the Key entry of the key file has an escape gpg does not write, at 6"),
			Arguments.of("an escape of a byte that is not hex", "Key: (q \"\\xZZ\")\n",
				NOT_AS_GPG_WRITES),
			Arguments.of("an escape of a byte cut short", "Key: (q \"\\x7\")\n", NOT_AS_GPG_WRITES),
			Arguments.of("a quoted string not closed", "Key: (q \"open)\n", NOT_AS_GPG_WRITES),
			Arguments.of("hex not closed", "Key: (q #0102)\n", NOT_AS_GPG_WRITES),
			Arguments.of("hex of an odd length", "Key: (q #010#)\n", NOT_AS_GPG_WRITES),
			Arguments.of("a value with its length in front", "Key: (q 3:abc)\n",
				"the Key entry of the key file has a value gpg does not write, at 4"),
			Arguments.of("a value in base64", "Key: (q |AQI=|)\n",
				"the Key entry of the key file has a value gpg does not write, at 4"),
			Arguments.of("a list not closed", "Key: (private-key (q #01#)\n", NOT_AS_GPG_WRITES),
			Arguments.of("a list that ends in a token", "Key: (private-key\n", NOT_AS_GPG_WRITES));
	}
}
