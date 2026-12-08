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
package io.github.astrapi69.mystic.crypt.text;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Tests for {@link PrintableText}: one character of every class it replaces, and text it leaves as
 * it is
 */
class PrintableTextTest
{

	/**
	 * The cases: what the text holds, the text, and what is shown of it. The characters are built
	 * from their code points, since a Unicode escape of a line terminator in Java source would end
	 * the string literal
	 *
	 * @return the cases
	 */
	static Stream<Arguments> cases()
	{
		return Stream.of(
			Arguments.of("ESC, a C0 control that starts a terminal escape sequence",
				"a" + character(0x1B) + "[31mb", "a?[31mb"),
			Arguments.of("NUL, the first C0 control", "a" + character(0x00) + "b", "a?b"),
			Arguments.of("line feed, so the text stays on one line", "a" + character(0x0A) + "b",
				"a?b"),
			Arguments.of("carriage return, which would print over the start of the line",
				"a" + character(0x0D) + "b", "a?b"),
			Arguments.of("DEL U+007F, the last character of the C0 range",
				"a" + character(0x7F) + "b", "a?b"),
			Arguments.of("CSI U+009B, a C1 control that starts an escape sequence on its own",
				"a" + character(0x9B) + "31mb", "a?31mb"),
			Arguments.of("U+202E, the right-to-left override that turns the rest of a line around",
				"invoice" + character(0x202E) + "fdp.exe", "invoice?fdp.exe"),
			Arguments.of("U+200B, a format character that shows nothing",
				"a" + character(0x200B) + "b", "a?b"),
			Arguments.of("U+E0001, a format character outside the basic plane, one question mark",
				"a" + character(0xE0001) + "b", "a?b"),
			Arguments.of("U+2028, the line separator", "a" + character(0x2028) + "b", "a?b"),
			Arguments.of("U+2029, the paragraph separator", "a" + character(0x2029) + "b", "a?b"),
			Arguments.of("umlauts and an eszett stay", "Grüße aus Köln", "Grüße aus Köln"),
			Arguments.of("Greek letters stay", "κλειδί", "κλειδί"),
			Arguments.of("a user ID in plain ASCII stays", "Release Key <release@example.org>",
				"Release Key <release@example.org>"),
			Arguments.of("a space stays, it is no control character", "a b", "a b"),
			Arguments.of("an empty text stays empty", "", ""));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("cases")
	void neutralize_showsEveryCharacterThatActsAsAQuestionMark(final String what, final String text,
		final String shown)
	{
		assertEquals(shown, PrintableText.neutralize(text));
	}

	@Test
	void neutralize_throwsNullPointerException_whenTheTextIsNull()
	{
		assertThrows(NullPointerException.class, () -> PrintableText.neutralize(null));
	}

	private static String character(final int codePoint)
	{
		return Character.toString(codePoint);
	}
}
