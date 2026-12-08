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

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Text from outside, made safe to show on one line: every character a terminal or a text component
 * would act on instead of showing it becomes {@code ?}. These are the control characters of both
 * ranges (U+0000 to U+001F, U+007F to U+009F, {@code \p{Cc}}), the format characters
 * ({@code \p{Cf}}), among them the bidirectional overrides such as U+202E, and the line and
 * paragraph separators ({@code \p{Zl}}, {@code \p{Zp}}). Every other character stays, an umlaut
 * among them.
 * <p>
 * For any text its maker chose: a user ID or a reason of an OpenPGP signature check, a file name,
 * an alias, a subject, the message of an exception.
 */
public final class PrintableText
{

	/** One character a terminal or a text component acts on instead of showing it */
	private static final Pattern ACTING = Pattern.compile("[\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}]");

	private PrintableText()
	{
	}

	/**
	 * Gives the text with {@code ?} for every character a terminal or a text component would act on
	 * instead of showing it, as the class describes. A character outside the basic plane counts
	 * once: it becomes one {@code ?}, not one for each half of its surrogate pair
	 *
	 * @param text
	 *            the text to show, not {@code null}
	 * @return the text on one line
	 * @throws NullPointerException
	 *             if {@code text} is {@code null}
	 */
	public static String neutralize(final String text)
	{
		return ACTING.matcher(Objects.requireNonNull(text, "text")).replaceAll("?");
	}
}
