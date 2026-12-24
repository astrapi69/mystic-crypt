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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The key a key file of a GnuPG home's {@code private-keys-v1.d} holds, as a canonical
 * S-expression.
 * <p>
 * gpg writes the file in its extended private key format: lines of {@code Name: value}, a long
 * value continued on lines that start with a space, and the key the value of {@code Key:}, in
 * libgcrypt's advanced notation. There each value is written as a token, as hex between hashes or
 * as a quoted string, whichever libgcrypt finds suitable for its bytes, so a salt, a nonce or an
 * Ed25519 point whose bytes happen to be printable is written as a quoted string, its control
 * characters escaped. Bouncy Castle 1.87 keeps such a value as text, refuses it where it expects
 * bytes, and does not decode the escapes, reported as bcgit/bc-java#2628. In the canonical notation
 * every value is its length and its bytes, which Bouncy Castle reads as bytes, so the key is handed
 * to it in that notation; once a release fixes that, the key can be handed to it as gpg wrote it.
 * <p>
 * The entry is joined as gpg joins it: a continuation line starts with a space or a tab, which is
 * dropped, and the whitespace before each line break is dropped too; gpg writes no empty line into
 * the entry, and one ends it here. It is read as gpg writes it: tokens, hex, and quoted strings
 * with the escapes gpg writes, {@code \b \t \v \n \f \r \" \' \\} and {@code \xHH}. Anything else
 * in the entry is refused rather than guessed at. A file that starts with a parenthesis holds the
 * S-expression itself, as gpg wrote key files before its extended format, and is returned as it is.
 */
public final class KeyFileExpression
{

	/** The entry of the key, up to the first line that is not its continuation */
	private static final Pattern KEY_ENTRY = Pattern.compile("^Key:(.*(?:\\n[ \\t].*)*)",
		Pattern.CASE_INSENSITIVE | Pattern.MULTILINE | Pattern.UNIX_LINES);

	/** The end of a line and the start of its continuation, which gpg's reader both removes */
	private static final Pattern CONTINUATION = Pattern.compile("[ \\t\\r\\x0B\\f]*\\n[ \\t]");

	private static final String WHITESPACE = " \t\r\n\u000b\f";

	/** The characters a token starts with: letters and libgcrypt's token specials */
	private static final String TOKEN_START = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
		+ "-./_:*+=";

	/** The characters a token goes on with: those it starts with, and digits */
	private static final String TOKEN_PART = TOKEN_START + "0123456789";

	/** The letters of the escapes gpg writes by name, and the bytes they stand for */
	private static final String ESCAPE_NAMES = "btvnfr\"'\\";

	private static final String ESCAPED_BYTES = "\b\t\u000b\n\f\r\"'\\";

	private KeyFileExpression()
	{
	}

	/**
	 * The key the file holds, as a canonical S-expression
	 *
	 * @param keyFile
	 *            the bytes of the key file
	 * @return the S-expression of its key in canonical notation
	 * @throws IOException
	 *             if the file has no key entry, or one that is not an S-expression as gpg writes
	 *             one
	 */
	public static byte[] canonicalOf(final byte[] keyFile) throws IOException
	{
		String text = new String(keyFile, StandardCharsets.ISO_8859_1);
		if (text.startsWith("("))
		{
			return keyFile.clone();
		}
		try
		{
			return canonical(keyEntryOf(text));
		}
		catch (IndexOutOfBoundsException | IllegalArgumentException malformed)
		{
			throw new IOException(
				"the Key entry of the key file is not an S-expression as gpg" + " writes one",
				malformed);
		}
	}

	private static String keyEntryOf(final String text) throws IOException
	{
		Matcher entry = KEY_ENTRY.matcher(text);
		if (!entry.find())
		{
			throw new IOException("the key file has no Key entry");
		}
		return CONTINUATION.matcher(entry.group(1)).replaceAll("");
	}

	private static byte[] canonical(final String entry) throws IOException
	{
		int position = skipWhitespace(entry, 0);
		if (entry.charAt(position) != '(')
		{
			throw new IOException("the Key entry of the key file is not a list");
		}
		ByteArrayOutputStream canonical = new ByteArrayOutputStream();
		int depth = 0;
		do
		{
			char next = entry.charAt(position);
			if (next == '(' || next == ')')
			{
				depth += next == '(' ? 1 : -1;
				canonical.write(next);
				position++;
			}
			else
			{
				position = value(entry, position, canonical);
			}
			position = skipWhitespace(entry, position);
		}
		while (depth > 0);
		return canonical.toByteArray();
	}

	private static int skipWhitespace(final String entry, final int from)
	{
		int position = from;
		while (position < entry.length() && WHITESPACE.indexOf(entry.charAt(position)) >= 0)
		{
			position++;
		}
		return position;
	}

	/** Writes the value that starts at the given position as its length and its bytes */
	private static int value(final String entry, final int from,
		final ByteArrayOutputStream canonical) throws IOException
	{
		ByteArrayOutputStream value = new ByteArrayOutputStream();
		char first = entry.charAt(from);
		int end;
		if (first == '"')
		{
			end = quoted(entry, from + 1, value);
		}
		else if (first == '#')
		{
			end = hex(entry, from + 1, value);
		}
		else
		{
			end = token(entry, from, value);
		}
		canonical.writeBytes((value.size() + ":").getBytes(StandardCharsets.US_ASCII));
		value.writeTo(canonical);
		return end;
	}

	private static int quoted(final String entry, final int from, final ByteArrayOutputStream value)
		throws IOException
	{
		int position = from;
		for (char next = entry.charAt(position); next != '"'; next = entry.charAt(position))
		{
			if (next == '\\')
			{
				position = escaped(entry, position + 1, value);
			}
			else
			{
				value.write(next);
				position++;
			}
		}
		return position + 1;
	}

	private static int escaped(final String entry, final int at, final ByteArrayOutputStream value)
		throws IOException
	{
		char escape = entry.charAt(at);
		if (escape == 'x')
		{
			value.write(HexFormat.fromHexDigits(entry, at + 1, at + 3));
			return at + 3;
		}
		int named = ESCAPE_NAMES.indexOf(escape);
		if (named < 0)
		{
			throw new IOException(
				"the Key entry of the key file has an escape gpg does not write, at " + at);
		}
		value.write(ESCAPED_BYTES.charAt(named));
		return at + 1;
	}

	private static int hex(final String entry, final int from, final ByteArrayOutputStream value)
	{
		int end = entry.indexOf('#', from);
		value.writeBytes(HexFormat.of().parseHex(entry, from, end));
		return end + 1;
	}

	private static int token(final String entry, final int from, final ByteArrayOutputStream value)
		throws IOException
	{
		int end = from;
		while (end < entry.length()
			&& (end == from ? TOKEN_START : TOKEN_PART).indexOf(entry.charAt(end)) >= 0)
		{
			end++;
		}
		if (end == from)
		{
			throw new IOException(
				"the Key entry of the key file has a value gpg does not write, at " + from);
		}
		value.writeBytes(entry.substring(from, end).getBytes(StandardCharsets.ISO_8859_1));
		return end;
	}
}
