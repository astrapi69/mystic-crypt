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
package io.github.astrapi69.mystic.crypt.openpgp;

/**
 * What a signature over a file covers, and with it what "valid" says about the file. A valid binary
 * signature says the file is byte for byte the one that was signed; a valid text signature says
 * less.
 */
public enum OpenPgpSignatureKind
{

	/**
	 * A binary signature (OpenPGP signature type 0x00), made over the bytes of the file: the file
	 * is byte for byte the one that was signed
	 */
	BINARY("a binary signature"),

	/**
	 * A text signature (OpenPGP signature type 0x01), made over the text with every line ending
	 * read as the same: the file holds the text that was signed, and may differ from the signed
	 * file in its line endings
	 */
	TEXT("a text signature, which does not cover line endings"),

	/**
	 * Any other OpenPGP signature, over a key or a user ID for example. It is no signature over a
	 * file and never valid as one
	 */
	NOT_OVER_A_FILE("not a signature over a file");

	private final String words;

	OpenPgpSignatureKind(final String words)
	{
		this.words = words;
	}

	/**
	 * The kind in a few words, as a line of output names it
	 *
	 * @return for example {@code a binary signature}
	 */
	public String inWords()
	{
		return words;
	}
}
