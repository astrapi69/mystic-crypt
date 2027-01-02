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
package io.github.astrapi69.mystic.crypt.secret;

import java.util.Arrays;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Set;

/**
 * Counts what {@link SecretCopies#watch} showed a test
 */
public final class EmptiedCharacters
{

	private EmptiedCharacters()
	{
	}

	/**
	 * Counts the character arrays of a length that hold nothing any more, each array once
	 *
	 * @param shown
	 *            what {@link SecretCopies#watch} showed
	 * @param length
	 *            the length of the secret
	 * @return the number of arrays
	 */
	public static int count(final List<Object> shown, final int length)
	{
		Set<char[]> emptied = Collections.newSetFromMap(new IdentityHashMap<>());
		shown.stream().filter(char[].class::isInstance).map(char[].class::cast)
			.filter(copy -> Arrays.equals(new char[length], copy)).forEach(emptied::add);
		return emptied.size();
	}
}
