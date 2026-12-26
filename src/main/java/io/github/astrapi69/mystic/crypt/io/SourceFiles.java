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
package io.github.astrapi69.mystic.crypt.io;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;

/**
 * The files that are read to write another one, such as a file that is encrypted.
 */
public final class SourceFiles
{

	private SourceFiles()
	{
	}

	/**
	 * Refuses a target that is the source itself, under whatever name. Opening such a target for
	 * writing empties the source before it is read
	 *
	 * @param source
	 *            the file to read
	 * @param target
	 *            the file to write
	 * @throws IllegalArgumentException
	 *             if both are the same file, which stays as it is
	 * @throws IOException
	 *             if the file system cannot tell whether they are
	 */
	public static void refuseAsTarget(final File source, final File target) throws IOException
	{
		if (source.exists() && target.exists()
			&& Files.isSameFile(source.toPath(), target.toPath()))
		{
			throw new IllegalArgumentException(
				source + " is both the file to read and the file to write, which would destroy it:"
					+ " give another target file");
		}
	}
}
