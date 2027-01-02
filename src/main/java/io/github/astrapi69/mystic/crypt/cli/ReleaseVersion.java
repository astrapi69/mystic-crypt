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
package io.github.astrapi69.mystic.crypt.cli;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

import picocli.CommandLine;

/**
 * Answers {@code --version} with the version of mystic-crypt this class was built for.
 * <p>
 * The version comes from a resource the build fills in, beside this class. The manifest would name
 * it only in this library's own jar: an application that merges its libraries into one jar has a
 * manifest of its own, which names the application's version, and a named module gives none at all.
 */
class ReleaseVersion implements CommandLine.IVersionProvider
{

	/** the resource the build writes the version into */
	private static final String FILLED_IN_BY_THE_BUILD = "release.properties";

	/**
	 * Instantiates a new {@link ReleaseVersion}; picocli does it for the command that is asked
	 */
	ReleaseVersion()
	{
	}

	@Override
	public String[] getVersion() throws IOException
	{
		Properties release = new Properties();
		try (
			InputStream filledIn = ReleaseVersion.class.getResourceAsStream(FILLED_IN_BY_THE_BUILD))
		{
			release.load(filledIn);
		}
		return new String[] { "mystic-crypt " + release.getProperty("version") };
	}
}
