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

import java.nio.file.Path;

import io.github.astrapi69.mystic.crypt.gnupg.GnuPgHome;

/**
 * The GnuPG home the commands below {@code release-key} read
 */
final class ReleaseKeyHome
{

	private ReleaseKeyHome()
	{
	}

	/**
	 * The home a command reads
	 *
	 * @param named
	 *            the home named with {@code --home}, null when none is
	 * @return the home, without a name the one gpg uses
	 */
	static Path of(final Path named)
	{
		return named != null
			? named
			: GnuPgHome.defaultHome(System.getenv(), System.getProperty("user.home"));
	}

	/**
	 * The error line for a key that is not in the home
	 *
	 * @param home
	 *            the home
	 * @param key
	 *            the key as it was named
	 * @return the line to print
	 */
	static String notIn(final Path home, final String key)
	{
		return CliSupport.error("the key " + key + " is not in " + home);
	}
}
