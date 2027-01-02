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
import java.nio.file.Path;
import java.util.Optional;
import java.util.concurrent.Callable;

import io.github.astrapi69.mystic.crypt.gnupg.GnuPgHome;
import io.github.astrapi69.mystic.crypt.gnupg.PublicKeys;
import io.github.astrapi69.mystic.crypt.io.OwnersFile;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

/**
 * Writes the public key of a release key, with its subkeys and their revocations, into a file of
 * its own: for an offline medium, or to be published.
 * <p>
 * Exit codes: 0 written, 1 the home does not hold the key, 2 the home cannot be read or the file
 * cannot be written, one that is there already for one.
 */
@Command(name = "export-public", mixinStandardHelpOptions = true, //
	versionProvider = ReleaseVersion.class, //
	description = "Write the public key a GnuPG home holds into a new file, as gpg --armor "
		+ "--export does. Exit codes: 0 written, 1 the key is not in the home, 2 an error.")
public class ReleaseKeyExportPublicCommand implements Callable<Integer>
{

	/**
	 * Instantiates a new {@link ReleaseKeyExportPublicCommand}.
	 * <p>
	 * Declared explicitly, and public, because picocli builds this subcommand reflectively through
	 * its default factory when {@link MysticCryptCli} dispatches to it; the class must therefore
	 * keep an accessible no-argument constructor.
	 */
	public ReleaseKeyExportPublicCommand()
	{
	}

	@Option(names = "--home", paramLabel = "DIR", description = "The GnuPG home to read "
		+ "(default: GNUPGHOME, else ~/.gnupg).")
	Path home;

	@Option(names = "--key", required = true, paramLabel = "FINGERPRINT", //
		description = "The full fingerprint of the primary key or of one of its subkeys.")
	String key;

	@Option(names = "--out", required = true, paramLabel = "FILE", //
		description = "The new file for the public key. A file that is there is never "
			+ "overwritten.")
	Path out;

	@Override
	public Integer call()
	{
		Path gnuPgHome = ReleaseKeyHome.of(home);
		try
		{
			Optional<byte[]> certificate = GnuPgHome.certificateOf(gnuPgHome, key);
			if (certificate.isEmpty())
			{
				System.err.println(ReleaseKeyHome.notIn(gnuPgHome, key));
				return 1;
			}
			OwnersFile.writeNew(out, PublicKeys.armored(certificate.get()));
			System.out.println(
				"written: " + CliSupport.printable(out.toString()) + " holds the public key as "
					+ CliSupport.printable(gnuPgHome.toString()) + " has it");
			return 0;
		}
		catch (IOException exception)
		{
			System.err.println(CliSupport.error(exception.getMessage()));
			return 2;
		}
	}
}
