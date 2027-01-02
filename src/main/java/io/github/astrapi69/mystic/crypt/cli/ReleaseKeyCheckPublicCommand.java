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

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.concurrent.Callable;

import io.github.astrapi69.mystic.crypt.gnupg.GnuPgHome;
import io.github.astrapi69.mystic.crypt.gnupg.KeyDifference;
import io.github.astrapi69.mystic.crypt.gnupg.PublicKeyComparison;
import io.github.astrapi69.mystic.crypt.gnupg.PublicKeys;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

/**
 * Compares the public key of a release key with the copy others get, the answer of a key server for
 * one: whether it holds every subkey, with the expiry and the revocation the home knows.
 * <p>
 * Exit codes: 0 the copy is up to date, 1 it differs or the home does not hold the key, 2 the home
 * or the copy cannot be read.
 */
@Command(name = "check-public", mixinStandardHelpOptions = true, //
	versionProvider = ReleaseVersion.class, //
	description = "Compare the public key a GnuPG home holds with the copy others get, the "
		+ "answer of a key server for one: its subkeys, their expiry, their revocation and the "
		+ "user IDs. Connects to nothing. Exit codes: 0 the copy is up to date, 1 it differs or "
		+ "the key is not in the home, 2 an error.")
public class ReleaseKeyCheckPublicCommand implements Callable<Integer>
{

	/**
	 * Instantiates a new {@link ReleaseKeyCheckPublicCommand}.
	 * <p>
	 * Declared explicitly, and public, because picocli builds this subcommand reflectively through
	 * its default factory when {@link MysticCryptCli} dispatches to it; the class must therefore
	 * keep an accessible no-argument constructor.
	 */
	public ReleaseKeyCheckPublicCommand()
	{
	}

	@Option(names = "--home", paramLabel = "DIR", description = "The GnuPG home to read "
		+ "(default: GNUPGHOME, else ~/.gnupg).")
	Path home;

	@Option(names = "--key", required = true, paramLabel = "FINGERPRINT", //
		description = "The full fingerprint of the primary key or of one of its subkeys.")
	String key;

	@Option(names = "--published", required = true, paramLabel = "FILE", //
		description = "The copy others get, armored or binary; - reads it from standard input.")
	File published;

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
			PublicKeyComparison comparison = PublicKeys.compare(certificate.get(),
				CliSupport.readData(published));
			System.out.println(readable(comparison));
			return comparison.isUpToDate() ? 0 : 1;
		}
		catch (InvalidKeyException another)
		{
			System.err.println(CliSupport.error(another.getMessage()));
			return 1;
		}
		catch (IOException | IllegalArgumentException exception)
		{
			System.err.println(CliSupport.error(exception.getMessage()));
			return 2;
		}
	}

	/** The verdict, then one line per difference */
	static String readable(final PublicKeyComparison comparison)
	{
		StringBuilder report = new StringBuilder(
			comparison.isUpToDate() ? "up to date: " : "differs: ").append("the published copy of ")
				.append(comparison.fingerprint());
		for (KeyDifference difference : comparison.differences())
		{
			report.append("\n  ").append(lineOf(difference));
		}
		for (String userId : comparison.userIdsNotPublished())
		{
			report.append("\n  does not hold the user ID ").append(CliSupport.printable(userId));
		}
		return report.toString();
	}

	private static String lineOf(final KeyDifference difference)
	{
		String name = (difference.primary() ? "the primary key " : "the subkey ")
			+ difference.fingerprint();
		return switch (difference.kind())
		{
			case NOT_PUBLISHED -> "does not hold " + name;
			case ANOTHER_EXPIRY -> "says that " + name + " expires "
				+ dayOrNever(difference.there()) + ", the home says "
				+ dayOrNever(difference.here());
			case REVOCATION_NOT_PUBLISHED -> "does not say that " + name + " is revoked since "
				+ dayOf(difference.here());
			case REVOKED_ONLY_THERE -> "says that " + name + " is revoked since "
				+ dayOf(difference.there()) + ", the home does not";
			case WIDER_REVOCATION_NOT_PUBLISHED -> "says that " + name + " is revoked since "
				+ dayOf(difference.there()) + ", the home says that nothing it ever signed counts";
			case WIDER_REVOCATION_ONLY_THERE -> "says that nothing " + name
				+ " ever signed counts, the home only that it is revoked since "
				+ dayOf(difference.here());
			case NOT_KNOWN_HERE -> "holds " + name + ", which the home does not";
		};
	}

	private static String dayOrNever(final Instant time)
	{
		return time == null ? "never" : dayOf(time).toString();
	}

	private static LocalDate dayOf(final Instant time)
	{
		return LocalDate.ofInstant(time, ZoneOffset.UTC);
	}
}
