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
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;

import io.github.astrapi69.mystic.crypt.gnupg.GnuPgHome;
import io.github.astrapi69.mystic.crypt.gnupg.KeyRingState;
import io.github.astrapi69.mystic.crypt.gnupg.KeyState;
import io.github.astrapi69.mystic.crypt.gnupg.MediumKey;
import io.github.astrapi69.mystic.crypt.gnupg.MediumState;
import io.github.astrapi69.mystic.crypt.gnupg.OfflineMedium;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

/**
 * Prints what a GnuPG home holds: every key with its use, algorithm, creation, expiry, whether its
 * secret part is in the home or offline and, for a revoked one, since when it does not count any
 * more, and for every primary key whether gpg keeps a revocation certificate that verifies against
 * it.
 * <p>
 * Exit codes: 0 the home was read (and the key named with {@code --key} is in it), 1 the named key
 * is not in the home, 2 the home cannot be read.
 */
@Command(name = "status", mixinStandardHelpOptions = true, //
	versionProvider = ReleaseVersion.class, //
	description = "Show the keys of a GnuPG home: use, expiry, whether each secret part is here "
		+ "or offline and since when a key is revoked, and the revocation certificate; with "
		+ "--medium also what an offline medium "
		+ "holds of the key. Reads only. Exit codes: 0 read, 1 the key named with --key is not "
		+ "in the home, 2 the home or a medium cannot be read.")
public class ReleaseKeyStatusCommand implements Callable<Integer>
{

	/**
	 * Instantiates a new {@link ReleaseKeyStatusCommand}.
	 * <p>
	 * Declared explicitly, and public, because picocli builds this subcommand reflectively through
	 * its default factory when {@link MysticCryptCli} dispatches to it; the class must therefore
	 * keep an accessible no-argument constructor.
	 */
	public ReleaseKeyStatusCommand()
	{
	}

	@Option(names = "--home", paramLabel = "DIR", description = "The GnuPG home to read "
		+ "(default: GNUPGHOME, else ~/.gnupg).")
	Path home;

	@Option(names = "--key", paramLabel = "FINGERPRINT", description = "Show only this "
		+ "certificate: the fingerprint or the long key id of its primary key.")
	String key;

	@Option(names = "--json", description = "Print the same facts as JSON, for scripts.")
	boolean json;

	@Option(names = "--medium", paramLabel = "DIR", description = "Also read an offline medium "
		+ "the key was copied to: which copies are there, whether the secret copy holds the "
		+ "primary key or only a stub, and whether the revocation certificate verifies. May be "
		+ "given more than once.")
	List<Path> media = new ArrayList<>();

	@Override
	public Integer call()
	{
		Path gnuPgHome = ReleaseKeyHome.of(home);
		List<KeyRingState> certificates;
		try
		{
			certificates = GnuPgHome.read(gnuPgHome);
		}
		catch (IOException unreadable)
		{
			System.err.println(CliSupport
				.error("cannot read the GnuPG home " + gnuPgHome + ": " + unreadable.getMessage()));
			return 2;
		}
		if (key != null)
		{
			Optional<KeyRingState> found = GnuPgHome.find(certificates, key);
			if (found.isEmpty())
			{
				System.err.println(ReleaseKeyHome.notIn(gnuPgHome, key));
				return 1;
			}
			certificates = List.of(found.get());
		}
		List<MediumState> mediumStates = new ArrayList<>();
		for (Path medium : media)
		{
			try
			{
				mediumStates.add(OfflineMedium.read(medium));
			}
			catch (IOException unreadable)
			{
				System.err.println(CliSupport.error(
					"cannot read the offline medium " + medium + ": " + unreadable.getMessage()));
				return 2;
			}
		}
		System.out.println(json
			? ReleaseKeyJson.of(gnuPgHome, certificates, mediumStates)
			: readable(gnuPgHome, certificates, mediumStates, LocalDate.now(ZoneOffset.UTC)));
		return 0;
	}

	static String readable(final Path gnuPgHome, final List<KeyRingState> certificates,
		final List<MediumState> mediumStates, final LocalDate today)
	{
		StringBuilder report = new StringBuilder(readable(gnuPgHome, certificates, today));
		for (MediumState medium : mediumStates)
		{
			report.append("\n\n").append(readable(medium, today));
		}
		return report.toString();
	}

	/**
	 * The lines of one offline medium: per key its long id and fingerprint, what the secret copy
	 * holds, whether the public copy and a valid revocation certificate are there, and the expiry.
	 * A key none of whose copies could be read names no fingerprint, and its expiry is unknown: no
	 * expiry was read, which is not the same as a key that never expires
	 */
	static String readable(final MediumState medium, final LocalDate today)
	{
		StringBuilder report = new StringBuilder();
		report.append("Offline medium ").append(medium.folder()).append(": ")
			.append(medium.keys().size()).append(" key(s), owner trust ")
			.append(medium.ownerTrust() ? "present" : "missing");
		for (MediumKey key : medium.keys())
		{
			boolean nothingRead = key.fingerprint().isEmpty();
			report.append("\n  ").append(String.format(
				"%s  %s  secret %-10s  public copy %-3s  revocation certificate %-9s  expires %s",
				key.keyId(), nothingRead ? "(unreadable)" : key.fingerprint(),
				key.secret().name().toLowerCase(), key.publicCopy() ? "yes" : "no",
				key.revocationCertificate().name().toLowerCase().replace('_', ' '),
				nothingRead ? "unknown" : expiryOf(key.expires(), today)));
		}
		return report.toString();
	}

	/**
	 * The readable report: the home, then per certificate its user ID, one line per key and the
	 * revocation certificate
	 */
	static String readable(final Path gnuPgHome, final List<KeyRingState> certificates,
		final LocalDate today)
	{
		StringBuilder report = new StringBuilder();
		report.append("GnuPG home ").append(gnuPgHome).append(": ").append(certificates.size())
			.append(" certificate(s)\n");
		for (KeyRingState certificate : certificates)
		{
			report.append('\n').append(certificate.fingerprint()).append("  ")
				.append(CliSupport.printable(certificate.userId())).append('\n');
			for (KeyState keyState : certificate.keys())
			{
				report.append("  ").append(lineOf(keyState, today)).append('\n');
			}
			report.append("  revocation certificate: ")
				.append(certificate.revocationCertificate().name().toLowerCase().replace('_', ' '));
			report.append('\n');
		}
		return report.toString().stripTrailing();
	}

	private static String lineOf(final KeyState keyState, final LocalDate today)
	{
		String line = String.format("%-7s  %s  %-9s  %-6s  created %s  expires %-18s  secret %s",
			keyState.primary() ? "primary" : "subkey", keyState.fingerprint(), keyState.algorithm(),
			"[" + keyState.usage() + "]", dayOf(keyState.created()),
			expiryOf(keyState.expires(), today), keyState.secret().name().toLowerCase());
		return line + revocationOf(keyState);
	}

	private static String revocationOf(final KeyState keyState)
	{
		if (keyState.revoked() == null)
		{
			return "";
		}
		String revocation = "  revoked " + dayOf(keyState.revoked());
		return keyState.revokedForEverythingSigned()
			? revocation + ", nothing it signed counts"
			: revocation;
	}

	private static String expiryOf(final Instant expires, final LocalDate today)
	{
		if (expires == null)
		{
			return "never";
		}
		LocalDate day = dayOf(expires);
		return day.isBefore(today) ? "expired " + day : day.toString();
	}

	private static LocalDate dayOf(final Instant instant)
	{
		return LocalDate.ofInstant(instant, ZoneOffset.UTC);
	}
}
