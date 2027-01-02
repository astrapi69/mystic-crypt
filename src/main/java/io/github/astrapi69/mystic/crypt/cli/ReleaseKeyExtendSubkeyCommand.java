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
import java.security.GeneralSecurityException;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.concurrent.Callable;

import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyExpiries;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyExtended;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

/**
 * Extends the expiry of a subkey of a release key and writes the public key with the new expiry
 * into a file of its own. The primary key is read from its secret key file, the offline copy for
 * one, which stays as it is.
 * <p>
 * Exit codes: 0 the new expiry was written, 1 the subkey cannot be extended (the passphrase does
 * not open the primary key, a file does not hold the key or its secret part, or the subkey is
 * revoked, never expires or expires later already), 2 something else prevented it, a file that is
 * there already for one.
 */
@Command(name = "extend-subkey", mixinStandardHelpOptions = true, //
	versionProvider = ReleaseVersion.class, //
	description = "Extend the expiry of a subkey and write the public key with the new expiry "
		+ "into a new file. The subkey stays the same, so a copy of its secret part, on a build "
		+ "server for one, goes on signing. A subkey that has expired already can be extended "
		+ "too. The files read and every GnuPG home stay as they are; gpg --import takes the new "
		+ "file. Exit codes: 0 written, 1 the subkey cannot be extended, 2 an error.")
public class ReleaseKeyExtendSubkeyCommand implements Callable<Integer>
{

	/** The passphrase of the primary key, never an argument */
	private static final SecretInput KEY_PASSPHRASE = new SecretInput("--passphrase-stdin",
		"primary key passphrase");

	/**
	 * Instantiates a new {@link ReleaseKeyExtendSubkeyCommand}.
	 * <p>
	 * Declared explicitly, and public, because picocli builds this subcommand reflectively through
	 * its default factory when {@link MysticCryptCli} dispatches to it; the class must therefore
	 * keep an accessible no-argument constructor.
	 */
	public ReleaseKeyExtendSubkeyCommand()
	{
	}

	@Option(names = "--secret-key", required = true, paramLabel = "FILE", //
		description = "The file with the primary key's secret part, as gpg --armor "
			+ "--export-secret-keys writes it. It is only read.")
	File secretKey;

	@Option(names = "--certificate", required = true, paramLabel = "FILE", //
		description = "The file with the public key that holds the subkey, as gpg --armor "
			+ "--export writes it. It is only read.")
	File certificate;

	@Option(names = "--subkey", required = true, paramLabel = "FINGERPRINT", //
		description = "The full fingerprint of the subkey to extend.")
	String subkey;

	@Option(names = "--expires", required = true, paramLabel = "DATE", //
		description = "The day the subkey expires from now on, for example 2030-12-31, at 00:00 "
			+ "UTC. It is later than the day it expires now.")
	LocalDate expires;

	@Option(names = "--out", required = true, paramLabel = "FILE", //
		description = "The new file for the public key with the new expiry. A file that is there "
			+ "is never overwritten.")
	File out;

	@Option(names = "--passphrase-stdin", //
		description = "Read the passphrase of the primary key from the first line of standard "
			+ "input; without it a terminal asks for it.")
	boolean passphraseFromStandardInput;

	@Override
	public Integer call()
	{
		try (SecretCopies copies = SecretCopies.open())
		{
			char[] passphrase = copies.hold(KEY_PASSPHRASE.resolve(passphraseFromStandardInput));
			OpenPgpSubkeyExtended extended = OpenPgpSubkeyExpiries.extend(secretKey.toPath(),
				certificate.toPath(), subkey, expires.atStartOfDay(ZoneOffset.UTC).toInstant(),
				out.toPath(), passphrase);
			System.out.println("extended: " + CliSupport.printable(out.toString())
				+ " holds the public key " + extended.primaryKeyFingerprint() + " with its subkey "
				+ extended.subkeyFingerprint() + ", which expires " + extended.expires()
				+ " instead of " + extended.previousExpiry());
			KeyFileWarning.report(secretKey);
			return 0;
		}
		catch (GeneralSecurityException refused)
		{
			System.err.println(CliSupport.error(refused.getMessage()));
			return 1;
		}
		catch (IOException | IllegalArgumentException exception)
		{
			System.err.println(CliSupport.error(exception.getMessage()));
			return 2;
		}
	}
}
