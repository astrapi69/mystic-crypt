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
import java.time.Instant;
import java.util.concurrent.Callable;

import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpRevocationCertificates;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

/**
 * Makes the revocation certificate of a release key, to be kept apart from the key for the day its
 * secret part is lost or somebody else has it. The key itself is not revoked by this.
 * <p>
 * Exit codes: 0 the certificate was written, 1 the key cannot make one (the passphrase does not
 * open it, the file does not hold it or its secret part, or it is a subkey), 2 something else
 * prevented it, a file that is there already for one.
 */
@Command(name = "revocation-certificate", mixinStandardHelpOptions = true, //
	versionProvider = ReleaseVersion.class, //
	description = "Make the revocation certificate of a primary key, as gpg "
		+ "--generate-revocation does, and write it into a new file: whoever imports it ends the "
		+ "key for good, so keep it apart from the key. A colon in the file keeps it from being "
		+ "imported by accident. The key is not revoked by this, and its file stays as it is. Exit "
		+ "codes: 0 written, 1 the key cannot make one, 2 an error.")
public class ReleaseKeyRevocationCertificateCommand implements Callable<Integer>
{

	/** The passphrase of the primary key, never an argument */
	private static final SecretInput KEY_PASSPHRASE = new SecretInput("--passphrase-stdin",
		"primary key passphrase");

	/**
	 * Instantiates a new {@link ReleaseKeyRevocationCertificateCommand}.
	 * <p>
	 * Declared explicitly, and public, because picocli builds this subcommand reflectively through
	 * its default factory when {@link MysticCryptCli} dispatches to it; the class must therefore
	 * keep an accessible no-argument constructor.
	 */
	public ReleaseKeyRevocationCertificateCommand()
	{
	}

	@Option(names = "--secret-key", required = true, paramLabel = "FILE", //
		description = "The file with the primary key's secret part, as gpg --armor "
			+ "--export-secret-keys writes it. It is only read.")
	File secretKey;

	@Option(names = "--key", required = true, paramLabel = "FINGERPRINT", //
		description = "The full fingerprint of the primary key.")
	String key;

	@Option(names = "--out", required = true, paramLabel = "FILE", //
		description = "The new file for the revocation certificate. A file that is there is never "
			+ "overwritten.")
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
			Instant made = OpenPgpRevocationCertificates.make(secretKey.toPath(), key, out.toPath(),
				passphrase);
			System.out.println("written: " + CliSupport.printable(out.toString())
				+ " holds the revocation certificate of the key " + CliSupport.printable(key)
				+ ", made at " + made + "; the key is not revoked");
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
