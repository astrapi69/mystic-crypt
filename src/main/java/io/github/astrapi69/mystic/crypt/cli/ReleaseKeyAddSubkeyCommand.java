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

import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSigningSubkeys;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyMade;
import io.github.astrapi69.mystic.crypt.openpgp.signing.SigningSubkeyAlgorithm;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

/**
 * Makes a signing subkey for a release key and writes it into a file of its own. The primary key is
 * read from its secret key file, the offline copy for one, which stays as it is.
 * <p>
 * Exit codes: 0 the subkey was written, 1 the named primary key cannot bind one (the passphrase
 * does not open it, it is expired or revoked, or the file does not hold it or its secret part), 2
 * something else prevented it, a file that is there already for one.
 */
@Command(name = "add-subkey", mixinStandardHelpOptions = true, //
	versionProvider = ReleaseVersion.class, //
	description = "Make a subkey that signs, bind it to the primary key and write it into a file "
		+ "of its own, as gpg --export-secret-subkeys '<fingerprint>!' writes one: the primary "
		+ "key is only a stub there. The primary key's file and every GnuPG home stay as they "
		+ "are; gpg --import takes the new file. Exit codes: 0 written, 1 the primary key cannot "
		+ "bind a subkey, 2 an error.")
public class ReleaseKeyAddSubkeyCommand implements Callable<Integer>
{

	/** The passphrase of the primary key, never an argument */
	private static final SecretInput KEY_PASSPHRASE = new SecretInput("--passphrase-stdin",
		"primary key passphrase");

	/**
	 * Instantiates a new {@link ReleaseKeyAddSubkeyCommand}.
	 * <p>
	 * Declared explicitly, and public, because picocli builds this subcommand reflectively through
	 * its default factory when {@link MysticCryptCli} dispatches to it; the class must therefore
	 * keep an accessible no-argument constructor.
	 */
	public ReleaseKeyAddSubkeyCommand()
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
		description = "The new file for the subkey, readable for you alone. A file that is there "
			+ "is never overwritten.")
	File out;

	@Option(names = "--expires", required = true, paramLabel = "DATE", //
		description = "The day the subkey expires, for example 2028-12-31, at 00:00 UTC.")
	LocalDate expires;

	@Option(names = "--algorithm", defaultValue = "rsa4096", //
		description = "The algorithm of the subkey: rsa4096 or ed25519 (default: ${DEFAULT-VALUE}).")
	String algorithm;

	@Option(names = "--passphrase-stdin", //
		description = "Read the passphrase of the primary key from the first line of standard "
			+ "input; without it a terminal asks for it. The subkey gets the same passphrase.")
	boolean passphraseFromStandardInput;

	@Override
	public Integer call()
	{
		try (SecretCopies copies = SecretCopies.open())
		{
			SigningSubkeyAlgorithm subkeyAlgorithm = SigningSubkeyAlgorithm.named(algorithm);
			char[] passphrase = copies.hold(KEY_PASSPHRASE.resolve(passphraseFromStandardInput));
			OpenPgpSubkeyMade made = OpenPgpSigningSubkeys.make(secretKey.toPath(), key,
				out.toPath(), subkeyAlgorithm, expires.atStartOfDay(ZoneOffset.UTC).toInstant(),
				passphrase);
			System.out.println(madeLine(made));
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

	private String madeLine(final OpenPgpSubkeyMade made)
	{
		return "made: " + CliSupport.printable(out.toString()) + " holds the signing subkey "
			+ made.subkeyFingerprint() + " (" + made.algorithm().gpgName() + ") of "
			+ made.primaryKeyFingerprint() + ", created " + made.created() + ", expires "
			+ made.expires();
	}
}
