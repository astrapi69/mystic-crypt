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
import java.util.concurrent.Callable;

import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyRevocations;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyRevoked;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

/**
 * Revokes a subkey of a release key as superseded and writes the public key with the revocation
 * into a file of its own. The primary key is read from its secret key file, the offline copy for
 * one, which stays as it is.
 * <p>
 * Exit codes: 0 the revocation was written, 1 the subkey cannot be revoked (the passphrase does not
 * open the primary key, a file does not hold the key or its secret part, or the subkey is revoked
 * already), 2 something else prevented it, a file that is there already for one.
 */
@Command(name = "revoke-subkey", mixinStandardHelpOptions = true, //
	description = "Revoke a subkey another one has taken the place of, with the reason "
		+ "superseded, and write the public key with the revocation into a new file. What the "
		+ "subkey signed before still counts. Not for a subkey whose secret part somebody else "
		+ "may have: that needs another reason. The files read and every GnuPG home stay as they "
		+ "are; gpg --import takes the new file. Exit codes: 0 written, 1 the subkey cannot be "
		+ "revoked, 2 an error.")
public class ReleaseKeyRevokeSubkeyCommand implements Callable<Integer>
{

	/** The passphrase of the primary key, never an argument */
	private static final SecretInput KEY_PASSPHRASE = new SecretInput("--passphrase-stdin",
		"primary key passphrase");

	/**
	 * Instantiates a new {@link ReleaseKeyRevokeSubkeyCommand}.
	 * <p>
	 * Declared explicitly, and public, because picocli builds this subcommand reflectively through
	 * its default factory when {@link MysticCryptCli} dispatches to it; the class must therefore
	 * keep an accessible no-argument constructor.
	 */
	public ReleaseKeyRevokeSubkeyCommand()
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
		description = "The full fingerprint of the subkey to revoke.")
	String subkey;

	@Option(names = "--out", required = true, paramLabel = "FILE", //
		description = "The new file for the public key with the revocation. A file that is there "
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
			OpenPgpSubkeyRevoked revoked = OpenPgpSubkeyRevocations.revokeSuperseded(
				secretKey.toPath(), certificate.toPath(), subkey, out.toPath(), passphrase);
			System.out.println("revoked: " + CliSupport.printable(out.toString())
				+ " holds the public key " + revoked.primaryKeyFingerprint() + " with its subkey "
				+ revoked.subkeyFingerprint() + " revoked as superseded at " + revoked.revoked());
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
