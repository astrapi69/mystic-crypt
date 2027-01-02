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
import java.util.List;
import java.util.concurrent.Callable;

import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSecretKeyCopies;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSecretKeysCopied;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

/**
 * Copies single keys of a release key into a file of their own under a passphrase of their own: the
 * primary key for an offline medium, or the signing subkey alone for a build server. The file read
 * stays as it is.
 * <p>
 * Exit codes: 0 the copy was written, 1 a named key cannot be copied (the passphrase does not open
 * it, or the file does not hold it or its secret part), 2 something else prevented it, a file that
 * is there already for one.
 */
@Command(name = "copy-secret", mixinStandardHelpOptions = true, //
	versionProvider = ReleaseVersion.class, //
	description = "Copy the named keys of a secret key file into a new file under a passphrase of "
		+ "its own: the primary key for an offline medium, or one signing subkey for a build "
		+ "server. A primary key that is not named is only a stub in the copy, and a subkey that "
		+ "is not named is not in it. The file read and every GnuPG home stay as they are; gpg "
		+ "--import takes the copy. Exit codes: 0 written, 1 a named key cannot be copied, 2 an "
		+ "error.")
public class ReleaseKeyCopySecretCommand implements Callable<Integer>
{

	private static final String STDIN_FLAG = "--passphrase-stdin";

	/** The passphrase that opens the keys, never an argument */
	private static final SecretInput KEY_PASSPHRASE = new SecretInput(STDIN_FLAG,
		"passphrase of the secret key");

	/** The passphrase the copy gets, never an argument */
	private static final SecretInput COPY_PASSPHRASE = new SecretInput(STDIN_FLAG,
		"passphrase of the copy");

	/**
	 * Instantiates a new {@link ReleaseKeyCopySecretCommand}.
	 * <p>
	 * Declared explicitly, and public, because picocli builds this subcommand reflectively through
	 * its default factory when {@link MysticCryptCli} dispatches to it; the class must therefore
	 * keep an accessible no-argument constructor.
	 */
	public ReleaseKeyCopySecretCommand()
	{
	}

	@Option(names = "--secret-key", required = true, paramLabel = "FILE", //
		description = "The file with the secret keys, as gpg --armor --export-secret-keys writes "
			+ "it. It is only read.")
	File secretKey;

	@Option(names = "--certificate", paramLabel = "FILE", //
		description = "The public key, as gpg --armor --export writes it, when it says more than "
			+ "the secret key file: the later expiry extend-subkey gave a subkey, for one. The "
			+ "copy then says it too. It is only read.")
	File certificate;

	@Option(names = "--key", required = true, paramLabel = "FINGERPRINT", //
		description = "The full fingerprint of a key to copy, the primary key or a subkey. Given "
			+ "more than once, the copy holds each of them; they belong to one primary key.")
	List<String> keys;

	@Option(names = "--out", required = true, paramLabel = "FILE", //
		description = "The new file for the copy, readable for you alone. A file that is there is "
			+ "never overwritten.")
	File out;

	@Option(names = "--same-passphrase", //
		description = "Protect the copy with the passphrase that opens the keys, instead of one of "
			+ "its own.")
	boolean samePassphrase;

	@Option(names = STDIN_FLAG, //
		description = "Read the passphrase that opens the keys from the first line of standard "
			+ "input, and the passphrase of the copy from the second; without it a terminal asks "
			+ "for both.")
	boolean passphraseFromStandardInput;

	@Override
	public Integer call()
	{
		try (SecretCopies copies = SecretCopies.open())
		{
			char[] passphrase = copies.hold(KEY_PASSPHRASE.resolve(passphraseFromStandardInput));
			char[] copyPassphrase = samePassphrase
				? passphrase
				: copies.hold(COPY_PASSPHRASE.resolveNew(passphraseFromStandardInput));
			OpenPgpSecretKeysCopied copied = certificate == null
				? OpenPgpSecretKeyCopies.copy(secretKey.toPath(), keys, out.toPath(), passphrase,
					copyPassphrase)
				: OpenPgpSecretKeyCopies.copy(secretKey.toPath(), certificate.toPath(), keys,
					out.toPath(), passphrase, copyPassphrase);
			System.out.println("copied: " + CliSupport.printable(out.toString()) + " holds "
				+ String.join(", ", copied.copiedFingerprints()) + " of the primary key "
				+ copied.primaryKeyFingerprint());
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
