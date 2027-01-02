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
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.concurrent.Callable;

import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSignatureMade;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSigner;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;
import picocli.CommandLine.ArgGroup;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

/**
 * Makes a detached OpenPGP signature over a file ({@code <file>.asc}) with the key named by its
 * fingerprint, the counterpart of {@code verify-openpgp}. The exit code carries the result: 0 when
 * the signature was written, 1 when the named key cannot sign (the passphrase does not open it, it
 * is expired, revoked or not marked for signing, or the key file or GnuPG home does not hold it or
 * its secret part), with the reason on one line, and 2 when something else prevented signing, a
 * file that cannot be read for one.
 * <p>
 * {@code --in} may be given more than once, so that one passphrase signs several files, as a
 * release signs every plugin zip: each signature is written beside its file, and a line is printed
 * for each in the order given. Every file is looked for before the first is signed, and a
 * passphrase that does not open the key is found at the first file, so neither leaves a partial set
 * of signatures; a failure after that, a signature that cannot be written for one, ends the run,
 * and the signatures written before it stay, each complete on its own. {@code --signature} names
 * one signature and so takes one {@code --in}.
 * <p>
 * The key comes from a secret key file ({@code --secret-key}) or straight from a GnuPG home
 * ({@code --gnupg-home}), exactly one of the two.
 * <p>
 * The passphrase is read from standard input with {@code --passphrase-stdin}, or asked for in a
 * terminal without echoing it; there is no option that takes it as an argument.
 */
@Command(name = "sign-openpgp", mixinStandardHelpOptions = true, //
	versionProvider = ReleaseVersion.class, //
	description = "Make a detached OpenPGP signature (.asc) over a file, or over each of several, "
		+ "with the key named by its full fingerprint, as gpg --local-user '<fingerprint>!' "
		+ "--armor --detach-sign does; exit code 0 means written, 1 the key cannot sign, 2 an "
		+ "error before signing.")
public class SignOpenPgpCommand implements Callable<Integer>
{

	/** The passphrase of the secret key, never an argument */
	private static final SecretInput KEY_PASSPHRASE = new SecretInput("--passphrase-stdin",
		"key passphrase");

	/**
	 * Instantiates a new {@link SignOpenPgpCommand}.
	 * <p>
	 * Declared explicitly, and public, because picocli builds this subcommand reflectively through
	 * its default factory when {@link MysticCryptCli} dispatches to it; the class must therefore
	 * keep an accessible no-argument constructor.
	 */
	public SignOpenPgpCommand()
	{
	}

	@Option(names = "--in", required = true, //
		description = "The file to sign; given more than once, each file is signed with the one "
			+ "passphrase, its signature beside it.")
	List<File> in;

	@ArgGroup(exclusive = true, multiplicity = "1")
	KeySource keySource;

	/** Where the secret key is read from: exactly one of the two */
	public static class KeySource
	{

		/**
		 * Instantiates a new {@link KeySource}; picocli builds it reflectively, as it builds the
		 * command
		 */
		public KeySource()
		{
		}

		@Option(names = "--secret-key", required = true, //
			description = "A file with the secret key, as gpg --armor --export-secret-subkeys "
				+ "writes it.")
		File secretKey;

		@Option(names = "--gnupg-home", required = true, //
			description = "A GnuPG home that holds the key, ~/.gnupg for one: its certificate in "
				+ "pubring.kbx, its secret part in private-keys-v1.d. Nothing is exported.")
		File gnupgHome;
	}

	@Option(names = "--key", required = true, //
		description = "The full fingerprint of the key that signs, a primary key or a subkey.")
	String key;

	@Option(names = "--signature", //
		description = "Where the signature is written, with one --in only; <file>.asc when not "
			+ "given.")
	File signature;

	@Option(names = "--passphrase-stdin", //
		description = "Read the passphrase of the secret key from the first line of standard input; "
			+ "without it a terminal asks for it.")
	boolean passphraseFromStandardInput;

	@Override
	public Integer call()
	{
		try (SecretCopies copies = SecretCopies.open())
		{
			requireOneFileForASignature();
			requireFiles();
			char[] passphrase = copies.hold(KEY_PASSPHRASE.resolve(passphraseFromStandardInput));
			for (File file : in)
			{
				Path target = signatureOf(file);
				System.out.println(signedLine(target, sign(file.toPath(), target, passphrase)));
			}
			if (keySource.secretKey != null)
			{
				KeyFileWarning.report(keySource.secretKey);
			}
			return 0;
		}
		catch (GeneralSecurityException refused)
		{
			System.err.println(CliSupport.error(refused.getMessage()));
			return 1;
		}
		catch (IOException | IllegalArgumentException exception)
		{
			// exit code 2, not 1: whatever prevented signing before a key was asked must not look
			// like a key that cannot sign to a script that branches on the exit code
			System.err.println(CliSupport.error(exception.getMessage()));
			return 2;
		}
	}

	/** {@code --signature} names one signature, which cannot be the signature of several files */
	private void requireOneFileForASignature()
	{
		if (signature != null && in.size() > 1)
		{
			throw new IllegalArgumentException(
				"--signature names one signature, so it takes one --in, not " + in.size());
		}
	}

	/** Every file is looked for before the first is signed, so a missing one signs none */
	private void requireFiles() throws IOException
	{
		for (File file : in)
		{
			if (!Files.isRegularFile(file.toPath()))
			{
				throw new IOException(file + " is not a file");
			}
		}
	}

	private Path signatureOf(final File file)
	{
		return signature != null ? signature.toPath() : Path.of(file.getPath() + ".asc");
	}

	private OpenPgpSignatureMade sign(final Path file, final Path target, final char[] passphrase)
		throws IOException, GeneralSecurityException
	{
		return keySource.secretKey != null
			? OpenPgpSigner.signDetached(file, target, keySource.secretKey.toPath(), key,
				passphrase)
			: OpenPgpSigner.signDetachedFromGnuPgHome(file, target, keySource.gnupgHome.toPath(),
				key, passphrase);
	}

	/**
	 * The line for a signature written: where, by which key, the subkey when one signed, and the
	 * time the signature states, in UTC
	 *
	 * @param target
	 *            where the signature was written
	 * @param made
	 *            the answer of the signer
	 * @return the line to print
	 */
	static String signedLine(final Path target, final OpenPgpSignatureMade made)
	{
		StringBuilder line = new StringBuilder("signed: ")
			.append(CliSupport.printable(target.toString())).append(" by ")
			.append(made.primaryKeyFingerprint());
		if (made.signedBySubkey())
		{
			line.append(" (subkey ").append(made.signingKeyFingerprint()).append(')');
		}
		return line.append(", created ").append(made.created()).toString();
	}
}
