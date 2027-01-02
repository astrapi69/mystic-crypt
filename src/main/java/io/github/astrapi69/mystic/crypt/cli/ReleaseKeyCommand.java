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

import picocli.CommandLine;
import picocli.CommandLine.Command;

/**
 * The {@code release-key} command group for an OpenPGP release key, with Bouncy Castle and never
 * through gpg: {@code status} reads the state of a key, {@code add-subkey} makes a signing subkey,
 * {@code extend-subkey} extends the expiry of one, {@code revoke-subkey} revokes one,
 * {@code copy-secret} copies single secret keys, {@code revocation-certificate} makes the
 * revocation certificate of the primary key, {@code export-public} writes the public key, each into
 * a file of its own, and {@code check-public} compares that key with the copy others get. No
 * subcommand writes into a GnuPG home.
 */
@Command(name = "release-key", mixinStandardHelpOptions = true, //
	versionProvider = ReleaseVersion.class, //
	description = "Read the state of an OpenPGP release key, make a signing subkey for it, extend "
		+ "or revoke one, copy single secret keys, make its revocation certificate, write the "
		+ "public key into a file and compare it with the copy others get, with Bouncy Castle: "
		+ "nothing is written to a GnuPG home and gpg is never run.", //
	subcommands = { ReleaseKeyStatusCommand.class, ReleaseKeyAddSubkeyCommand.class,
			ReleaseKeyExtendSubkeyCommand.class, ReleaseKeyRevokeSubkeyCommand.class,
			ReleaseKeyCopySecretCommand.class, ReleaseKeyRevocationCertificateCommand.class,
			ReleaseKeyExportPublicCommand.class, ReleaseKeyCheckPublicCommand.class })
public class ReleaseKeyCommand implements Runnable
{

	/**
	 * Instantiates a new {@link ReleaseKeyCommand}.
	 * <p>
	 * Declared explicitly, and public, because picocli builds this subcommand reflectively through
	 * its default factory when {@link MysticCryptCli} dispatches to it; the class must therefore
	 * keep an accessible no-argument constructor.
	 */
	public ReleaseKeyCommand()
	{
	}

	@Override
	public void run()
	{
		CommandLine.usage(this, System.out);
	}
}
