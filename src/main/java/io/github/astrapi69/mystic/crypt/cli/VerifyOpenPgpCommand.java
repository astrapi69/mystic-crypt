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
import java.util.concurrent.Callable;

import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatureCheck;
import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatures;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

/**
 * Verifies a detached OpenPGP signature over a file ({@code <file>.asc}) against a public key or a
 * KEYS file. The exit code carries the result: 0 when the signature is valid for one of the given
 * keys, 1 when it is not, with the reason on one line. An error that prevents the check altogether
 * - an unreadable file, a signature file without a signature, a key file without a key - exits with
 * 2, so it can never be mistaken for a signature that is not valid.
 * <p>
 * Valid is not trusted: the command says which key signed, and whether to believe that key is the
 * choice of whoever names the key file.
 */
@Command(name = "verify-openpgp", mixinStandardHelpOptions = true, //
	description = "Verify a detached OpenPGP signature (.asc) over a file against a public key or "
		+ "a KEYS file; exit code 0 means valid, 1 not valid, 2 an error before verification. "
		+ "It says which key signed, never whether that key is to be trusted.")
public class VerifyOpenPgpCommand implements Callable<Integer>
{

	/**
	 * Instantiates a new {@link VerifyOpenPgpCommand}.
	 * <p>
	 * Declared explicitly, and public, because picocli builds this subcommand reflectively through
	 * its default factory when {@link MysticCryptCli} dispatches to it; the class must therefore
	 * keep an accessible no-argument constructor.
	 */
	public VerifyOpenPgpCommand()
	{
	}

	@Option(names = "--in", required = true, description = "The signed file.")
	File in;

	@Option(names = "--signature", required = true, //
		description = "The detached signature of the file, armored (.asc) or binary (.sig).")
	File signature;

	@Option(names = "--key", //
		description = "A file with the signer's public key, armored. Give this or --keys.")
	File key;

	@Option(names = "--keys", //
		description = "A file with several armored public keys and text between them, as the "
			+ "KEYS file of an Apache project is. Give this or --key.")
	File keys;

	@Override
	public Integer call()
	{
		OpenPgpSignatureCheck check;
		try
		{
			if ((key == null) == (keys == null))
			{
				throw new IllegalArgumentException(
					"name the public keys with exactly one of --key and --keys");
			}
			File givenKeys = key != null ? key : keys;
			check = OpenPgpSignatures.verifyDetached(in.toPath(), signature.toPath(),
				givenKeys.toPath());
		}
		catch (IOException | IllegalArgumentException exception)
		{
			// exit code 2, not 1: a check that could not be made must never look like a signature
			// that is not valid to a script that branches on the exit code
			System.err.println(CliSupport.error(printable(exception.getMessage())));
			return 2;
		}
		System.out
			.println(check.valid() ? validLine(check) : "invalid: " + printable(check.reason()));
		return check.valid() ? 0 : 1;
	}

	/**
	 * The line for a valid signature: the signer's primary key, the subkey when one signed, the
	 * user IDs of the key, the time the signature was made, in UTC, and the kind of the signature,
	 * since a valid text signature does not say that the file is byte for byte the signed one
	 *
	 * @param check
	 *            the answer for a valid signature
	 * @return the line to print
	 */
	static String validLine(final OpenPgpSignatureCheck check)
	{
		StringBuilder line = new StringBuilder("valid: signed by ")
			.append(check.primaryKeyFingerprint());
		if (check.signedBySubkey())
		{
			line.append(" (subkey ").append(check.signingKeyFingerprint()).append(')');
		}
		if (!check.userIds().isEmpty())
		{
			line.append(' ').append(printable(String.join(", ", check.userIds())));
		}
		return line.append(", created ").append(check.created()).append(", ")
			.append(check.kind().inWords()).toString();
	}

	/**
	 * The text with every character replaced that a terminal acts on instead of showing: a user ID
	 * and the name of a notation are written by whoever made the key or the signature, and must not
	 * reach a terminal as a line break, an escape sequence or a change of the writing direction.
	 * Replaced are the control characters of both ranges (U+0000 to U+001F, U+007F to U+009F), the
	 * format characters, among them the bidirectional overrides, and the line and paragraph
	 * separators
	 *
	 * @param text
	 *            what a key, a signature or an error says
	 * @return the text on one line, safe to print
	 */
	static String printable(final String text)
	{
		return String.valueOf(text).replaceAll("[\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}]", "?");
	}
}
