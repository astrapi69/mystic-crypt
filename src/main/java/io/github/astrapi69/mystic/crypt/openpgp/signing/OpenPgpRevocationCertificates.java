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
package io.github.astrapi69.mystic.crypt.openpgp.signing;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.UnrecoverableKeyException;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;

import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey.OpenPGPSecretKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;

import io.github.astrapi69.mystic.crypt.io.OwnersFile;

/**
 * Makes the revocation certificate of a primary key, the one to keep for the day its secret part is
 * lost or somebody else has it, as {@code gpg --generate-revocation} does, without gpg and without
 * a GnuPG home.
 * <p>
 * The file looks like the one gpg writes by itself for a new key: a text that says what it is for,
 * then the armored revocation with a colon in front, so that no program imports it by accident.
 * Whoever means it removes the colon. The key it is made for stays as it is, and so does the file
 * it is read from.
 * <p>
 * The certificate names no reason (RFC 9580, 5.2.3.31, code 0), so it fits whatever happens, and
 * nothing the key ever signed counts once it is published. For a subkey another one has taken the
 * place of there is {@link OpenPgpSubkeyRevocations}.
 * <p>
 * The passphrase is the caller's: it is read and not cleared here. The copy made of it here is
 * overwritten. Bouncy Castle turns a passphrase into bytes of its own and does not overwrite those,
 * and the opened primary key stays in memory until it is collected.
 */
public final class OpenPgpRevocationCertificates
{

	/** What the file says above the revocation, for somebody who finds it years later */
	private static final String EXPLANATION = """
		This is a revocation certificate for the OpenPGP key

		      %s

		Whoever imports and publishes it ends this key for good: no signature the key
		ever made counts any more, and it cannot be taken back. It is meant for the day
		the secret key is lost or somebody else has it. Keep it apart from the key.

		To avoid an accidental use of this file, a colon stands before the 5 dashes
		below. To use it, remove the colon with a text editor, import the file into the
		GnuPG home that holds the public key with gpg --import, and publish the key.

		:""";

	private OpenPgpRevocationCertificates()
	{
	}

	/**
	 * Makes the revocation certificate and writes it into a new file
	 *
	 * @param primaryKeyFile
	 *            the file with the primary key's secret part, armored or binary, as {@code gpg
	 *            --armor --export-secret-keys} writes it
	 * @param primaryKeyFingerprint
	 *            the full fingerprint of the primary key; upper or lower case, with or without the
	 *            spaces gpg prints between its groups
	 * @param certificateFile
	 *            the file the revocation certificate is written into. It must not be there yet;
	 *            nothing is written when a step fails
	 * @param passphrase
	 *            the passphrase of the primary key; empty when it is not protected
	 * @return when the revocation says it was made
	 * @throws IOException
	 *             if a file cannot be read or written, holds no key that can be read, or the file
	 *             to write is there already
	 * @throws InvalidKeyException
	 *             if the file holds no key with that fingerprint, or one that cannot revoke itself,
	 *             with the reason
	 * @throws UnrecoverableKeyException
	 *             if the passphrase does not open the primary key's secret part
	 * @throws GeneralSecurityException
	 *             of these two kinds only
	 * @throws IllegalArgumentException
	 *             if the primary key is not named by a full fingerprint of 40 hex digits
	 */
	public static Instant make(final Path primaryKeyFile, final String primaryKeyFingerprint,
		final Path certificateFile, final char[] passphrase)
		throws IOException, GeneralSecurityException
	{
		return make(primaryKeyFile, primaryKeyFingerprint, certificateFile, passphrase,
			Clock.systemUTC(), new BcOpenPGPImplementation());
	}

	/**
	 * Makes the revocation certificate as {@link #make(Path, String, Path, char[])} does, with the
	 * given clock and the given implementation of OpenPGP
	 */
	static Instant make(final Path primaryKeyFile, final String primaryKeyFingerprint,
		final Path certificateFile, final char[] passphrase, final Clock clock,
		final OpenPGPImplementation implementation) throws IOException, GeneralSecurityException
	{
		String fingerprint = OpenPgpSecretKeys.fullFingerprint(primaryKeyFingerprint,
			"the primary key");
		Instant made = clock.instant().truncatedTo(ChronoUnit.SECONDS);
		OpenPGPSecretKey primaryKey = OpenPgpSecretKeys.named(fingerprint, primaryKeyFile,
			implementation);
		if (!primaryKey.isPrimaryKey())
		{
			throw new InvalidKeyException("the key " + fingerprint
				+ " is a subkey: a revocation certificate is made for a primary key");
		}
		OpenPgpSecretKeys.requireSecretPartIn(primaryKey, fingerprint);
		OpenPgpSecretKeys.requireOpenedBy(passphrase, primaryKey, fingerprint);
		PGPSignature revocation = verifiedRevocation(primaryKey, fingerprint, Date.from(made),
			passphrase, implementation);
		OwnersFile.writeNew(certificateFile, textOf(fingerprint, revocation));
		return made;
	}

	/**
	 * The revocation the primary key signed of itself (RFC 9580, 5.2.1.11), checked before it is
	 * written: a secret part that does not belong to the public key signs one all the same, and it
	 * would be found out on the day it is needed
	 */
	private static PGPSignature verifiedRevocation(final OpenPGPSecretKey primaryKey,
		final String fingerprint, final Date now, final char[] passphrase,
		final OpenPGPImplementation implementation) throws InvalidKeyException
	{
		PGPPublicKey publicKey = primaryKey.getPGPPublicKey();
		try
		{
			PGPSignature revocation = RevocationSignatures.signed(primaryKey, publicKey, publicKey,
				RevocationReasonTags.NO_REASON, now, passphrase, implementation);
			revocation.init(implementation.pgpContentVerifierBuilderProvider(), publicKey);
			if (!revocation.verifyCertification(publicKey))
			{
				throw new InvalidKeyException("the secret part of the primary key " + fingerprint
					+ " does not belong to its public key: the revocation it signed does not"
					+ " verify, so it was not written");
			}
			return revocation;
		}
		catch (PGPException refused)
		{
			throw new InvalidKeyException(
				"the primary key " + fingerprint + " cannot revoke itself: " + refused.getMessage(),
				refused);
		}
	}

	private static byte[] textOf(final String fingerprint, final PGPSignature revocation)
		throws IOException
	{
		ByteArrayOutputStream armored = new ByteArrayOutputStream();
		try (ArmoredOutputStream armor = ArmoredOutputStream.builder()
			.addComment("This is a revocation certificate").build(armored))
		{
			revocation.encode(armor);
		}
		// gpg imports the revocation as a part of a key, so the block is one of a public key
		String block = armored.toString(StandardCharsets.US_ASCII).replace("PGP SIGNATURE",
			"PGP PUBLIC KEY BLOCK");
		return (EXPLANATION.formatted(grouped(fingerprint)) + block)
			.getBytes(StandardCharsets.US_ASCII);
	}

	/** The fingerprint in groups of four, as gpg prints it and people compare it */
	private static String grouped(final String fingerprint)
	{
		return String.join(" ", fingerprint.split("(?<=\\G.{4})"));
	}
}
