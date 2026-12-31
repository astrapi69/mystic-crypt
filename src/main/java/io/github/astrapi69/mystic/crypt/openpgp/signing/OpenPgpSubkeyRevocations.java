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

import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.UnrecoverableKeyException;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;

import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentSignature;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey.OpenPGPSecretKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;

import io.github.astrapi69.mystic.crypt.io.OwnersFile;

/**
 * Revokes a subkey, as the command {@code revkey} of {@code gpg --edit-key} does, without gpg and
 * without a GnuPG home.
 * <p>
 * The primary key comes from a secret key file, the offline copy of a release key for one, and the
 * subkey from the certificate, the public key as {@code gpg --armor --export} writes it: the
 * offline copy can be older than the subkey. Both files are read and not changed. The certificate
 * with the revocation goes into a new file, which holds public keys only; {@code gpg --import}
 * takes the revocation from it into the key it already has, and a key server does too.
 * <p>
 * The {@linkplain SubkeyRevocationReason reason} decides what becomes of the signatures the subkey
 * made before: with "superseded" they still count, with "compromised" none does. For a subkey whose
 * secret part somebody else may have only the second is right, since a signature can be dated back.
 * It can be given later too: a subkey that was revoked as superseded can still be revoked as
 * compromised, and the second revocation is the one that counts then.
 * <p>
 * The passphrase is the caller's: it is read and not cleared here. The copy made of it here is
 * overwritten. Bouncy Castle turns a passphrase into bytes of its own and does not overwrite those,
 * and the opened primary key stays in memory until it is collected.
 */
public final class OpenPgpSubkeyRevocations
{

	private OpenPgpSubkeyRevocations()
	{
	}

	/**
	 * Revokes a subkey another one has taken the place of, as {@link #revoke} does with the reason
	 * {@link SubkeyRevocationReason#SUPERSEDED}: what the subkey signed before still counts
	 *
	 * @param primaryKeyFile
	 *            the file with the primary key's secret part
	 * @param certificateFile
	 *            the file with the public key that holds the subkey
	 * @param subkeyFingerprint
	 *            the full fingerprint of the subkey to revoke
	 * @param revokedFile
	 *            the new file the certificate with the revocation is written into
	 * @param passphrase
	 *            the passphrase of the primary key; empty when it is not protected
	 * @return the subkey revoked
	 * @throws IOException
	 *             if a file cannot be read or written, holds no key that can be read, or the file
	 *             to write is there already
	 * @throws GeneralSecurityException
	 *             if the subkey cannot be revoked, with the reason, as {@link #revoke} says
	 * @throws IllegalArgumentException
	 *             if the subkey is not named by a full fingerprint of 40 hex digits
	 */
	public static OpenPgpSubkeyRevoked revokeSuperseded(final Path primaryKeyFile,
		final Path certificateFile, final String subkeyFingerprint, final Path revokedFile,
		final char[] passphrase) throws IOException, GeneralSecurityException
	{
		return revoke(primaryKeyFile, certificateFile, subkeyFingerprint,
			SubkeyRevocationReason.SUPERSEDED, revokedFile, passphrase);
	}

	/**
	 * Revokes a subkey and writes the certificate with the revocation into a new file
	 *
	 * @param primaryKeyFile
	 *            the file with the primary key's secret part, armored or binary, as {@code gpg
	 *            --armor --export-secret-keys} writes it
	 * @param certificateFile
	 *            the file with the public key that holds the subkey, armored or binary
	 * @param subkeyFingerprint
	 *            the full fingerprint of the subkey to revoke; upper or lower case, with or without
	 *            the spaces gpg prints between its groups
	 * @param reason
	 *            why it is revoked, which decides whether what it signed before still counts
	 * @param revokedFile
	 *            the file the certificate with the revocation is written into, armored. It must not
	 *            be there yet; nothing is written when a step fails
	 * @param passphrase
	 *            the passphrase of the primary key; empty when it is not protected
	 * @return the subkey revoked
	 * @throws IOException
	 *             if a file cannot be read or written, holds no key that can be read, or the file
	 *             to write is there already
	 * @throws InvalidKeyException
	 *             if the certificate holds no subkey with that fingerprint or one that is revoked
	 *             already, unless it was revoked as superseded and is now as compromised, if that
	 *             earlier revocation is not dated before now, which gpg would go by, or if the
	 *             primary key cannot revoke the subkey, with the reason
	 * @throws UnrecoverableKeyException
	 *             if the passphrase does not open the primary key's secret part
	 * @throws GeneralSecurityException
	 *             of these two kinds only
	 * @throws IllegalArgumentException
	 *             if the subkey is not named by a full fingerprint of 40 hex digits
	 * @since 14.2
	 */
	public static OpenPgpSubkeyRevoked revoke(final Path primaryKeyFile, final Path certificateFile,
		final String subkeyFingerprint, final SubkeyRevocationReason reason, final Path revokedFile,
		final char[] passphrase) throws IOException, GeneralSecurityException
	{
		return revoke(primaryKeyFile, certificateFile, subkeyFingerprint, reason, revokedFile,
			passphrase, Clock.systemUTC(), new BcOpenPGPImplementation());
	}

	/**
	 * Revokes a subkey as {@link #revoke(Path, Path, String, SubkeyRevocationReason, Path, char[])}
	 * does, with the given clock and the given implementation of OpenPGP
	 */
	static OpenPgpSubkeyRevoked revoke(final Path primaryKeyFile, final Path certificateFile,
		final String subkeyFingerprint, final SubkeyRevocationReason reason, final Path revokedFile,
		final char[] passphrase, final Clock clock, final OpenPGPImplementation implementation)
		throws IOException, GeneralSecurityException
	{
		String fingerprint = OpenPgpSecretKeys.fullFingerprint(subkeyFingerprint, "the subkey");
		Instant revoked = clock.instant().truncatedTo(ChronoUnit.SECONDS);
		Date now = Date.from(revoked);
		OpenPGPCertificate certificate = OpenPgpSecretKeys.certificateHolding(fingerprint,
			certificateFile, implementation);
		OpenPGPComponentKey subkey = requireRevocable(certificate, fingerprint, reason, now);
		String primaryFingerprint = OpenPgpSecretKeys.fingerprintOf(certificate.getPrimaryKey());
		OpenPGPSecretKey primaryKey = OpenPgpSecretKeys.primaryKeyOf(certificate, primaryKeyFile,
			passphrase, now, implementation);
		PGPPublicKeyRing withRevocation = PGPPublicKeyRing
			.insertPublicKey(certificate.getPGPPublicKeyRing(),
				revokedBy(primaryKey, primaryFingerprint,
					certificate.getPrimaryKey().getPGPPublicKey(), subkey.getPGPPublicKey(), reason,
					now, passphrase, implementation));
		requireRevoked(new OpenPGPCertificate(withRevocation, implementation), subkey, reason, now,
			primaryFingerprint);
		OwnersFile.writeNew(revokedFile, KeyRingArmor.of(withRevocation));
		return new OpenPgpSubkeyRevoked(primaryFingerprint, fingerprint, revoked);
	}

	/**
	 * The subkey of the certificate, refused with the reason when there is nothing to revoke. One
	 * that is revoked as superseded can still be revoked as compromised: what it signed before
	 * counts until then, and somebody else can have its secret part all the same
	 */
	private static OpenPGPComponentKey requireRevocable(final OpenPGPCertificate certificate,
		final String fingerprint, final SubkeyRevocationReason reason, final Date now)
		throws InvalidKeyException
	{
		if (fingerprint.equals(OpenPgpSecretKeys.fingerprintOf(certificate.getPrimaryKey())))
		{
			throw new InvalidKeyException("the key " + fingerprint
				+ " is a primary key: revoking it ends the whole key, and only a subkey is"
				+ " revoked here");
		}
		OpenPGPComponentKey subkey = OpenPgpSecretKeys.keyOf(certificate, fingerprint);
		OpenPGPComponentSignature revocation = subkey.getRevocation(now);
		if (revocation != null && endsEverySignature(revocation))
		{
			throw new InvalidKeyException("the subkey " + fingerprint
				+ " is revoked already, and nothing it ever signed counts any more");
		}
		if (revocation != null && reason == SubkeyRevocationReason.SUPERSEDED)
		{
			throw new InvalidKeyException("the subkey " + fingerprint + " is revoked already");
		}
		OpenPgpSecretKeys.requireLaterThanTheLast(subkey, PGPSignature.SUBKEY_REVOCATION, "revoked",
			now);
		return subkey;
	}

	/**
	 * Whether a revocation leaves nothing the key signed before it, as one because of a compromise
	 * and one without a reason do. Of several revocations Bouncy Castle hands out such a one first
	 */
	private static boolean endsEverySignature(final OpenPGPComponentSignature revocation)
	{
		return revocation.getSignature().isHardRevocation();
	}

	/** The subkey with the revocation the primary key signed (RFC 9580, 5.2.1.12) */
	private static PGPPublicKey revokedBy(final OpenPGPSecretKey primaryKey,
		final String primaryFingerprint, final PGPPublicKey primary, final PGPPublicKey subkey,
		final SubkeyRevocationReason reason, final Date now, final char[] passphrase,
		final OpenPGPImplementation implementation) throws InvalidKeyException
	{
		try
		{
			return PGPPublicKey.addCertification(subkey, RevocationSignatures.signed(primaryKey,
				primary, subkey, reason.code(), now, passphrase, implementation));
		}
		catch (PGPException refused)
		{
			// the checks before name every reason known here; whatever the implementation still
			// refuses is passed on with its own words
			throw new InvalidKeyException("the primary key " + primaryFingerprint
				+ " cannot revoke the subkey: " + refused.getMessage(), refused);
		}
	}

	/**
	 * Checks the revocation before it is written. A secret part that does not belong to the primary
	 * key's certificate signs one all the same, and nobody would take it for a revocation. An
	 * earlier revocation of the subkey does not pass for the one signed here
	 */
	private static void requireRevoked(final OpenPGPCertificate certificate,
		final OpenPGPComponentKey subkey, final SubkeyRevocationReason reason, final Date now,
		final String primaryFingerprint) throws InvalidKeyException
	{
		OpenPGPComponentSignature revocation = certificate.getKey(subkey.getKeyIdentifier())
			.getRevocation(now);
		if (revocation == null
			|| endsEverySignature(revocation) != (reason == SubkeyRevocationReason.COMPROMISED))
		{
			throw new InvalidKeyException("the secret part of the primary key " + primaryFingerprint
				+ " does not belong to its certificate: the revocation it signed does not verify"
				+ " with the certificate's key, so it was not written");
		}
	}
}
