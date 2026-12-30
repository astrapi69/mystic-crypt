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

import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPrivateKey;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey.OpenPGPSecretKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;

import io.github.astrapi69.mystic.crypt.io.OwnersFile;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * Revokes a subkey another one has taken the place of, as the command {@code revkey} of
 * {@code gpg --edit-key} does with the reason "Key is superseded", without gpg and without a GnuPG
 * home.
 * <p>
 * The primary key comes from a secret key file, the offline copy of a release key for one, and the
 * subkey from the certificate, the public key as {@code gpg --armor --export} writes it: the
 * offline copy can be older than the subkey. Both files are read and not changed. The certificate
 * with the revocation goes into a new file, which holds public keys only; {@code gpg --import}
 * takes the revocation from it into the key it already has, and a key server does too.
 * <p>
 * The reason is always "superseded" (RFC 9580, 5.2.3.31, code 1): what the subkey signed before the
 * revocation still counts, and nothing it signs afterwards does. For a subkey whose secret part
 * somebody else may have this is the wrong reason, since a signature can be dated back; such a
 * subkey is not to be revoked here.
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
	 * Revokes a subkey as superseded and writes the certificate with the revocation into a new file
	 *
	 * @param primaryKeyFile
	 *            the file with the primary key's secret part, armored or binary, as {@code gpg
	 *            --armor --export-secret-keys} writes it
	 * @param certificateFile
	 *            the file with the public key that holds the subkey, armored or binary
	 * @param subkeyFingerprint
	 *            the full fingerprint of the subkey to revoke; upper or lower case, with or without
	 *            the spaces gpg prints between its groups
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
	 *             already, or the primary key cannot revoke it, with the reason
	 * @throws UnrecoverableKeyException
	 *             if the passphrase does not open the primary key's secret part
	 * @throws GeneralSecurityException
	 *             of these two kinds only
	 * @throws IllegalArgumentException
	 *             if the subkey is not named by a full fingerprint of 40 hex digits
	 */
	public static OpenPgpSubkeyRevoked revokeSuperseded(final Path primaryKeyFile,
		final Path certificateFile, final String subkeyFingerprint, final Path revokedFile,
		final char[] passphrase) throws IOException, GeneralSecurityException
	{
		return revokeSuperseded(primaryKeyFile, certificateFile, subkeyFingerprint, revokedFile,
			passphrase, Clock.systemUTC(), new BcOpenPGPImplementation());
	}

	/**
	 * Revokes a subkey as {@link #revokeSuperseded(Path, Path, String, Path, char[])} does, with
	 * the given clock and the given implementation of OpenPGP
	 */
	static OpenPgpSubkeyRevoked revokeSuperseded(final Path primaryKeyFile,
		final Path certificateFile, final String subkeyFingerprint, final Path revokedFile,
		final char[] passphrase, final Clock clock, final OpenPGPImplementation implementation)
		throws IOException, GeneralSecurityException
	{
		String fingerprint = OpenPgpSecretKeys.fullFingerprint(subkeyFingerprint, "the subkey");
		Instant revoked = clock.instant().truncatedTo(ChronoUnit.SECONDS);
		Date now = Date.from(revoked);
		OpenPGPCertificate certificate = OpenPgpSecretKeys.certificateHolding(fingerprint,
			certificateFile, implementation);
		OpenPGPComponentKey subkey = requireRevocable(certificate, fingerprint, now);
		String primaryFingerprint = OpenPgpSecretKeys.fingerprintOf(certificate.getPrimaryKey());
		// the certificate says whether the primary key counts, not the secret key file: the
		// offline copy can be older than the last extension of its expiry
		OpenPgpSecretKeys.requireBound(certificate.getPrimaryKey(), now, implementation.policy());
		OpenPGPSecretKey primaryKey = OpenPgpSecretKeys.named(primaryFingerprint, primaryKeyFile,
			implementation);
		OpenPgpSecretKeys.requireSecretPartIn(primaryKey, primaryFingerprint);
		OpenPgpSecretKeys.requireOpenedBy(passphrase, primaryKey, primaryFingerprint);
		PGPPublicKeyRing withRevocation = PGPPublicKeyRing
			.insertPublicKey(certificate.getPGPPublicKeyRing(),
				revokedBy(primaryKey, primaryFingerprint,
					certificate.getPrimaryKey().getPGPPublicKey(), subkey.getPGPPublicKey(), now,
					passphrase, implementation));
		requireRevoked(new OpenPGPCertificate(withRevocation, implementation), subkey, now,
			primaryFingerprint);
		OwnersFile.writeNew(revokedFile, KeyRingArmor.of(withRevocation));
		return new OpenPgpSubkeyRevoked(primaryFingerprint, fingerprint, revoked);
	}

	/** The subkey of the certificate, refused with the reason when there is nothing to revoke */
	private static OpenPGPComponentKey requireRevocable(final OpenPGPCertificate certificate,
		final String fingerprint, final Date now) throws InvalidKeyException
	{
		if (fingerprint.equals(OpenPgpSecretKeys.fingerprintOf(certificate.getPrimaryKey())))
		{
			throw new InvalidKeyException("the key " + fingerprint
				+ " is a primary key: revoking it ends the whole key, and only a subkey is"
				+ " revoked here");
		}
		OpenPGPComponentKey subkey = certificate.getKeys().stream()
			.filter(key -> fingerprint.equals(OpenPgpSecretKeys.fingerprintOf(key))).findFirst()
			.orElseThrow();
		if (subkey.getRevocation(now) != null)
		{
			throw new InvalidKeyException("the subkey " + fingerprint + " is revoked already");
		}
		return subkey;
	}

	/** The subkey with the revocation the primary key signed (RFC 9580, 5.2.1.12) */
	private static PGPPublicKey revokedBy(final OpenPGPSecretKey primaryKey,
		final String primaryFingerprint, final PGPPublicKey primary, final PGPPublicKey subkey,
		final Date now, final char[] passphrase, final OpenPGPImplementation implementation)
		throws InvalidKeyException
	{
		try (SecretCopies copies = SecretCopies.open())
		{
			PGPPrivateKey opened = primaryKey.unlock(locked -> copies.hold(passphrase.clone()))
				.getKeyPair().getPrivateKey();
			PGPSignatureGenerator revocation = new PGPSignatureGenerator(
				implementation.pgpContentSignerBuilder(primary.getAlgorithm(),
					implementation.policy().getDefaultCertificationSignatureHashAlgorithm()),
				primary);
			revocation.init(PGPSignature.SUBKEY_REVOCATION, opened);
			PGPSignatureSubpacketGenerator signedToo = new PGPSignatureSubpacketGenerator();
			signedToo.setIssuerFingerprint(false, primary);
			signedToo.setSignatureCreationTime(false, now);
			signedToo.setRevocationReason(false, RevocationReasonTags.KEY_SUPERSEDED, "");
			revocation.setHashedSubpackets(signedToo.generate());
			return PGPPublicKey.addCertification(subkey,
				revocation.generateCertification(primary, subkey));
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
	 * key's certificate signs one all the same, and nobody would take it for a revocation
	 */
	private static void requireRevoked(final OpenPGPCertificate certificate,
		final OpenPGPComponentKey subkey, final Date now, final String primaryFingerprint)
		throws InvalidKeyException
	{
		if (certificate.getKey(subkey.getKeyIdentifier()).getRevocation(now) == null)
		{
			throw new InvalidKeyException("the secret part of the primary key " + primaryFingerprint
				+ " does not belong to its certificate: the revocation it signed does not verify"
				+ " with the certificate's key, so it was not written");
		}
	}
}
