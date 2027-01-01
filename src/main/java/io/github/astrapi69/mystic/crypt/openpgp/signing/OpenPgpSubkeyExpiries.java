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
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentSignature;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey.OpenPGPSecretKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;

import io.github.astrapi69.mystic.crypt.io.OwnersFile;
import io.github.astrapi69.mystic.crypt.openpgp.certificate.KeyRevocations;
import io.github.astrapi69.mystic.crypt.openpgp.certificate.KeySelfSignatures;

/**
 * Extends the expiry of a subkey, as {@code gpg --quick-set-expire} does, without gpg and without a
 * GnuPG home. The subkey stays the same key: nobody who has its secret part, a build server for
 * one, needs a new copy of it.
 * <p>
 * The primary key comes from a secret key file, the offline copy of a release key for one, and the
 * subkey from the certificate, the public key as {@code gpg --armor --export} writes it: the
 * offline copy can be older than the subkey. Both files are read and not changed. The certificate
 * with the new expiry goes into a new file, which holds public keys only; {@code gpg --import}
 * takes the expiry from it into the key it already has, and a key server does too. The secret key
 * file read keeps the old expiry; {@link OpenPgpSecretKeyCopies} makes a copy of it with the new
 * one.
 * <p>
 * An expiry is not changed in its place: the primary key binds the subkey once more, with
 * everything the last binding says and the new expiry, and whoever reads the key goes by the latest
 * binding (RFC 9580, 5.2.3.10 and 5.2.3.13). A subkey that has expired already can be extended too,
 * and counts again from then on.
 * <p>
 * The certificate is read by itself: a revocation by a designated revoker, another key that may
 * revoke this one, is not looked for.
 * <p>
 * The passphrase is the caller's: it is read and not cleared here. The copy made of it here is
 * overwritten. Bouncy Castle turns a passphrase into bytes of its own and does not overwrite those,
 * and the opened primary key stays in memory until it is collected.
 */
public final class OpenPgpSubkeyExpiries
{

	private OpenPgpSubkeyExpiries()
	{
	}

	/**
	 * Extends the expiry of a subkey and writes the certificate with the new expiry into a new file
	 *
	 * @param primaryKeyFile
	 *            the file with the primary key's secret part, armored or binary, as {@code gpg
	 *            --armor --export-secret-keys} writes it
	 * @param certificateFile
	 *            the file with the public key that holds the subkey, armored or binary
	 * @param subkeyFingerprint
	 *            the full fingerprint of the subkey; upper or lower case, with or without the
	 *            spaces gpg prints between its groups
	 * @param expires
	 *            from when on the subkey does not count any more, in whole seconds; later than it
	 *            says now
	 * @param extendedFile
	 *            the file the certificate with the new expiry is written into, armored. It must not
	 *            be there yet; nothing is written when a step fails
	 * @param passphrase
	 *            the passphrase of the primary key; empty when it is not protected
	 * @return the subkey extended
	 * @throws IOException
	 *             if a file cannot be read or written, holds no key that can be read, or the file
	 *             to write is there already
	 * @throws InvalidKeyException
	 *             if the certificate holds no subkey with that fingerprint, or one that is revoked,
	 *             never expires or expires later already, or the primary key cannot bind it, with
	 *             the reason
	 * @throws UnrecoverableKeyException
	 *             if the passphrase does not open the primary key's secret part
	 * @throws GeneralSecurityException
	 *             of these two kinds only
	 * @throws IllegalArgumentException
	 *             if the subkey is not named by a full fingerprint of 40 hex digits, or the expiry
	 *             is not after now or more than 4,294,967,295 seconds after the subkey was made,
	 *             which the format cannot say
	 */
	public static OpenPgpSubkeyExtended extend(final Path primaryKeyFile,
		final Path certificateFile, final String subkeyFingerprint, final Instant expires,
		final Path extendedFile, final char[] passphrase)
		throws IOException, GeneralSecurityException
	{
		return extend(primaryKeyFile, certificateFile, subkeyFingerprint, expires, extendedFile,
			passphrase, Clock.systemUTC(), new BcOpenPGPImplementation());
	}

	/**
	 * Extends an expiry as {@link #extend(Path, Path, String, Instant, Path, char[])} does, with
	 * the given clock and the given implementation of OpenPGP
	 */
	static OpenPgpSubkeyExtended extend(final Path primaryKeyFile, final Path certificateFile,
		final String subkeyFingerprint, final Instant expires, final Path extendedFile,
		final char[] passphrase, final Clock clock, final OpenPGPImplementation implementation)
		throws IOException, GeneralSecurityException
	{
		String fingerprint = OpenPgpSecretKeys.fullFingerprint(subkeyFingerprint, "the subkey");
		Instant signed = clock.instant().truncatedTo(ChronoUnit.SECONDS);
		Instant newExpiry = expires.truncatedTo(ChronoUnit.SECONDS);
		if (!newExpiry.isAfter(signed))
		{
			throw new IllegalArgumentException(
				"the new expiry " + newExpiry + " is not after now, " + signed);
		}
		Date now = Date.from(signed);
		OpenPGPCertificate certificate = OpenPgpSecretKeys.certificateHolding(fingerprint,
			certificateFile, implementation);
		OpenPGPComponentKey subkey = requireExtendable(certificate, fingerprint, now);
		OpenPGPComponentSignature binding = latestBinding(subkey, fingerprint, now);
		Instant previousExpiry = requireSooner(binding.getKeyExpirationTime(), fingerprint,
			newExpiry);
		long validForSeconds = OpenPgpSigningSubkeys
			.secondsBetween(subkey.getCreationTime().toInstant(), newExpiry);
		OpenPGPSecretKey primaryKey = OpenPgpSecretKeys.primaryKeyOf(certificate, primaryKeyFile,
			passphrase, now, implementation);
		PGPPublicKeyRing extended = PGPPublicKeyRing.insertPublicKey(
			certificate.getPGPPublicKeyRing(), extendedBy(primaryKey, certificate.getPrimaryKey(),
				binding.getSignature(), subkey, now, validForSeconds, passphrase, implementation));
		requireExtended(new OpenPGPCertificate(extended, implementation), subkey, now, newExpiry);
		OwnersFile.writeNew(extendedFile, KeyRingArmor.of(extended));
		return new OpenPgpSubkeyExtended(
			OpenPgpSecretKeys.fingerprintOf(certificate.getPrimaryKey()), fingerprint,
			previousExpiry, newExpiry);
	}

	/** The subkey of the certificate, refused with the reason when an expiry changes nothing */
	private static OpenPGPComponentKey requireExtendable(final OpenPGPCertificate certificate,
		final String fingerprint, final Date now) throws InvalidKeyException
	{
		if (fingerprint.equals(OpenPgpSecretKeys.fingerprintOf(certificate.getPrimaryKey())))
		{
			throw new InvalidKeyException("the key " + fingerprint
				+ " is a primary key, and only the expiry of a subkey is extended here");
		}
		OpenPGPComponentKey subkey = OpenPgpSecretKeys.keyOf(certificate, fingerprint);
		if (new KeyRevocations(certificate.getPGPPublicKeyRing())
			.isRevokedAt(subkey.getPGPPublicKey(), now))
		{
			throw new InvalidKeyException("the subkey " + fingerprint
				+ " is revoked: it does not count, whatever its expiry says");
		}
		return subkey;
	}

	/**
	 * The binding a reader of the key goes by now. A new one is dated now and counts only when it
	 * is the latest, which it is not on a computer whose clock is behind
	 */
	private static OpenPGPComponentSignature latestBinding(final OpenPGPComponentKey subkey,
		final String fingerprint, final Date now) throws InvalidKeyException
	{
		OpenPgpSecretKeys.requireLaterThanTheLast(subkey, PGPSignature.SUBKEY_BINDING, "bound",
			now);
		return new KeySelfSignatures(subkey.getCertificate()).overTheKeyAlone(subkey, now)
			.orElseThrow(() -> new InvalidKeyException("the subkey " + fingerprint
				+ " is not validly bound to its primary key, so there is no expiry to extend"));
	}

	private static Instant requireSooner(final Date current, final String fingerprint,
		final Instant newExpiry) throws InvalidKeyException
	{
		if (current == null)
		{
			throw new InvalidKeyException(
				"the subkey " + fingerprint + " never expires, so there is nothing to extend");
		}
		if (!newExpiry.isAfter(current.toInstant()))
		{
			throw new InvalidKeyException("the subkey " + fingerprint + " expires on "
				+ current.toInstant() + ", and " + newExpiry + " is not later");
		}
		return current.toInstant();
	}

	/** The subkey, bound by the primary key once more with the new expiry (RFC 9580, 5.2.1.8) */
	private static PGPPublicKey extendedBy(final OpenPGPSecretKey primaryKey,
		final OpenPGPComponentKey primary, final PGPSignature binding,
		final OpenPGPComponentKey subkey, final Date now, final long validForSeconds,
		final char[] passphrase, final OpenPGPImplementation implementation)
		throws InvalidKeyException
	{
		PGPPublicKey primaryPart = primary.getPGPPublicKey();
		PGPPublicKey subkeyPart = subkey.getPGPPublicKey();
		// the signature of the subkey that it belongs to the primary key is among these: gpg puts
		// it into the part the primary key does not sign, Bouncy Castle into the part it signs
		PGPSignatureSubpacketGenerator signedToo = new PGPSignatureSubpacketGenerator(
			binding.getHashedSubPackets());
		signedToo.setSignatureCreationTime(now);
		signedToo.setKeyExpirationTime(validForSeconds);
		try
		{
			PGPSignatureGenerator extension = PrimaryKeySignatures.startedBy(primaryKey,
				primaryPart, PGPSignature.SUBKEY_BINDING, passphrase, implementation);
			extension.setHashedSubpackets(signedToo.generate());
			extension.setUnhashedSubpackets(binding.getUnhashedSubPackets());
			return PGPPublicKey.addCertification(subkeyPart,
				extension.generateCertification(primaryPart, subkeyPart));
		}
		catch (PGPException refused)
		{
			// the checks before name every reason known here; whatever the implementation still
			// refuses is passed on with its own words
			throw new InvalidKeyException(
				"the primary key " + OpenPgpSecretKeys.fingerprintOf(primary)
					+ " cannot extend the subkey: " + refused.getMessage(),
				refused);
		}
	}

	/**
	 * Checks the new expiry before it is written. A secret part that does not belong to the primary
	 * key's certificate signs a binding all the same, and every reader would skip it and go by the
	 * old one
	 */
	private static void requireExtended(final OpenPGPCertificate certificate,
		final OpenPGPComponentKey subkey, final Date now, final Instant newExpiry)
		throws InvalidKeyException
	{
		if (new KeySelfSignatures(certificate)
			.expirationOf(certificate.getKey(subkey.getKeyIdentifier()), now)
			.filter(newExpiry::equals).isEmpty())
		{
			throw new InvalidKeyException("the secret part of the primary key "
				+ OpenPgpSecretKeys.fingerprintOf(certificate.getPrimaryKey())
				+ " does not belong to its certificate: the binding it signed does not verify"
				+ " with the certificate's key, so it was not written");
		}
	}
}
