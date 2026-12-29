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
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.UnrecoverableKeyException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;
import java.util.function.Consumer;

import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPKeyPair;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey.OpenPGPSecretKey;
import org.bouncycastle.openpgp.api.OpenPGPKeyEditor;
import org.bouncycastle.openpgp.api.SignatureParameters;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;

import io.github.astrapi69.mystic.crypt.io.OwnersFile;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * Makes a subkey that signs and binds it to a primary key, as {@code gpg --quick-add-key} does,
 * without gpg and without a GnuPG home.
 * <p>
 * The primary key comes from a secret key file, the offline copy of a release key for one. The file
 * is read and not changed. The new subkey goes into a file of its own: the primary key's
 * certificate with a stub in the place of its secret part, and the subkey with its secret part. It
 * has the shape {@code gpg --export-secret-subkeys '<fingerprint>!'} writes, so
 * {@code gpg --import} adds the subkey to the key it already has, {@link OpenPgpSigner} signs with
 * it, and the secret part of the primary key is in no second place. The other subkeys of the
 * primary key are not in that file.
 * <p>
 * The subkey is marked for signing only and always expires. The primary key signs that the subkey
 * is its own, and the subkey signs that it belongs to the primary key (RFC 9580, 5.2.1.8 and
 * 5.2.1.9); both signatures are checked before anything is written.
 * <p>
 * The secret part of the subkey is protected with the primary key's passphrase, also when the
 * primary key itself is not protected: AES-256, the key derived from the passphrase with SHA-256
 * over 65,011,712 bytes, the most the format allows. gpg reads this form.
 * <p>
 * The passphrase is the caller's: it is read and not cleared here. The copies made of it here are
 * overwritten. Bouncy Castle turns a passphrase into bytes of its own and does not overwrite those,
 * and the opened secret keys stay in memory until they are collected.
 */
public final class OpenPgpSigningSubkeys
{

	/** The key expiration time of OpenPGP is a number of four octets, in seconds */
	private static final long LONGEST_VALIDITY_SECONDS = 0xFFFFFFFFL;

	/**
	 * The coded count of the most bytes a passphrase is hashed over, 65,011,712 (RFC 9580,
	 * 3.7.1.3). Bouncy Castle's own choice for this protection is 65,536
	 */
	private static final int HIGHEST_ITERATION_COUNT = 0xFF;

	private OpenPgpSigningSubkeys()
	{
	}

	/**
	 * Makes a signing subkey, binds it to the primary key and writes it into a new file only the
	 * user can read
	 *
	 * @param primaryKeyFile
	 *            the file with the primary key's secret part, armored or binary, as {@code gpg
	 *            --armor --export-secret-keys} writes it
	 * @param primaryKeyFingerprint
	 *            the full fingerprint of the primary key; upper or lower case, with or without the
	 *            spaces gpg prints between its groups
	 * @param subkeyFile
	 *            the file the subkey is written into, armored. It must not be there yet, so that no
	 *            key is ever overwritten; nothing is written when a step fails
	 * @param algorithm
	 *            the algorithm of the subkey
	 * @param expires
	 *            from when on the subkey does not count any more, in whole seconds
	 * @param passphrase
	 *            the passphrase of the primary key, which also protects the subkey
	 * @return the subkey made
	 * @throws IOException
	 *             if a file cannot be read or written, the primary key file holds no secret key
	 *             that can be read, or the subkey file is there already
	 * @throws InvalidKeyException
	 *             if the primary key file holds no key with that fingerprint, or the key cannot
	 *             bind a subkey, with the reason
	 * @throws UnrecoverableKeyException
	 *             if the passphrase does not open the primary key's secret part
	 * @throws GeneralSecurityException
	 *             of these two kinds only
	 * @throws IllegalArgumentException
	 *             if the key is not named by a full fingerprint of 40 hex digits, the passphrase is
	 *             empty, or the expiry is not after now or more than 4,294,967,295 seconds away,
	 *             which the format cannot say
	 */
	public static OpenPgpSubkeyMade make(final Path primaryKeyFile,
		final String primaryKeyFingerprint, final Path subkeyFile,
		final SigningSubkeyAlgorithm algorithm, final Instant expires, final char[] passphrase)
		throws IOException, GeneralSecurityException
	{
		return make(primaryKeyFile, primaryKeyFingerprint, subkeyFile, algorithm, expires,
			passphrase, Clock.systemUTC(), new BcOpenPGPImplementation());
	}

	/**
	 * Makes a subkey as {@link #make(Path, String, Path, SigningSubkeyAlgorithm, Instant, char[])}
	 * does, with the given clock and the given implementation of OpenPGP
	 */
	static OpenPgpSubkeyMade make(final Path primaryKeyFile, final String primaryKeyFingerprint,
		final Path subkeyFile, final SigningSubkeyAlgorithm algorithm, final Instant expires,
		final char[] passphrase, final Clock clock, final OpenPGPImplementation implementation)
		throws IOException, GeneralSecurityException
	{
		String fingerprint = OpenPgpSecretKeys.fullFingerprint(primaryKeyFingerprint,
			"the primary key");
		if (passphrase.length == 0)
		{
			throw new IllegalArgumentException(
				"a passphrase is required: the subkey is not written without one");
		}
		Instant created = clock.instant().truncatedTo(ChronoUnit.SECONDS);
		long validForSeconds = secondsBetween(created, expires);
		OpenPGPSecretKey primaryKey = OpenPgpSecretKeys.named(fingerprint, primaryKeyFile,
			implementation);
		requireAbleToBind(primaryKey, fingerprint, Date.from(created), implementation);
		OpenPgpSecretKeys.requireOpenedBy(passphrase, primaryKey, fingerprint);
		OpenPGPSecretKey subkey = boundSubkey(primaryKey, fingerprint, algorithm,
			Date.from(created), validForSeconds, passphrase, implementation);
		OwnersFile.writeNew(subkeyFile,
			armored(new PGPSecretKeyRing(
				List.of(GnuPgKeyFile.stubOf(primaryKey.getPGPSecretKey().getPublicKey()),
					subkey.getPGPSecretKey()))));
		return new OpenPgpSubkeyMade(fingerprint,
			OpenPgpSecretKeys.fingerprintOf(subkey.getPublicKey()), algorithm, created,
			created.plusSeconds(validForSeconds));
	}

	private static long secondsBetween(final Instant created, final Instant expires)
	{
		long seconds = Duration.between(created, expires).toSeconds();
		if (seconds <= 0 || seconds > LONGEST_VALIDITY_SECONDS)
		{
			throw new IllegalArgumentException("a subkey made at " + created
				+ " expires after that and at " + created.plusSeconds(LONGEST_VALIDITY_SECONDS)
				+ " at the latest, not at " + expires);
		}
		return seconds;
	}

	/** Refuses, with the reason, a key that cannot bind a subkey now */
	private static void requireAbleToBind(final OpenPGPSecretKey primaryKey,
		final String fingerprint, final Date now, final OpenPGPImplementation implementation)
		throws InvalidKeyException
	{
		if (!primaryKey.isPrimaryKey())
		{
			throw new InvalidKeyException(
				"the key " + fingerprint + " is a subkey, and only a primary key binds a subkey");
		}
		OpenPgpSecretKeys.requireBound(primaryKey.getPublicKey(), now, implementation.policy());
		OpenPgpSecretKeys.requireSecretPartIn(primaryKey, fingerprint);
	}

	/**
	 * Makes the subkey, binds it and protects its secret part. A secret part that does not belong
	 * to the primary key's certificate signs a binding all the same, and only a check of the
	 * binding tells
	 */
	private static OpenPGPSecretKey boundSubkey(final OpenPGPSecretKey primaryKey,
		final String fingerprint, final SigningSubkeyAlgorithm algorithm, final Date created,
		final long validForSeconds, final char[] passphrase,
		final OpenPGPImplementation implementation) throws InvalidKeyException
	{
		try (SecretCopies copies = SecretCopies.open())
		{
			PGPKeyPair keyPair = algorithm.keyPairOf(implementation.pgpKeyPairGeneratorProvider()
				.get(PublicKeyPacket.VERSION_4, created));
			OpenPGPSecretKey subkey = new OpenPGPKeyEditor(primaryKey.getOpenPGPKey(),
				locked -> copies.hold(passphrase.clone()), implementation)
					.addSigningSubkey(keyPair,
						signedAt(created,
							subpackets -> subpackets.setKeyExpirationTime(false, validForSeconds)),
						signedAt(created, subpackets -> {
						}))
					.done().getSecretKey(keyPair.getPublicKey().getKeyIdentifier());
			if (!subkey.getPublicKey().isBoundAt(created))
			{
				throw new InvalidKeyException("the secret part of the primary key " + fingerprint
					+ " does not belong to its certificate: the subkey it bound does not verify"
					+ " with the certificate's key, so it was not written");
			}
			return subkey.unlock().changePassphrase(copies.hold(passphrase.clone()),
				implementation.pbeSecretKeyEncryptorFactory(false,
					SymmetricKeyAlgorithmTags.AES_256, HIGHEST_ITERATION_COUNT));
		}
		catch (PGPException refused)
		{
			// the checks before name every reason known here; whatever the implementation still
			// refuses is passed on with its own words
			throw new InvalidKeyException("the primary key " + fingerprint
				+ " cannot bind a new subkey: " + refused.getMessage(), refused);
		}
	}

	private static SignatureParameters.Callback signedAt(final Date created,
		final Consumer<PGPSignatureSubpacketGenerator> more)
	{
		return new SignatureParameters.Callback()
		{
			@Override
			public SignatureParameters apply(final SignatureParameters parameters)
			{
				return parameters.setSignatureCreationTime(created)
					.setHashedSubpacketsFunction(subpackets -> {
						more.accept(subpackets);
						return subpackets;
					});
			}
		};
	}

	/** The key ring in ASCII armor, without the comments that would name the user */
	private static byte[] armored(final PGPSecretKeyRing keyRing) throws IOException
	{
		ByteArrayOutputStream armored = new ByteArrayOutputStream();
		try (ArmoredOutputStream armor = ArmoredOutputStream.builder().build(armored))
		{
			keyRing.encode(armor);
		}
		return armored.toByteArray();
	}
}
