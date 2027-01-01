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
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.security.UnrecoverableKeyException;
import java.util.Date;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPKey.OpenPGPPrivateKey;
import org.bouncycastle.openpgp.api.OpenPGPKey.OpenPGPSecretKey;
import org.bouncycastle.openpgp.api.OpenPGPKeyReader;
import org.bouncycastle.openpgp.api.OpenPGPPolicy;

import io.github.astrapi69.mystic.crypt.openpgp.certificate.KeySelfSignatures;

/**
 * Finds a key in a file by its full fingerprint and says why a key cannot be used, for the classes
 * of this package that sign with a secret key, bind, extend or revoke a subkey with one, or copy it
 */
final class OpenPgpSecretKeys
{

	/** A file of a few keys is some kilobytes, a large RSA key ring some tens */
	private static final long MAXIMUM_KEY_FILE_SIZE = 1024L * 1024L;

	/** A version 4 fingerprint, the form gpg names keys by */
	private static final Pattern FULL_FINGERPRINT = Pattern.compile("[0-9A-F]{40}");

	/**
	 * The coded count of the most bytes a passphrase is hashed over, 65,011,712 (RFC 9580,
	 * 3.7.1.3). Bouncy Castle's own choice for this protection is 65,536
	 */
	private static final int HIGHEST_ITERATION_COUNT = 0xFF;

	private static final HexFormat UPPER_CASE_HEX = HexFormat.of().withUpperCase();

	private OpenPgpSecretKeys()
	{
	}

	/**
	 * The fingerprint as gpg compares it: 40 hex digits in upper case, the spaces gpg prints
	 * between the groups removed
	 *
	 * @param named
	 *            the fingerprint as the caller wrote it
	 * @param whatItNames
	 *            what the fingerprint names, for the message of a refusal
	 * @return the fingerprint
	 * @throws IllegalArgumentException
	 *             if it is no full fingerprint
	 */
	static String fullFingerprint(final String named, final String whatItNames)
	{
		String fingerprint = Objects.requireNonNull(named, whatItNames).replace(" ", "")
			.toUpperCase(Locale.ROOT);
		if (!FULL_FINGERPRINT.matcher(fingerprint).matches())
		{
			throw new IllegalArgumentException(
				"name " + whatItNames + " by its full fingerprint of 40 hex digits, not '" + named
					+ "': a key ID can name more than one key");
		}
		return fingerprint;
	}

	/**
	 * The secret key with the fingerprint
	 *
	 * @param fingerprint
	 *            the full fingerprint of a primary key or a subkey
	 * @param secretKeys
	 *            the file with one or more secret keys, armored or binary
	 * @param implementation
	 *            the implementation of OpenPGP that reads the file
	 * @return the secret key, still locked
	 * @throws IOException
	 *             if the file holds no secret key that can be read
	 * @throws InvalidKeyException
	 *             if the file holds no key with that fingerprint
	 */
	static OpenPGPSecretKey named(final String fingerprint, final Path secretKeys,
		final OpenPGPImplementation implementation) throws IOException, InvalidKeyException
	{
		for (OpenPGPKey key : read(secretKeys, implementation))
		{
			for (OpenPGPSecretKey secretKey : key.getSecretKeys().values())
			{
				if (fingerprint.equals(fingerprintOf(secretKey.getPublicKey())))
				{
					return secretKey;
				}
			}
		}
		throw noKeyWith(fingerprint, secretKeys);
	}

	/**
	 * The certificate that holds the key with the fingerprint
	 *
	 * @param fingerprint
	 *            the full fingerprint of a primary key or a subkey
	 * @param certificates
	 *            the file with one or more public keys, armored or binary
	 * @param implementation
	 *            the implementation of OpenPGP that reads the file
	 * @return the certificate; that of a secret key when the file holds the secret key
	 * @throws IOException
	 *             if the file holds no key that can be read
	 * @throws InvalidKeyException
	 *             if the file holds no key with that fingerprint
	 */
	static OpenPGPCertificate certificateHolding(final String fingerprint, final Path certificates,
		final OpenPGPImplementation implementation) throws IOException, InvalidKeyException
	{
		return parsed(certificates, "key", implementation).stream()
			.filter(certificate -> certificate.getKeys().stream()
				.anyMatch(key -> fingerprint.equals(fingerprintOf(key))))
			.findFirst().orElseThrow(() -> noKeyWith(fingerprint, certificates));
	}

	/** The key of a certificate that holds one with the fingerprint */
	static OpenPGPComponentKey keyOf(final OpenPGPCertificate certificate, final String fingerprint)
	{
		return certificate.getKeys().stream().filter(key -> fingerprint.equals(fingerprintOf(key)))
			.findFirst().orElseThrow();
	}

	/**
	 * Refuses to sign for a subkey what others would pass over. gpg takes a further binding or
	 * revocation into a key it has only when it is dated later than the one before, and drops any
	 * other without a word. It is not later on a computer whose clock is behind, nor within the
	 * same second
	 *
	 * @param subkey
	 *            the subkey the primary key is about to sign
	 * @param signatureType
	 *            the type of the signature, for example {@link PGPSignature#SUBKEY_REVOCATION}
	 * @param whatItDid
	 *            what a signature of that type does to a subkey, for the message
	 * @param now
	 *            the time the new signature is dated
	 * @throws InvalidKeyException
	 *             if the subkey has a signature of that type that is not dated before now
	 */
	static void requireLaterThanTheLast(final OpenPGPComponentKey subkey, final int signatureType,
		final String whatItDid, final Date now) throws InvalidKeyException
	{
		for (Iterator<PGPSignature> earlier = subkey.getPGPPublicKey()
			.getSignaturesOfType(signatureType); earlier.hasNext();)
		{
			Date made = earlier.next().getCreationTime();
			if (!made.before(now))
			{
				throw new InvalidKeyException("the subkey " + fingerprintOf(subkey) + " was "
					+ whatItDid + " on " + made.toInstant() + ", which is not before now, "
					+ now.toInstant() + ": is the clock of this computer right?");
			}
		}
	}

	/**
	 * The secret part of a certificate's primary key, which signs something about a subkey of it
	 *
	 * @param certificate
	 *            the certificate. It says whether the primary key counts, not the secret key file:
	 *            the offline copy can be older than the last extension of its expiry
	 * @param primaryKeyFile
	 *            the file with the primary key's secret part, armored or binary
	 * @param passphrase
	 *            the passphrase of the primary key; it is only tried here
	 * @param now
	 *            the time
	 * @param implementation
	 *            the implementation of OpenPGP that reads the file
	 * @return the secret key, still locked
	 * @throws IOException
	 *             if the file holds no secret key that can be read
	 * @throws InvalidKeyException
	 *             if the primary key does not count now, or the file does not hold its secret part
	 * @throws UnrecoverableKeyException
	 *             if the passphrase does not open it
	 */
	static OpenPGPSecretKey primaryKeyOf(final OpenPGPCertificate certificate,
		final Path primaryKeyFile, final char[] passphrase, final Date now,
		final OpenPGPImplementation implementation)
		throws IOException, InvalidKeyException, UnrecoverableKeyException
	{
		requireBound(certificate.getPrimaryKey(), now, implementation.policy());
		String fingerprint = fingerprintOf(certificate.getPrimaryKey());
		OpenPGPSecretKey primaryKey = named(fingerprint, primaryKeyFile, implementation);
		requireSecretPartIn(primaryKey, fingerprint);
		requireOpenedBy(passphrase, primaryKey, fingerprint);
		return primaryKey;
	}

	private static InvalidKeyException noKeyWith(final String fingerprint, final Path file)
	{
		return new InvalidKeyException(file + " holds no key with the fingerprint " + fingerprint);
	}

	private static List<OpenPGPKey> read(final Path secretKeys,
		final OpenPGPImplementation implementation) throws IOException
	{
		// read as keys or certificates, so that a file of public keys alone is told apart from one
		// that cannot be read at all
		List<OpenPGPKey> keys = parsed(secretKeys, "secret key", implementation).stream()
			.filter(OpenPGPKey.class::isInstance).map(OpenPGPKey.class::cast).toList();
		if (keys.isEmpty())
		{
			throw new IOException(secretKeys + " holds no OpenPGP secret key, only public keys");
		}
		return keys;
	}

	/**
	 * The keys and certificates of a file, of which the message of a refusal says what is sought
	 */
	private static List<OpenPGPCertificate> parsed(final Path file, final String sought,
		final OpenPGPImplementation implementation) throws IOException
	{
		requireFile(file);
		long size = Files.size(file);
		if (size > MAXIMUM_KEY_FILE_SIZE)
		{
			throw new IOException(file + " has " + size + " bytes, more than a " + sought
				+ " file is read with (" + MAXIMUM_KEY_FILE_SIZE + ")");
		}
		List<OpenPGPCertificate> keys;
		try
		{
			keys = new OpenPGPKeyReader(implementation, implementation.policy())
				.parseKeysOrCertificates(Files.readAllBytes(file));
		}
		catch (IOException | RuntimeException unreadable)
		{
			// the parser meets bytes somebody else wrote: whatever it throws on them, the answer
			// is that no key could be read, never a stack trace
			throw new IOException(
				file + " holds no OpenPGP " + sought + " that can be read: " + Objects
					.toString(unreadable.getMessage(), unreadable.getClass().getSimpleName()),
				unreadable);
		}
		if (keys.isEmpty())
		{
			// text without any armor is no error to the parser, it finds nothing in it
			throw new IOException(file + " holds no OpenPGP " + sought);
		}
		return keys;
	}

	/**
	 * Refuses a key that does not count at the given time, with the reason
	 *
	 * @param key
	 *            a primary key or a subkey
	 * @param now
	 *            the time
	 * @param policy
	 *            what the implementation of OpenPGP accepts
	 * @throws InvalidKeyException
	 *             if the key is expired, revoked, not bound or too weak
	 */
	static void requireBound(final OpenPGPComponentKey key, final Date now,
		final OpenPGPPolicy policy) throws InvalidKeyException
	{
		KeySelfSignatures selfSignatures = new KeySelfSignatures(key.getCertificate());
		if (!selfSignatures.counts(key, now))
		{
			throw new InvalidKeyException(whyNotBound(key, selfSignatures, now, policy));
		}
	}

	/** Refuses a secret key file that holds only the stub gpg writes for a key kept elsewhere */
	static void requireSecretPartIn(final OpenPGPSecretKey secretKey, final String fingerprint)
		throws InvalidKeyException
	{
		if (secretKey.getPGPSecretKey().isPrivateKeyEmpty())
		{
			throw new InvalidKeyException("the secret key file holds only a stub of the key "
				+ fingerprint + ": its secret part lies elsewhere");
		}
	}

	/**
	 * Why a key does not count now. A key weaker than the policy accepts comes first: Bouncy Castle
	 * then rejects its self-signature as well, and the self-signature is not what the user has to
	 * change
	 */
	private static String whyNotBound(final OpenPGPComponentKey key,
		final KeySelfSignatures selfSignatures, final Date now, final OpenPGPPolicy policy)
	{
		String name = (key.isPrimaryKey() ? "the primary key " : "the subkey ")
			+ fingerprintOf(key);
		if (!policy.isAcceptablePublicKey(key.getPGPPublicKey()))
		{
			return name + " is too weak for the OpenPGP policy to accept: "
				+ key.getPGPPublicKey().getBitStrength() + " bits";
		}
		if (selfSignatures.isRevoked(key, now))
		{
			return name + " is revoked";
		}
		return selfSignatures.expirationBefore(key, now)
			.map(expiration -> name + " has expired on " + expiration)
			.orElse(name + " is not validly bound now");
	}

	/** Refuses a passphrase that does not open the secret part; an unprotected one needs none */
	static void requireOpenedBy(final char[] passphrase, final OpenPGPSecretKey secretKey,
		final String fingerprint) throws UnrecoverableKeyException
	{
		if (secretKey.isLocked() && !secretKey.isPassphraseCorrect(passphrase))
		{
			throw new UnrecoverableKeyException(
				"the passphrase does not open the secret key of " + fingerprint);
		}
	}

	/**
	 * The opened key protected with a passphrase in the form gpg reads: AES-256, the key derived
	 * from the passphrase with SHA-256 over {@link #HIGHEST_ITERATION_COUNT the most bytes} the
	 * format allows
	 *
	 * @param passphrase
	 *            the passphrase, not empty. Bouncy Castle may overwrite it
	 * @param opened
	 *            the opened key
	 * @param implementation
	 *            the implementation of OpenPGP that protects it
	 * @return the key, locked with the passphrase
	 * @throws PGPException
	 *             if the implementation refuses
	 */
	static OpenPGPSecretKey protectedWith(final char[] passphrase, final OpenPGPPrivateKey opened,
		final OpenPGPImplementation implementation) throws PGPException
	{
		return opened.changePassphrase(passphrase, implementation.pbeSecretKeyEncryptorFactory(
			false, SymmetricKeyAlgorithmTags.AES_256, HIGHEST_ITERATION_COUNT));
	}

	/** Refuses a name that is not a file */
	static void requireFile(final Path file) throws IOException
	{
		if (!Files.isRegularFile(file))
		{
			throw new IOException(file + " is not a file");
		}
	}

	/** The full fingerprint of a key, upper case hex */
	static String fingerprintOf(final OpenPGPComponentKey key)
	{
		return UPPER_CASE_HEX.formatHex(key.getPGPPublicKey().getFingerprint());
	}
}
