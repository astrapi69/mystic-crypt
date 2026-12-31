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
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPKey.OpenPGPSecretKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;

import io.github.astrapi69.mystic.crypt.io.OwnersFile;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * Copies single keys out of a secret key file into a new one under a passphrase of its own, without
 * gpg and without a GnuPG home: the primary key alone for an offline medium, or one signing subkey
 * alone for a build server.
 * <p>
 * Only the keys named are in the copy with their secret part. The certificate's primary key always
 * leads it, as a stub when it is not named, in the shape
 * {@code gpg --export-secret-subkeys '<fingerprint>!'} writes; the other subkeys are left out
 * altogether. {@code gpg --import} takes the copy. The file read is not changed.
 * <p>
 * The passphrase of the copy may be the old one or another. Every secret part in the copy is
 * protected with it, AES-256 with the key derived from the passphrase with SHA-256 over 65,011,712
 * bytes, the most the format allows, also when the file read is not protected at all.
 * <p>
 * A key that has expired or is revoked is copied like any other, since a backup is of use for it
 * too: an old encryption subkey still opens what was encrypted for it.
 * <p>
 * A secret key file says of its keys what was true when it was written. What the primary key signed
 * later, a new expiry {@link OpenPgpSubkeyExpiries} wrote for one, is in the public key; given that
 * too, the copy says both, and whoever reads it goes by the latest. The signatures are taken over
 * as they are: one that does not verify counts for no reader of the copy either.
 * <p>
 * The passphrases are the caller's: they are read and not cleared here. The copies made of them
 * here are overwritten. Bouncy Castle turns a passphrase into bytes of its own and does not
 * overwrite those, and the opened secret keys stay in memory until they are collected.
 */
public final class OpenPgpSecretKeyCopies
{

	private OpenPgpSecretKeyCopies()
	{
	}

	/**
	 * Copies the named keys into a new file only the user can read
	 *
	 * @param secretKeyFile
	 *            the file with the secret keys, armored or binary, as {@code gpg --armor
	 *            --export-secret-keys} writes it
	 * @param fingerprints
	 *            the full fingerprints of the keys to copy, a primary key and its subkeys or some
	 *            of them; upper or lower case, with or without the spaces gpg prints between its
	 *            groups
	 * @param copyFile
	 *            the file the copy is written into, armored. It must not be there yet, so that no
	 *            key is ever overwritten; nothing is written when a step fails
	 * @param passphrase
	 *            the passphrase that opens the named keys; ignored for one that is not protected
	 * @param copyPassphrase
	 *            the passphrase that protects the keys in the copy
	 * @return the keys copied
	 * @throws IOException
	 *             if a file cannot be read or written, the secret key file holds no secret key that
	 *             can be read, or the file of the copy is there already
	 * @throws InvalidKeyException
	 *             if the named keys are not in the file as keys of one primary key, or the file
	 *             holds only a stub of one of them
	 * @throws UnrecoverableKeyException
	 *             if the passphrase does not open one of the named keys
	 * @throws GeneralSecurityException
	 *             of these two kinds only
	 * @throws IllegalArgumentException
	 *             if no key is named, one is not named by a full fingerprint of 40 hex digits, or
	 *             the passphrase of the copy is empty
	 */
	public static OpenPgpSecretKeysCopied copy(final Path secretKeyFile,
		final List<String> fingerprints, final Path copyFile, final char[] passphrase,
		final char[] copyPassphrase) throws IOException, GeneralSecurityException
	{
		return copy(secretKeyFile, fingerprints, copyFile, passphrase, copyPassphrase,
			new BcOpenPGPImplementation());
	}

	/**
	 * Copies the named keys as {@link #copy(Path, List, Path, char[], char[])} does, into a copy
	 * that also says of them what the public key says, a later expiry for one
	 *
	 * @param secretKeyFile
	 *            the file with the secret keys, armored or binary, as {@code gpg --armor
	 *            --export-secret-keys} writes it
	 * @param certificateFile
	 *            the file with the public key that holds every key named, armored or binary, as
	 *            {@code gpg --armor --export} writes it; it is only read
	 * @param fingerprints
	 *            the full fingerprints of the keys to copy, a primary key and its subkeys or some
	 *            of them; upper or lower case, with or without the spaces gpg prints between its
	 *            groups
	 * @param copyFile
	 *            the file the copy is written into, armored. It must not be there yet, so that no
	 *            key is ever overwritten; nothing is written when a step fails
	 * @param passphrase
	 *            the passphrase that opens the named keys; ignored for one that is not protected
	 * @param copyPassphrase
	 *            the passphrase that protects the keys in the copy
	 * @return the keys copied
	 * @throws IOException
	 *             if a file cannot be read or written, one holds no key that can be read, or the
	 *             file of the copy is there already
	 * @throws InvalidKeyException
	 *             if the named keys are not in both files as keys of one primary key, or the secret
	 *             key file holds only a stub of one of them
	 * @throws UnrecoverableKeyException
	 *             if the passphrase does not open one of the named keys
	 * @throws GeneralSecurityException
	 *             of these two kinds only
	 * @throws IllegalArgumentException
	 *             if no key is named, one is not named by a full fingerprint of 40 hex digits, or
	 *             the passphrase of the copy is empty
	 */
	public static OpenPgpSecretKeysCopied copy(final Path secretKeyFile, final Path certificateFile,
		final List<String> fingerprints, final Path copyFile, final char[] passphrase,
		final char[] copyPassphrase) throws IOException, GeneralSecurityException
	{
		OpenPGPImplementation implementation = new BcOpenPGPImplementation();
		requirePassphraseOfTheCopy(copyPassphrase);
		Set<String> named = fullFingerprints(fingerprints);
		OpenPGPKey key = keyOf(named, secretKeyFile, implementation);
		return copy(key, publicKeyOf(key, named, certificateFile, implementation), named, copyFile,
			passphrase, copyPassphrase, implementation);
	}

	/**
	 * Copies the named keys as {@link #copy(Path, List, Path, char[], char[])} does, with the given
	 * implementation of OpenPGP
	 */
	static OpenPgpSecretKeysCopied copy(final Path secretKeyFile, final List<String> fingerprints,
		final Path copyFile, final char[] passphrase, final char[] copyPassphrase,
		final OpenPGPImplementation implementation) throws IOException, GeneralSecurityException
	{
		requirePassphraseOfTheCopy(copyPassphrase);
		Set<String> named = fullFingerprints(fingerprints);
		OpenPGPKey key = keyOf(named, secretKeyFile, implementation);
		return copy(key, key, named, copyFile, passphrase, copyPassphrase, implementation);
	}

	private static OpenPgpSecretKeysCopied copy(final OpenPGPKey key,
		final OpenPGPCertificate publicKey, final Set<String> named, final Path copyFile,
		final char[] passphrase, final char[] copyPassphrase,
		final OpenPGPImplementation implementation) throws IOException, GeneralSecurityException
	{
		List<PGPSecretKey> ring = new ArrayList<>();
		List<String> copied = new ArrayList<>();
		try
		{
			for (OpenPGPSecretKey secretKey : key.getSecretKeys().values())
			{
				String fingerprint = OpenPgpSecretKeys.fingerprintOf(secretKey.getPublicKey());
				if (named.contains(fingerprint))
				{
					ring.add(PGPSecretKey.replacePublicKey(
						protectedWith(copyPassphrase, secretKey, fingerprint, passphrase,
							implementation).getPGPSecretKey(),
						publicPartOf(secretKey, fingerprint, publicKey)));
					copied.add(fingerprint);
				}
				else if (secretKey.isPrimaryKey())
				{
					ring.add(GnuPgKeyFile.stubOf(publicPartOf(secretKey, fingerprint, publicKey)));
				}
			}
		}
		catch (PGPException refused)
		{
			// the checks before name every reason known here; whatever the implementation still
			// refuses is passed on with its own words
			throw new InvalidKeyException("the key " + String.join(" or ", named)
				+ " cannot be copied: " + refused.getMessage(), refused);
		}
		OwnersFile.writeNew(copyFile, KeyRingArmor.of(new PGPSecretKeyRing(ring)));
		return new OpenPgpSecretKeysCopied(OpenPgpSecretKeys.fingerprintOf(key.getPrimaryKey()),
			copied);
	}

	private static void requirePassphraseOfTheCopy(final char[] copyPassphrase)
	{
		if (copyPassphrase.length == 0)
		{
			throw new IllegalArgumentException(
				"a passphrase of the copy is required: no secret key is written without one");
		}
	}

	private static Set<String> fullFingerprints(final List<String> fingerprints)
	{
		Set<String> named = new LinkedHashSet<>();
		fingerprints.forEach(
			fingerprint -> named.add(OpenPgpSecretKeys.fullFingerprint(fingerprint, "each key")));
		return named;
	}

	/** The one key that holds every key named, refused when a name is not among its keys */
	private static OpenPGPKey keyOf(final Set<String> named, final Path secretKeyFile,
		final OpenPGPImplementation implementation) throws IOException, InvalidKeyException
	{
		String first = named.stream().findFirst()
			.orElseThrow(() -> new IllegalArgumentException("name at least one key to copy"));
		OpenPGPKey key = OpenPgpSecretKeys.named(first, secretKeyFile, implementation)
			.getOpenPGPKey();
		Set<String> missing = missingIn(
			key.getSecretKeys().values().stream().map(OpenPGPSecretKey::getPublicKey), named);
		if (!missing.isEmpty())
		{
			throw new InvalidKeyException(secretKeyFile + " does not hold "
				+ String.join(", ", missing) + " as a key of the same primary key as " + first
				+ ": a copy holds keys of one primary key");
		}
		return key;
	}

	/** The public key of the secret key, refused when it does not hold every key named */
	private static OpenPGPCertificate publicKeyOf(final OpenPGPKey key, final Set<String> named,
		final Path certificateFile, final OpenPGPImplementation implementation)
		throws IOException, InvalidKeyException
	{
		OpenPGPCertificate publicKey = OpenPgpSecretKeys.certificateHolding(
			OpenPgpSecretKeys.fingerprintOf(key.getPrimaryKey()), certificateFile, implementation);
		Set<String> missing = missingIn(publicKey.getKeys().stream(), named);
		if (!missing.isEmpty())
		{
			throw new InvalidKeyException(
				certificateFile + " does not hold " + String.join(", ", missing)
					+ ": the public key is older than what is to be copied");
		}
		return publicKey;
	}

	private static Set<String> missingIn(final Stream<OpenPGPComponentKey> keys,
		final Set<String> named)
	{
		Set<String> missing = new LinkedHashSet<>(named);
		keys.map(OpenPgpSecretKeys::fingerprintOf).forEach(missing::remove);
		return missing;
	}

	/** The public part with everything the secret key file and the public key say about the key */
	private static PGPPublicKey publicPartOf(final OpenPGPSecretKey secretKey,
		final String fingerprint, final OpenPGPCertificate publicKey) throws PGPException
	{
		return PGPPublicKey.join(secretKey.getPGPSecretKey().getPublicKey(),
			OpenPgpSecretKeys.keyOf(publicKey, fingerprint).getPGPPublicKey(), false, false);
	}

	private static OpenPGPSecretKey protectedWith(final char[] copyPassphrase,
		final OpenPGPSecretKey secretKey, final String fingerprint, final char[] passphrase,
		final OpenPGPImplementation implementation) throws GeneralSecurityException, PGPException
	{
		OpenPgpSecretKeys.requireSecretPartIn(secretKey, fingerprint);
		OpenPgpSecretKeys.requireOpenedBy(passphrase, secretKey, fingerprint);
		try (SecretCopies copies = SecretCopies.open())
		{
			return OpenPgpSecretKeys.protectedWith(copies.hold(copyPassphrase.clone()),
				secretKey.unlock(locked -> copies.hold(passphrase.clone())), implementation);
		}
	}
}
