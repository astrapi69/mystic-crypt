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
package io.github.astrapi69.mystic.crypt.gnupg;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Predicate;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;

import org.bouncycastle.gpg.keybox.KeyBlob;
import org.bouncycastle.gpg.keybox.PublicKeyRingBlob;
import org.bouncycastle.gpg.keybox.bc.BcKeyBox;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPUserId;
import org.bouncycastle.util.encoders.Hex;

import io.github.astrapi69.mystic.crypt.openpgp.certificate.ImportedKeys;
import io.github.astrapi69.mystic.crypt.openpgp.certificate.KeySelfSignatures;

/**
 * Reads a GnuPG home with Bouncy Castle's OpenPGP readers, for display: the certificates of its
 * keybox, for every key where its secret part is and whether it was revoked, and whether gpg keeps
 * a revocation certificate for each primary key. For a signer it finds one key: the certificate
 * that holds it, and the file that holds its secret part as gpg keeps it, which the signer opens
 * itself.
 * <p>
 * Nothing is written and nothing is decrypted: the keybox holds public keys only, the key files are
 * matched by the public part they carry in the clear, and gpg is never run. That is the line the
 * maintainer's decision for release keys draws (mystic-crypt-ui,
 * docs/decisions/release-key-openpgp-2026-10-29.md): gpg's store is read, never written.
 */
public final class GnuPgHome
{

	/** The keybox gpg keeps its public keys in since version 2.1 */
	static final String KEYBOX = "pubring.kbx";

	/** The keyring of the versions before 2.1, which this reader does not read */
	static final String LEGACY_KEYRING = "pubring.gpg";

	/** Where gpg's agent keeps the secret parts, one file per key */
	static final String PRIVATE_KEYS = "private-keys-v1.d";

	/** Where gpg keeps the revocation certificate it writes with every new primary key */
	static final String REVOCATIONS = "openpgp-revocs.d";

	/** A keybox of a few thousand keys stays far below this; a larger file is not parsed */
	private static final long MAXIMUM_KEYBOX_SIZE = 64L * 1024 * 1024;

	/** The shortest name a key is found by: the long key id */
	private static final int SHORTEST_KEY_NAME = 16;

	private GnuPgHome()
	{
	}

	/**
	 * Reads every certificate of a GnuPG home
	 *
	 * @param home
	 *            the GnuPG home, for example {@code ~/.gnupg}
	 * @return the certificates in the order the keybox holds them, empty when it has no keybox
	 * @throws IOException
	 *             when the home does not exist, holds a keyring of the format before GnuPG 2.1, or
	 *             its keybox cannot be read
	 */
	public static List<KeyRingState> read(final Path home) throws IOException
	{
		return statesOf(home, every -> true).toList();
	}

	/**
	 * Reads the one certificate that holds the key with the given fingerprint, a primary key or a
	 * subkey, as {@link #read} does: what the other keys of the home say of it counts, for example
	 * a revocation by its designated revoker. The state of no other certificate is worked out
	 *
	 * @param home
	 *            the GnuPG home, for example {@code ~/.gnupg}
	 * @param fingerprint
	 *            the full fingerprint of the key, upper or lower case, with or without the spaces
	 *            gpg prints between its groups
	 * @return the certificate, empty when none of the home holds that key
	 * @throws IOException
	 *             when the home does not exist, holds a keyring of the format before GnuPG 2.1, or
	 *             its keybox cannot be read
	 */
	public static Optional<KeyRingState> readCertificateOf(final Path home,
		final String fingerprint) throws IOException
	{
		String wanted = fullFingerprint(fingerprint);
		return statesOf(home, certificate -> isHeldBy(certificate, wanted)).findFirst();
	}

	private static Stream<KeyRingState> statesOf(final Path home,
		final Predicate<PGPPublicKeyRing> wanted) throws IOException
	{
		requireHome(home);
		SecretKeyFiles secretKeyFiles = SecretKeyFiles.in(home.resolve(PRIVATE_KEYS));
		ImportedKeys keys = ImportedKeys
			.ofAKeyRing(keyRingsOf(home).stream().map(OpenPGPCertificate::new).toList());
		return keys.certificates().stream()
			.filter(certificate -> wanted.test(certificate.getPGPPublicKeyRing()))
			.map(certificate -> stateOf(certificate, keys.selfSignaturesOf(certificate),
				secretKeyFiles, home.resolve(REVOCATIONS)));
	}

	/**
	 * Finds a certificate by the fingerprint or the long key id of its primary key, written in any
	 * of the ways people write them: upper or lower case, in groups, with {@code 0x} in front
	 *
	 * @param rings
	 *            the certificates to search
	 * @param name
	 *            the fingerprint or the long key id
	 * @return the certificate, empty when none of them has that primary key
	 */
	public static Optional<KeyRingState> find(final List<KeyRingState> rings, final String name)
	{
		String wanted = name.replaceAll("\\s", "").toUpperCase(Locale.ROOT);
		String key = wanted.startsWith("0X") ? wanted.substring(2) : wanted;
		if (key.length() < SHORTEST_KEY_NAME)
		{
			return Optional.empty();
		}
		return rings.stream().filter(ring -> ring.fingerprint().endsWith(key)).findFirst();
	}

	/**
	 * The certificate that holds the key with the given fingerprint, a primary key or a subkey,
	 * encoded as {@code gpg --export} writes it, without the trust packets and the local signatures
	 * gpg keeps in its keybox. Nothing secret is read
	 *
	 * @param home
	 *            the GnuPG home, for example {@code ~/.gnupg}
	 * @param fingerprint
	 *            the full fingerprint of the key, upper or lower case, with or without the spaces
	 *            gpg prints between its groups
	 * @return the encoded certificate, empty when no certificate of the home holds that key
	 * @throws IOException
	 *             when the home does not exist, holds a keyring of the format before GnuPG 2.1, or
	 *             its keybox cannot be read
	 */
	public static Optional<byte[]> certificateOf(final Path home, final String fingerprint)
		throws IOException
	{
		Optional<KeyboxCertificate> certificate = certificateHolding(home,
			fullFingerprint(fingerprint));
		return certificate.isEmpty()
			? Optional.empty()
			: Optional.of(certificate.get().asExported());
	}

	/**
	 * The file of the home's {@code private-keys-v1.d} that holds the secret part of the key with
	 * the given fingerprint, as gpg keeps it, protected or not. The file is found by the public
	 * part it carries in the clear; nothing is decrypted
	 *
	 * @param home
	 *            the GnuPG home, for example {@code ~/.gnupg}
	 * @param fingerprint
	 *            the full fingerprint of the key, upper or lower case, with or without the spaces
	 *            gpg prints between its groups
	 * @return the file, empty when the home holds no such key, or its public part only: the secret
	 *         part taken offline or kept on a smartcard
	 * @throws IOException
	 *             when the home does not exist, holds a keyring of the format before GnuPG 2.1, or
	 *             its keybox cannot be read
	 */
	public static Optional<Path> secretKeyFileOf(final Path home, final String fingerprint)
		throws IOException
	{
		String wanted = fullFingerprint(fingerprint);
		Optional<KeyboxCertificate> certificate = certificateHolding(home, wanted);
		if (certificate.isEmpty())
		{
			return Optional.empty();
		}
		PGPPublicKey key = certificate.get().ring().getPublicKey(Hex.decode(wanted));
		return SecretKeyFiles.in(home.resolve(PRIVATE_KEYS))
			.fileOf(key.getPublicKeyPacket().getKey());
	}

	/** A full fingerprint as gpg prints it, in the form {@link #fingerprintOf} writes */
	private static String fullFingerprint(final String fingerprint)
	{
		return fingerprint.replaceAll("\\s", "").toUpperCase(Locale.ROOT);
	}

	/** The certificate of the home that holds the key with the given fingerprint */
	private static Optional<KeyboxCertificate> certificateHolding(final Path home,
		final String wanted) throws IOException
	{
		requireHome(home);
		return certificatesOf(home).stream()
			.filter(certificate -> isHeldBy(certificate.ring(), wanted)).findFirst();
	}

	/** Whether one of the keys of a certificate has the given fingerprint */
	private static boolean isHeldBy(final PGPPublicKeyRing certificate, final String wanted)
	{
		return StreamSupport.stream(certificate.spliterator(), false)
			.anyMatch(key -> wanted.equals(fingerprintOf(key)));
	}

	private static void requireHome(final Path home) throws NoSuchFileException
	{
		if (!Files.isDirectory(home))
		{
			throw new NoSuchFileException(home.toString(), null, "no GnuPG home there");
		}
	}

	/**
	 * The GnuPG home gpg itself uses: the one {@code GNUPGHOME} names, else {@code ~/.gnupg}
	 *
	 * @param environment
	 *            the environment to read {@code GNUPGHOME} from
	 * @param userHome
	 *            the user's home directory
	 * @return the home
	 */
	public static Path defaultHome(final Map<String, String> environment, final String userHome)
	{
		String configured = environment.get("GNUPGHOME");
		return configured != null && !configured.isBlank()
			? Path.of(configured)
			: Path.of(userHome, ".gnupg");
	}

	private static List<PGPPublicKeyRing> keyRingsOf(final Path home) throws IOException
	{
		return certificatesOf(home).stream().map(KeyboxCertificate::ring).toList();
	}

	private static List<KeyboxCertificate> certificatesOf(final Path home) throws IOException
	{
		Path keybox = home.resolve(KEYBOX);
		if (!Files.isRegularFile(keybox))
		{
			requireNoLegacyKeyring(home);
			return List.of();
		}
		if (Files.size(keybox) > MAXIMUM_KEYBOX_SIZE)
		{
			throw new IOException(keybox + " is larger than " + MAXIMUM_KEYBOX_SIZE
				+ " bytes, which no keybox of a person's keys reaches; it is not read");
		}
		byte[] content = Files.readAllBytes(keybox);
		try
		{
			return certificatesIn(content);
		}
		catch (IOException | RuntimeException unreadable)
		{
			// the parser meets bytes that may be damaged or half written: whatever it throws on
			// them, the answer is that this file cannot be read, as the callers are promised
			throw new IOException(keybox + " cannot be read as a keybox: "
				+ Objects.toString(unreadable.getMessage(), unreadable.getClass().getSimpleName()),
				unreadable);
		}
	}

	/** The OpenPGP certificates of a keybox; a certificate gpgsm keeps there is passed over */
	private static List<KeyboxCertificate> certificatesIn(final byte[] keybox) throws IOException
	{
		List<KeyboxCertificate> certificates = new ArrayList<>();
		for (KeyBlob blob : new BcKeyBox(keybox).getKeyBlobs())
		{
			if (blob instanceof PublicKeyRingBlob publicKeys)
			{
				certificates.add(new KeyboxCertificate(publicKeys.getPGPPublicKeyRing(),
					publicKeys.getKeyBytes()));
			}
		}
		return certificates;
	}

	private static void requireNoLegacyKeyring(final Path home) throws IOException
	{
		Path legacy = home.resolve(LEGACY_KEYRING);
		if (Files.exists(legacy))
		{
			throw new IOException(legacy + " is a keyring in the format before GnuPG 2.1, which "
				+ "this view does not read; it reads " + KEYBOX + ", the keybox gpg writes since");
		}
	}

	private static KeyRingState stateOf(final OpenPGPCertificate certificate,
		final KeySelfSignatures selfSignatures, final SecretKeyFiles secretKeyFiles,
		final Path revocations)
	{
		PGPPublicKey primaryKey = certificate.getPrimaryKey().getPGPPublicKey();
		List<KeyState> keys = new ArrayList<>();
		for (OpenPGPComponentKey key : certificate.getKeys())
		{
			keys.add(stateOf(key, selfSignatures, secretKeyFiles));
		}
		String fingerprint = fingerprintOf(primaryKey);
		RevocationCertificate revocationCertificate = RevocationCertificates
			.judge(revocations.resolve(fingerprint + ".rev"), primaryKey);
		return new KeyRingState(fingerprint, firstUserIdOf(certificate), keys,
			revocationCertificate);
	}

	private static KeyState stateOf(final OpenPGPComponentKey key,
		final KeySelfSignatures selfSignatures, final SecretKeyFiles secretKeyFiles)
	{
		PGPPublicKey publicKey = key.getPGPPublicKey();
		Date now = new Date();
		return new KeyState(fingerprintOf(publicKey), key.isPrimaryKey(),
			KeyNames.algorithmOf(publicKey),
			KeyNames.usageOf(selfSignatures.usageOf(key, now).orElse(null)),
			publicKey.getCreationTime().toInstant(),
			selfSignatures.expirationOf(key, now).orElse(null),
			secretKeyFiles.of(publicKey.getPublicKeyPacket().getKey()),
			selfSignatures.revocations().revokedSince(publicKey).orElse(null),
			selfSignatures.revocations().nothingSignedCounts(publicKey));
	}

	private static String firstUserIdOf(final OpenPGPCertificate certificate)
	{
		return certificate.getAllUserIds().stream().findFirst().map(OpenPGPUserId::getUserId)
			.orElse("");
	}

	private static String fingerprintOf(final PGPPublicKey publicKey)
	{
		return Hex.toHexString(publicKey.getFingerprint()).toUpperCase(Locale.ROOT);
	}
}
