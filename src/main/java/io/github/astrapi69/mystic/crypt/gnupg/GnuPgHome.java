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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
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

import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.BCPGOutputStream;
import org.bouncycastle.bcpg.ContainedPacket;
import org.bouncycastle.bcpg.Packet;
import org.bouncycastle.bcpg.PacketFormat;
import org.bouncycastle.bcpg.PacketTags;
import org.bouncycastle.gpg.keybox.KeyBlob;
import org.bouncycastle.gpg.keybox.PublicKeyRingBlob;
import org.bouncycastle.gpg.keybox.bc.BcKeyBox;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPUserId;
import org.bouncycastle.util.encoders.Hex;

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
		requireHome(home);
		SecretKeyFiles secretKeyFiles = SecretKeyFiles.in(home.resolve(PRIVATE_KEYS));
		List<KeyRingState> rings = new ArrayList<>();
		for (PGPPublicKeyRing ring : keyRingsOf(home))
		{
			rings.add(stateOf(ring, secretKeyFiles, home.resolve(REVOCATIONS)));
		}
		return rings;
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
		Optional<PGPPublicKeyRing> ring = ringHolding(home, fullFingerprint(fingerprint));
		if (ring.isEmpty())
		{
			return Optional.empty();
		}
		return Optional.of(asExported(ring.get()));
	}

	/**
	 * The certificate without what gpg keeps for itself: signatures marked as local, and the trust
	 * packets of the keybox (RFC 9580, 5.10). Bouncy Castle 1.87 leaves both out when it encodes
	 * for a transfer, but for the trust packets behind the signatures of the primary key itself
	 */
	private static byte[] asExported(final PGPPublicKeyRing ring) throws IOException
	{
		ByteArrayOutputStream forTransfer = new ByteArrayOutputStream();
		ring.encode(forTransfer, true);
		ByteArrayOutputStream exported = new ByteArrayOutputStream();
		BCPGInputStream packets = new BCPGInputStream(
			new ByteArrayInputStream(forTransfer.toByteArray()));
		BCPGOutputStream out = new BCPGOutputStream(exported, PacketFormat.ROUNDTRIP);
		for (Packet packet = packets.readPacket(); packet != null; packet = packets.readPacket())
		{
			if (packet.getPacketTag() != PacketTags.TRUST)
			{
				out.writePacket((ContainedPacket)packet);
			}
		}
		return exported.toByteArray();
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
		Optional<PGPPublicKeyRing> ring = ringHolding(home, wanted);
		if (ring.isEmpty())
		{
			return Optional.empty();
		}
		PGPPublicKey key = ring.get().getPublicKey(Hex.decode(wanted));
		return SecretKeyFiles.in(home.resolve(PRIVATE_KEYS))
			.fileOf(key.getPublicKeyPacket().getKey());
	}

	/** A full fingerprint as gpg prints it, in the form {@link #fingerprintOf} writes */
	private static String fullFingerprint(final String fingerprint)
	{
		return fingerprint.replaceAll("\\s", "").toUpperCase(Locale.ROOT);
	}

	/** The certificate of the home that holds the key with the given fingerprint */
	private static Optional<PGPPublicKeyRing> ringHolding(final Path home, final String wanted)
		throws IOException
	{
		requireHome(home);
		for (PGPPublicKeyRing ring : keyRingsOf(home))
		{
			for (PGPPublicKey key : ring)
			{
				if (wanted.equals(fingerprintOf(key)))
				{
					return Optional.of(ring);
				}
			}
		}
		return Optional.empty();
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
			return keyRingsIn(content);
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
	private static List<PGPPublicKeyRing> keyRingsIn(final byte[] keybox) throws IOException
	{
		List<PGPPublicKeyRing> rings = new ArrayList<>();
		for (KeyBlob blob : new BcKeyBox(keybox).getKeyBlobs())
		{
			if (blob instanceof PublicKeyRingBlob publicKeys)
			{
				rings.add(publicKeys.getPGPPublicKeyRing());
			}
		}
		return rings;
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

	private static KeyRingState stateOf(final PGPPublicKeyRing ring,
		final SecretKeyFiles secretKeyFiles, final Path revocations)
	{
		OpenPGPCertificate certificate = new OpenPGPCertificate(ring);
		List<KeyState> keys = new ArrayList<>();
		for (OpenPGPComponentKey key : certificate.getKeys())
		{
			keys.add(stateOf(key, ring.getPublicKey(), secretKeyFiles));
		}
		String fingerprint = fingerprintOf(ring.getPublicKey());
		RevocationCertificate revocationCertificate = RevocationCertificates
			.judge(revocations.resolve(fingerprint + ".rev"), ring.getPublicKey());
		return new KeyRingState(fingerprint, firstUserIdOf(certificate), keys,
			revocationCertificate);
	}

	private static KeyState stateOf(final OpenPGPComponentKey key, final PGPPublicKey primaryKey,
		final SecretKeyFiles secretKeyFiles)
	{
		PGPPublicKey publicKey = key.getPGPPublicKey();
		Date expires = key.getKeyExpirationDate();
		return new KeyState(fingerprintOf(publicKey), key.isPrimaryKey(),
			KeyNames.algorithmOf(publicKey), KeyNames.usageOf(key.getKeyFlags()),
			publicKey.getCreationTime().toInstant(), expires == null ? null : expires.toInstant(),
			secretKeyFiles.of(publicKey.getPublicKeyPacket().getKey()),
			KeyRevocations.revokedSince(publicKey, primaryKey).orElse(null),
			KeyRevocations.nothingSignedCounts(publicKey, primaryKey));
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
