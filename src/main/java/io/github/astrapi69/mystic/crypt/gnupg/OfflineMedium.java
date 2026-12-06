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
import java.io.InputStream;
import java.lang.System.Logger.Level;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.bouncycastle.bcpg.ArmoredInputStream;
import org.bouncycastle.openpgp.PGPObjectFactory;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.bouncycastle.util.encoders.Hex;

/**
 * Reads what an offline medium holds of a release key, the folder lethenon's release-key steps
 * fill: {@code <keyid>-secret.asc}, {@code <keyid>-public.asc}, {@code <keyid>-revoke.asc} and
 * {@code ownertrust.txt}, the key id being the primary key's long id (mystic-crypt-ui#642, stage
 * 1b).
 * <p>
 * It says, per key, whether the secret copy holds the primary key's secret part or only a stub,
 * whether a public copy is there, whether the revocation certificate verifies against the primary
 * key, and when the primary key expires. Nothing is written and nothing is decrypted: the secret
 * copy is read for the public data it carries in the clear and for the form of its secret part,
 * never with a passphrase.
 */
public final class OfflineMedium
{

	/** The copies of a key the release-key steps write, named by the primary key's long id */
	private static final Pattern COPY = Pattern
		.compile("([0-9A-Fa-f]{16})-(secret|public|revoke)\\.asc");

	/** The owner trust gpg exports beside the copies */
	static final String OWNER_TRUST = "ownertrust.txt";

	/** No exported key ring of a person's key comes near this; a larger file is not read */
	private static final long MAXIMUM_FILE_SIZE = 1024 * 1024;

	private static final System.Logger LOGGER = System.getLogger(OfflineMedium.class.getName());

	private OfflineMedium()
	{
	}

	/**
	 * Reads a medium's folder
	 *
	 * @param folder
	 *            the folder the copies were written to, on the mounted medium
	 * @return the keys with a copy there, by long key id, and whether the owner trust is there
	 * @throws IOException
	 *             when the folder does not exist or cannot be listed
	 */
	public static MediumState read(final Path folder) throws IOException
	{
		if (!Files.isDirectory(folder))
		{
			throw new NoSuchFileException(folder.toString(), null, "no folder there");
		}
		List<MediumKey> keys = new ArrayList<>();
		for (String keyId : keyIdsIn(folder))
		{
			keys.add(keyOf(folder, keyId));
		}
		return new MediumState(folder, Files.isRegularFile(folder.resolve(OWNER_TRUST)), keys);
	}

	/** The long key ids the copies in the folder are named by, upper case, sorted */
	private static TreeSet<String> keyIdsIn(final Path folder) throws IOException
	{
		TreeSet<String> keyIds = new TreeSet<>();
		try (Stream<Path> files = Files.list(folder))
		{
			files.filter(Files::isRegularFile)
				.map(file -> COPY.matcher(file.getFileName().toString())).filter(Matcher::matches)
				.forEach(match -> keyIds.add(match.group(1).toUpperCase(Locale.ROOT)));
		}
		return keyIds;
	}

	private static MediumKey keyOf(final Path folder, final String keyId)
	{
		Path secretCopy = copyOf(folder, keyId, "secret");
		Path publicCopy = copyOf(folder, keyId, "public");
		Optional<PGPSecretKeyRing> secretRing = secretRingIn(secretCopy, keyId);
		MediumSecret secret = secretOf(secretCopy, secretRing);
		Optional<PGPPublicKeyRing> publicRing = secretRing.map(OfflineMedium::publicRingOf)
			.or(() -> publicRingIn(publicCopy, keyId));
		if (publicRing.isEmpty())
		{
			return new MediumKey(keyId, "", secret, publicCopy != null,
				RevocationCertificate.NOT_VALID, null);
		}
		PGPPublicKey primaryKey = publicRing.get().getPublicKey();
		Date expires = new OpenPGPCertificate(publicRing.get()).getPrimaryKey()
			.getKeyExpirationDate();
		return new MediumKey(keyId,
			Hex.toHexString(primaryKey.getFingerprint()).toUpperCase(Locale.ROOT), secret,
			publicCopy != null,
			RevocationCertificates.judge(revocationOf(folder, keyId), primaryKey),
			expires == null ? null : expires.toInstant());
	}

	private static MediumSecret secretOf(final Path secretCopy,
		final Optional<PGPSecretKeyRing> secretRing)
	{
		if (secretCopy == null)
		{
			return MediumSecret.NONE;
		}
		return secretRing.map(ring -> ring.getSecretKey().isPrivateKeyEmpty()
			? MediumSecret.STUB
			: MediumSecret.PRIMARY).orElse(MediumSecret.UNREADABLE);
	}

	/** The copy of the given kind, or {@code null} when the medium has none */
	private static Path copyOf(final Path folder, final String keyId, final String kind)
	{
		for (String name : List.of(keyId, keyId.toLowerCase(Locale.ROOT)))
		{
			Path copy = folder.resolve(name + "-" + kind + ".asc");
			if (Files.isRegularFile(copy))
			{
				return copy;
			}
		}
		return null;
	}

	/** The revocation certificate's path, which {@link RevocationCertificates#judge} reads */
	private static Path revocationOf(final Path folder, final String keyId)
	{
		Path copy = copyOf(folder, keyId, "revoke");
		return copy != null ? copy : folder.resolve(keyId + "-revoke.asc");
	}

	private static Optional<PGPSecretKeyRing> secretRingIn(final Path copy, final String keyId)
	{
		return objectsIn(copy).stream().filter(PGPSecretKeyRing.class::isInstance)
			.map(PGPSecretKeyRing.class::cast).filter(ring -> isKey(ring.getPublicKey(), keyId))
			.findFirst();
	}

	private static Optional<PGPPublicKeyRing> publicRingIn(final Path copy, final String keyId)
	{
		return objectsIn(copy).stream().filter(PGPPublicKeyRing.class::isInstance)
			.map(PGPPublicKeyRing.class::cast).filter(ring -> isKey(ring.getPublicKey(), keyId))
			.findFirst();
	}

	private static PGPPublicKeyRing publicRingOf(final PGPSecretKeyRing secretRing)
	{
		List<PGPPublicKey> publicKeys = new ArrayList<>();
		secretRing.getPublicKeys().forEachRemaining(publicKeys::add);
		return new PGPPublicKeyRing(publicKeys);
	}

	private static boolean isKey(final PGPPublicKey primaryKey, final String keyId)
	{
		return String.format("%016X", primaryKey.getKeyID()).equals(keyId);
	}

	/**
	 * The OpenPGP objects of an armored file; none when there is no such file or it cannot be read,
	 * which is logged
	 */
	private static List<Object> objectsIn(final Path copy)
	{
		if (copy == null)
		{
			return List.of();
		}
		List<Object> objects = new ArrayList<>();
		try
		{
			if (Files.size(copy) > MAXIMUM_FILE_SIZE)
			{
				throw new IOException("larger than an exported key");
			}
			try (InputStream in = new ArmoredInputStream(Files.newInputStream(copy)))
			{
				PGPObjectFactory factory = new PGPObjectFactory(in,
					new BcKeyFingerprintCalculator());
				for (Object object = factory.nextObject(); object != null; object = factory
					.nextObject())
				{
					objects.add(object);
				}
			}
		}
		catch (IOException unreadable)
		{
			LOGGER.log(Level.WARNING, "could not read the key copy " + copy, unreadable);
		}
		return objects;
	}

}
