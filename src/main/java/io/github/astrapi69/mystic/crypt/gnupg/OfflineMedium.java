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
import java.util.Comparator;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.SortedMap;
import java.util.TreeMap;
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

import io.github.astrapi69.mystic.crypt.openpgp.certificate.KeySelfSignatures;

/**
 * Reads what an offline medium holds of a release key, the folder lethenon's release-key steps
 * fill: {@code <keyid>-secret.asc}, {@code <keyid>-public.asc}, {@code <keyid>-revoke.asc} and
 * {@code ownertrust.txt}, the key id being the primary key's long id (mystic-crypt-ui#642, stage
 * 1b). The copies may be named {@code release-key-secret.asc}, {@code release-key-public.asc} and
 * {@code release-key-revoke.asc} instead, also with a word on what the copy is for in between, as
 * in {@code release-key-primary-secret.asc}: they are the copies of one key, whose id is read from
 * them. Of several secret copies of a key the one that holds the most counts.
 * <p>
 * It says, per key, whether the secret copy holds the primary key's secret part or only a stub,
 * whether a public copy is there, whether the revocation certificate verifies against the primary
 * key, and when the primary key expires. Nothing is written and nothing is decrypted: the secret
 * copy is read for the public data it carries in the clear and for the form of its secret part,
 * never with a passphrase.
 */
public final class OfflineMedium
{

	/** What the copies of a release key are named when its key id is not in their names */
	private static final String RELEASE_KEY = "release-key";

	/**
	 * The copies of a key, named by the primary key's long id, or {@value #RELEASE_KEY} with or
	 * without a word on what the copy is for
	 */
	private static final Pattern COPY = Pattern.compile("(?:(?<id>[0-9A-Fa-f]{16})|" + RELEASE_KEY
		+ "(?:-[a-z]+)*)-(?<kind>secret|public|revoke)\\.asc");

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
		copiesIn(folder).forEach((keyId, copies) -> keys.add(keyOf(keyId, copies)));
		return new MediumState(folder, Files.isRegularFile(folder.resolve(OWNER_TRUST)), keys);
	}

	/** The copies in the folder by the long id of their key, upper case, sorted */
	private static SortedMap<String, Copies> copiesIn(final Path folder) throws IOException
	{
		SortedMap<String, Copies> named = new TreeMap<>();
		try (Stream<Path> files = Files.list(folder))
		{
			files.filter(Files::isRegularFile).sorted().forEach(file -> {
				Matcher copy = COPY.matcher(file.getFileName().toString());
				if (copy.matches())
				{
					String keyId = Objects.requireNonNullElse(copy.group("id"), RELEASE_KEY);
					named.computeIfAbsent(keyId.toUpperCase(Locale.ROOT), key -> new Copies())
						.add(copy.group("kind"), file);
				}
			});
		}
		Copies ofTheReleaseKey = named.remove(RELEASE_KEY.toUpperCase(Locale.ROOT));
		if (ofTheReleaseKey != null)
		{
			named.computeIfAbsent(keyIdIn(ofTheReleaseKey), key -> new Copies())
				.addAll(ofTheReleaseKey);
		}
		return named;
	}

	/**
	 * The long id of the key the copies named {@value #RELEASE_KEY} are of: the first primary key
	 * one of them holds, or that name when none can be read, so that they are reported and not
	 * passed over
	 */
	private static String keyIdIn(final Copies copies)
	{
		return Stream
			.concat(
				copies.secret.stream().flatMap(List::stream).map(PGPSecretKeyRing::getPublicKey),
				copies.published.stream().flatMap(List::stream).map(PGPPublicKeyRing::getPublicKey))
			.map(OfflineMedium::keyIdOf).findFirst().orElse(RELEASE_KEY);
	}

	private static MediumKey keyOf(final String keyId, final Copies copies)
	{
		boolean publicCopy = !copies.published.isEmpty();
		MediumSecret secret = copies.secret.stream().map(copy -> secretIn(copy, keyId))
			.min(Comparator.naturalOrder()).orElse(MediumSecret.NONE);
		Optional<PGPPublicKeyRing> publicRing = Stream
			.concat(copies.secret.stream().flatMap(List::stream).map(OfflineMedium::publicRingOf),
				copies.published.stream().flatMap(List::stream))
			.filter(ring -> keyIdOf(ring.getPublicKey()).equals(keyId)).findFirst();
		if (publicRing.isEmpty())
		{
			return new MediumKey(keyId, "", secret, publicCopy, RevocationCertificate.NOT_VALID,
				null);
		}
		PGPPublicKey primaryKey = publicRing.get().getPublicKey();
		OpenPGPCertificate certificate = new OpenPGPCertificate(publicRing.get());
		return new MediumKey(keyId,
			Hex.toHexString(primaryKey.getFingerprint()).toUpperCase(Locale.ROOT), secret,
			publicCopy, revocationIn(copies.revocation, primaryKey),
			new KeySelfSignatures(certificate).expirationOf(certificate.getPrimaryKey(), new Date())
				.orElse(null));
	}

	private static MediumSecret secretIn(final List<PGPSecretKeyRing> copy, final String keyId)
	{
		return copy.stream().filter(ring -> keyIdOf(ring.getPublicKey()).equals(keyId)).findFirst()
			.map(ring -> ring.getSecretKey().isPrivateKeyEmpty()
				? MediumSecret.STUB
				: MediumSecret.PRIMARY)
			.orElse(MediumSecret.UNREADABLE);
	}

	/** One certificate that revokes the key is enough, whatever the others hold */
	private static RevocationCertificate revocationIn(final List<Path> copies,
		final PGPPublicKey primaryKey)
	{
		if (copies.isEmpty())
		{
			return RevocationCertificate.ABSENT;
		}
		return copies.stream().map(copy -> RevocationCertificates.judge(copy, primaryKey))
			.filter(RevocationCertificate.VALID::equals).findFirst()
			.orElse(RevocationCertificate.NOT_VALID);
	}

	private static <T> List<T> ringsIn(final Path copy, final Class<T> kind)
	{
		return objectsIn(copy).stream().filter(kind::isInstance).map(kind::cast).toList();
	}

	private static PGPPublicKeyRing publicRingOf(final PGPSecretKeyRing secretRing)
	{
		List<PGPPublicKey> publicKeys = new ArrayList<>();
		secretRing.getPublicKeys().forEachRemaining(publicKeys::add);
		return new PGPPublicKeyRing(publicKeys);
	}

	private static String keyIdOf(final PGPPublicKey primaryKey)
	{
		return String.format("%016X", primaryKey.getKeyID());
	}

	/**
	 * The OpenPGP objects of an armored file; none when it cannot be read, which is logged
	 */
	private static List<Object> objectsIn(final Path copy)
	{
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

	/**
	 * The copies of one key, each in the order of their names and read once: the key rings of every
	 * secret and every public copy, none for one that cannot be read, and the files of the
	 * revocation certificates, which {@link RevocationCertificates#judge} reads
	 */
	private static final class Copies
	{

		private final List<List<PGPSecretKeyRing>> secret = new ArrayList<>();

		private final List<List<PGPPublicKeyRing>> published = new ArrayList<>();

		private final List<Path> revocation = new ArrayList<>();

		private void add(final String kind, final Path file)
		{
			switch (kind)
			{
				case "secret" -> secret.add(ringsIn(file, PGPSecretKeyRing.class));
				case "public" -> published.add(ringsIn(file, PGPPublicKeyRing.class));
				default -> revocation.add(file);
			}
		}

		private void addAll(final Copies others)
		{
			secret.addAll(others.secret);
			published.addAll(others.published);
			revocation.addAll(others.revocation);
		}
	}
}
