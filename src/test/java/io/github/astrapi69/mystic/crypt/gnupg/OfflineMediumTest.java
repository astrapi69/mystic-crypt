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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import org.bouncycastle.bcpg.ArmoredInputStream;
import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@link OfflineMedium} reads a medium filled the way lethenon's release-key steps fill it
 * (mystic-crypt-ui#642, stage 1b), with every copy written by gpg itself: the secret copy exported
 * before the primary key was taken offline holds its secret part, the one exported after holds a
 * stub, and the revocation certificate is the one gpg wrote when it generated the key.
 * <p>
 * gpg writes and exports once per JVM ({@link WrittenOnce}); this class reads a copy of its own.
 */
class OfflineMediumTest
{

	private static final String RELEASE = "Medium Test <medium@example.org>";

	private static final String OTHER = "Other Test <other@example.org>";

	/** The largest key copy {@link OfflineMedium} reads */
	private static final int LARGEST_COPY = 1024 * 1024;

	/** The largest revocation certificate {@link RevocationCertificates} reads */
	private static final int LARGEST_REVOCATION = 64 * 1024;

	private static final String SECRET_BEFORE = "secret-before.asc";

	private static final String SECRET_AFTER = "secret-after.asc";

	private static final String PUBLIC = "public.asc";

	private static final String OTHER_SECRET = "other-secret.asc";

	private static final String OTHER_PUBLIC = "other-public.asc";

	@TempDir
	static Path directory;

	private static WrittenOnce.Copy<Exported> copy;

	private static String fingerprint;

	private static String keyId;

	private static byte[] secretBefore;

	private static byte[] secretAfter;

	private static byte[] publicCopy;

	private static byte[] revocation;

	private static byte[] otherRevocation;

	private static byte[] otherSecret;

	private static byte[] otherPublic;

	/**
	 * The fingerprints of what gpg exported
	 *
	 * @param release
	 *            the key whose primary key went offline
	 * @param other
	 *            a second key
	 */
	private record Exported(String release, String other) {
	}

	@BeforeAll
	static void readACopyOfWhatGpgExported() throws IOException
	{
		copy = WrittenOnce.copy("OfflineMediumTest", OfflineMediumTest::export,
			directory.resolve("exported"));
		fingerprint = copy.facts().release();
		keyId = fingerprint.substring(fingerprint.length() - 16);
		secretBefore = Files.readAllBytes(copy.root().resolve(SECRET_BEFORE));
		secretAfter = Files.readAllBytes(copy.root().resolve(SECRET_AFTER));
		publicCopy = Files.readAllBytes(copy.root().resolve(PUBLIC));
		otherSecret = Files.readAllBytes(copy.root().resolve(OTHER_SECRET));
		otherPublic = Files.readAllBytes(copy.root().resolve(OTHER_PUBLIC));
		Path revocations = copy.home().directory().resolve("openpgp-revocs.d");
		revocation = Files.readAllBytes(revocations.resolve(fingerprint + ".rev"));
		otherRevocation = Files.readAllBytes(revocations.resolve(copy.facts().other() + ".rev"));
	}

	@AfterAll
	static void stopTheAgentAndCheckTheTemplate() throws IOException
	{
		copy.close();
	}

	private static Exported export(final ThrowawayGnuPgHome home, final Path beside)
		throws IOException
	{
		String release = home.generate(RELEASE, "ed25519", "cert", "2y");
		// the release key signs with a subkey that stays at home; without one, gpg exports
		// nothing at all once the primary key's secret part is gone
		home.addSubkey(release, "ed25519", "sign", "1y");
		Files.write(beside.resolve(SECRET_BEFORE), home.exportArmoredSecretKeys(release));
		Files.write(beside.resolve(PUBLIC), home.exportArmoredPublicKey(release));
		String other = home.generate(OTHER, "ed25519", "sign,cert", "0");
		Files.write(beside.resolve(OTHER_SECRET), home.exportArmoredSecretKeys(other));
		Files.write(beside.resolve(OTHER_PUBLIC), home.exportArmoredPublicKey(other));
		home.takePrimaryOffline(release);
		Files.write(beside.resolve(SECRET_AFTER), home.exportArmoredSecretKeys(release));
		return new Exported(release, other);
	}

	private static Path medium(final String name) throws IOException
	{
		return Files.createDirectories(directory.resolve(name));
	}

	private static void write(final Path medium, final String kind, final byte[] content)
		throws IOException
	{
		Files.write(medium.resolve(keyId + "-" + kind + ".asc"), content);
	}

	/** The packets of an armored file, without the armor and any text above it */
	private static byte[] dearmored(final byte[] armored) throws IOException
	{
		try (InputStream in = new ArmoredInputStream(new ByteArrayInputStream(armored)))
		{
			return in.readAllBytes();
		}
	}

	private static byte[] armored(final byte[] packets) throws IOException
	{
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		try (ArmoredOutputStream out = new ArmoredOutputStream(bytes))
		{
			out.write(packets);
		}
		return bytes.toByteArray();
	}

	/** Two exports under one armor, the packets of the first before those of the second */
	private static byte[] armoredTogether(final byte[] first, final byte[] second)
		throws IOException
	{
		ByteArrayOutputStream packets = new ByteArrayOutputStream();
		packets.write(dearmored(first));
		packets.write(dearmored(second));
		return armored(packets.toByteArray());
	}

	/**
	 * The content followed by line feeds up to the given size, which the armor reader never reaches
	 */
	private static byte[] padded(final byte[] content, final int size)
	{
		byte[] padded = Arrays.copyOf(content, size);
		Arrays.fill(padded, content.length, size, (byte)'\n');
		return padded;
	}

	/** The revocation signature gpg wrote, without the comment above it and the armor */
	private static byte[] revocationSignature() throws IOException
	{
		String armored = new String(revocation, StandardCharsets.ISO_8859_1)
			.replace("\n:-----BEGIN", "\n-----BEGIN");
		return dearmored(armored.getBytes(StandardCharsets.ISO_8859_1));
	}

	@Test
	@DisplayName("a medium written before the primary key went offline holds its secret part, the public copy, a valid revocation certificate and the owner trust")
	void aFullMedium_holdsThePrimaryKey() throws IOException
	{
		Path medium = medium("full");
		write(medium, "secret", secretBefore);
		write(medium, "public", publicCopy);
		write(medium, "revoke", revocation);
		Files.writeString(medium.resolve(OfflineMedium.OWNER_TRUST), "# trust\n");

		MediumState state = OfflineMedium.read(medium);

		assertTrue(state.ownerTrust());
		assertEquals(1, state.keys().size());
		MediumKey key = state.keys().get(0);
		assertEquals(keyId, key.keyId());
		assertEquals(fingerprint, key.fingerprint());
		assertEquals(MediumSecret.PRIMARY, key.secret());
		assertTrue(key.publicCopy());
		assertEquals(RevocationCertificate.VALID, key.revocationCertificate());
		assertTrue(key.expires() != null, "the key was made to expire in two years");
	}

	@Test
	@DisplayName("a secret copy exported after the primary key went offline holds only a stub")
	void aCopyExportedAfterwards_holdsAStub() throws IOException
	{
		Path medium = medium("stub");
		write(medium, "secret", secretAfter);

		MediumKey key = OfflineMedium.read(medium).keys().get(0);

		assertEquals(MediumSecret.STUB, key.secret());
		assertEquals(fingerprint, key.fingerprint());
		assertFalse(key.publicCopy());
		assertEquals(RevocationCertificate.ABSENT, key.revocationCertificate());
	}

	@Test
	@DisplayName("with only the public copy there is no secret copy, and the key is still named")
	void onlyThePublicCopy_isNoSecret() throws IOException
	{
		Path medium = medium("public-only");
		write(medium, "public", publicCopy);

		MediumState state = OfflineMedium.read(medium);

		assertFalse(state.ownerTrust());
		assertEquals(MediumSecret.NONE, state.keys().get(0).secret());
		assertEquals(fingerprint, state.keys().get(0).fingerprint());
	}

	@Test
	@DisplayName("a secret copy that is no key ring is unreadable, and the public copy still names the key")
	void aBrokenSecretCopy_isUnreadable() throws IOException
	{
		Path medium = medium("broken");
		write(medium, "secret", "not an exported key".getBytes());
		write(medium, "public", publicCopy);

		MediumKey key = OfflineMedium.read(medium).keys().get(0);

		assertEquals(MediumSecret.UNREADABLE, key.secret());
		assertEquals(fingerprint, key.fingerprint());
	}

	@Test
	@DisplayName("an unreadable public copy beside no secret copy still counts as a public copy")
	void anUnreadablePublicCopy_isPresentButNamesNoFingerprint() throws IOException
	{
		Path medium = medium("unreadable-public");
		write(medium, "public", "not an exported key".getBytes());

		MediumKey key = OfflineMedium.read(medium).keys().get(0);

		assertEquals(MediumSecret.NONE, key.secret());
		assertTrue(key.publicCopy());
		assertEquals("", key.fingerprint());
	}

	@Test
	@DisplayName("a secret copy larger than any exported key is not read, counts as unreadable, and the log names it")
	void anOversizedSecretCopy_isUnreadable() throws IOException
	{
		Path medium = medium("oversized");
		write(medium, "secret", new byte[LARGEST_COPY + 1]);

		try (LoggedRecords logged = LoggedRecords.of(OfflineMedium.class))
		{
			MediumKey key = OfflineMedium.read(medium).keys().get(0);

			assertEquals(MediumSecret.UNREADABLE, key.secret());
			assertEquals("", key.fingerprint());
			assertEquals(
				List.of(
					"WARNING could not read the key copy " + medium.resolve(keyId + "-secret.asc")),
				logged.lines());
		}
	}

	@Test
	@DisplayName("a public copy of exactly the largest size is still read")
	void aPublicCopyOfTheLargestSize_isRead() throws IOException
	{
		Path medium = medium("largest-public");
		write(medium, "public", padded(publicCopy, LARGEST_COPY));

		assertEquals(fingerprint, OfflineMedium.read(medium).keys().get(0).fingerprint());
	}

	@Test
	@DisplayName("a secret copy that holds another key first is read for the key it is named by")
	void aSecretCopyWithAnotherKeyFirst_isReadForItsOwnKey() throws IOException
	{
		Path medium = medium("secret-other-first");
		write(medium, "secret", armoredTogether(otherSecret, secretBefore));

		MediumKey key = OfflineMedium.read(medium).keys().get(0);

		assertEquals(MediumSecret.PRIMARY, key.secret());
		assertEquals(fingerprint, key.fingerprint());
	}

	@Test
	@DisplayName("a primary secret key of another key in the copy does not count for the key it is named by")
	void aSecretCopyWithAnotherPrimaryKeyFirst_isAStubForItsOwnKey() throws IOException
	{
		Path medium = medium("secret-other-primary-first");
		write(medium, "secret", armoredTogether(otherSecret, secretAfter));

		assertEquals(MediumSecret.STUB, OfflineMedium.read(medium).keys().get(0).secret());
	}

	@Test
	@DisplayName("a public copy that holds another key first is read for the key it is named by")
	void aPublicCopyWithAnotherKeyFirst_isReadForItsOwnKey() throws IOException
	{
		Path medium = medium("public-other-first");
		write(medium, "public", armoredTogether(otherPublic, publicCopy));

		assertEquals(fingerprint, OfflineMedium.read(medium).keys().get(0).fingerprint());
	}

	@Test
	@DisplayName("a folder named like a copy is no copy")
	void aFolderNamedLikeACopy_isNoKey() throws IOException
	{
		Path medium = medium("folder-named-like-a-copy");
		Files.createDirectory(medium.resolve(keyId + "-secret.asc"));

		assertEquals(List.of(), OfflineMedium.read(medium).keys());
	}

	@Test
	@DisplayName("a revocation certificate whose signature differs in one bit does not revoke the key")
	void aRevocationChangedInOneBit_isNotValid() throws IOException
	{
		byte[] changed = revocationSignature();
		changed[changed.length - 1] ^= 1;
		Path medium = medium("changed-revocation");
		write(medium, "public", publicCopy);
		write(medium, "revoke", armored(changed));

		assertEquals(RevocationCertificate.NOT_VALID,
			OfflineMedium.read(medium).keys().get(0).revocationCertificate());
	}

	@Test
	@DisplayName("a revocation certificate of exactly the largest size is still read")
	void aRevocationOfTheLargestSize_isValid() throws IOException
	{
		Path medium = medium("largest-revocation");
		write(medium, "public", publicCopy);
		write(medium, "revoke", padded(revocation, LARGEST_REVOCATION));

		assertEquals(RevocationCertificate.VALID,
			OfflineMedium.read(medium).keys().get(0).revocationCertificate());
	}

	@Test
	@DisplayName("a revocation certificate over the largest size is not read, does not revoke, and the log names it")
	void anOversizedRevocation_isNotValid() throws IOException
	{
		Path medium = medium("oversized-revocation");
		write(medium, "public", publicCopy);
		write(medium, "revoke", padded(revocation, LARGEST_REVOCATION + 1));

		try (LoggedRecords logged = LoggedRecords.of(RevocationCertificates.class))
		{
			assertEquals(RevocationCertificate.NOT_VALID,
				OfflineMedium.read(medium).keys().get(0).revocationCertificate());
			assertEquals(List.of("WARNING could not read the revocation certificate "
				+ medium.resolve(keyId + "-revoke.asc")), logged.lines());
		}
	}

	@Test
	@DisplayName("a copy that cannot be read at all names no fingerprint and no expiry")
	void nothingReadable_namesNoFingerprint() throws IOException
	{
		Path medium = medium("nothing-readable");
		write(medium, "secret", "not an exported key".getBytes());

		MediumKey key = OfflineMedium.read(medium).keys().get(0);

		assertEquals(MediumSecret.UNREADABLE, key.secret());
		assertEquals("", key.fingerprint());
		assertNull(key.expires());
	}

	@Test
	@DisplayName("another key's revocation certificate under this key's name does not revoke it")
	void anotherKeysRevocation_isNotValid() throws IOException
	{
		Path medium = medium("foreign-revocation");
		write(medium, "public", publicCopy);
		write(medium, "revoke", otherRevocation);

		assertEquals(RevocationCertificate.NOT_VALID,
			OfflineMedium.read(medium).keys().get(0).revocationCertificate());
	}

	@Test
	@DisplayName("file names in lower case are read as well, and files of another shape are passed over")
	void lowerCaseNames_areRead_otherFilesPassedOver() throws IOException
	{
		Path medium = medium("lower-case");
		Files.write(medium.resolve(keyId.toLowerCase(Locale.ROOT) + "-public.asc"), publicCopy);
		Files.write(medium.resolve(keyId + "-secret-before.asc"), secretBefore);
		Files.writeString(medium.resolve("notes.txt"), "the medium of the release key");

		List<MediumKey> keys = OfflineMedium.read(medium).keys();

		assertEquals(1, keys.size());
		assertEquals(keyId, keys.get(0).keyId());
		assertTrue(keys.get(0).publicCopy());
		assertEquals(MediumSecret.NONE, keys.get(0).secret());
	}

	/** The copies named after the release key's subkeys, which the key id is read from */
	private static void writeReleaseKey(final Path medium, final String name, final byte[] content)
		throws IOException
	{
		Files.write(medium.resolve("release-key-" + name + ".asc"), content);
	}

	@Test
	@DisplayName("copies named release-key are one key, named by the key they hold, and one secret copy with the primary key is enough")
	void copiesNamedReleaseKey_areOneKey_namedByTheKeyTheyHold() throws IOException
	{
		Path medium = medium("release-key");
		writeReleaseKey(medium, "plugin-subkey-secret", secretAfter);
		writeReleaseKey(medium, "primary-secret", secretBefore);
		writeReleaseKey(medium, "secret", secretAfter);
		writeReleaseKey(medium, "public", publicCopy);
		writeReleaseKey(medium, "revoke", revocation);

		List<MediumKey> keys = OfflineMedium.read(medium).keys();

		assertEquals(1, keys.size());
		MediumKey key = keys.get(0);
		assertEquals(keyId, key.keyId());
		assertEquals(fingerprint, key.fingerprint());
		assertEquals(MediumSecret.PRIMARY, key.secret());
		assertTrue(key.publicCopy());
		assertEquals(RevocationCertificate.VALID, key.revocationCertificate());
		assertTrue(key.expires() != null, "the key was made to expire in two years");
	}

	@Test
	@DisplayName("a stub counts when the other secret copy cannot be read")
	void aStubBesideAnUnreadableSecretCopy_isAStub() throws IOException
	{
		Path medium = medium("release-key-stub");
		writeReleaseKey(medium, "primary-secret", "not an exported key".getBytes());
		writeReleaseKey(medium, "release-subkey-secret", secretAfter);

		MediumKey key = OfflineMedium.read(medium).keys().get(0);

		assertEquals(MediumSecret.STUB, key.secret());
		assertEquals(keyId, key.keyId());
		assertFalse(key.publicCopy());
		assertEquals(RevocationCertificate.ABSENT, key.revocationCertificate());
	}

	@Test
	@DisplayName("the public copy names the release key when its secret copy cannot be read")
	void thePublicCopyNamedReleaseKey_namesTheKey() throws IOException
	{
		Path medium = medium("release-key-public");
		writeReleaseKey(medium, "secret", "not an exported key".getBytes());
		writeReleaseKey(medium, "public", publicCopy);

		MediumKey key = OfflineMedium.read(medium).keys().get(0);

		assertEquals(keyId, key.keyId());
		assertEquals(fingerprint, key.fingerprint());
		assertEquals(MediumSecret.UNREADABLE, key.secret());
	}

	@Test
	@DisplayName("copies named release-key that cannot be read are reported under that name, not passed over")
	void unreadableCopiesNamedReleaseKey_areReportedUnderThatName() throws IOException
	{
		Path medium = medium("release-key-unreadable");
		writeReleaseKey(medium, "secret", "not an exported key".getBytes());

		List<MediumKey> keys = OfflineMedium.read(medium).keys();

		assertEquals(List.of(new MediumKey("release-key", "", MediumSecret.UNREADABLE, false,
			RevocationCertificate.NOT_VALID, null)), keys);
	}

	@Test
	@DisplayName("copies named by the key id and copies named release-key of the same key are one key")
	void bothWaysToNameACopy_ofTheSameKey_areOneKey() throws IOException
	{
		Path medium = medium("both-names");
		write(medium, "secret", secretAfter);
		writeReleaseKey(medium, "primary-secret", secretBefore);
		writeReleaseKey(medium, "public", publicCopy);

		List<MediumKey> keys = OfflineMedium.read(medium).keys();

		assertEquals(1, keys.size());
		assertEquals(MediumSecret.PRIMARY, keys.get(0).secret());
		assertTrue(keys.get(0).publicCopy());
	}

	@Test
	@DisplayName("one of two revocation certificates that revokes the key is enough")
	void oneValidRevocationOfTwo_isValid() throws IOException
	{
		Path medium = medium("two-revocations");
		writeReleaseKey(medium, "public", publicCopy);
		writeReleaseKey(medium, "another-revoke", otherRevocation);
		writeReleaseKey(medium, "revoke", revocation);

		assertEquals(RevocationCertificate.VALID,
			OfflineMedium.read(medium).keys().get(0).revocationCertificate());
	}

	@Test
	@DisplayName("a copy kept from before a change of the release key is passed over")
	void aCopyKeptFromBeforeAChange_isPassedOver() throws IOException
	{
		Path medium = medium("release-key-before");
		writeReleaseKey(medium, "secret-before-plugin-subkey", secretBefore);
		writeReleaseKey(medium, "public-before-plugin-subkey", publicCopy);

		assertEquals(List.of(), OfflineMedium.read(medium).keys());
	}

	@Test
	@DisplayName("an empty medium holds no key, and a folder that is not there is refused")
	void anEmptyMedium_holdsNoKey_aMissingOneIsRefused() throws IOException
	{
		assertEquals(List.of(), OfflineMedium.read(medium("empty")).keys());
		assertThrows(NoSuchFileException.class,
			() -> OfflineMedium.read(directory.resolve("not-mounted")));
	}
}
