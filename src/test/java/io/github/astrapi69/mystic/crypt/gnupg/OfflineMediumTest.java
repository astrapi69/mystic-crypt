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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@link OfflineMedium} reads a medium filled the way lethenon's release-key steps fill it
 * (mystic-crypt-ui#642, stage 1b), with every copy written by gpg itself: the secret copy exported
 * before the primary key was taken offline holds its secret part, the one exported after holds a
 * stub, and the revocation certificate is the one gpg wrote when it generated the key
 */
class OfflineMediumTest
{

	private static final String RELEASE = "Medium Test <medium@example.org>";

	private static final String OTHER = "Other Test <other@example.org>";

	@TempDir
	static Path directory;

	private static String fingerprint;

	private static String keyId;

	private static byte[] secretBefore;

	private static byte[] secretAfter;

	private static byte[] publicCopy;

	private static byte[] revocation;

	private static byte[] otherRevocation;

	@BeforeAll
	static void exportTheCopies() throws IOException
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			fingerprint = home.generate(RELEASE, "ed25519", "cert", "2y");
			// the release key signs with a subkey that stays at home; without one, gpg exports
			// nothing at all once the primary key's secret part is gone
			home.addSubkey(fingerprint, "ed25519", "sign", "1y");
			keyId = fingerprint.substring(fingerprint.length() - 16);
			secretBefore = home.exportArmoredSecretKeys(fingerprint);
			publicCopy = home.exportArmoredPublicKey(fingerprint);
			revocation = Files.readAllBytes(
				home.directory().resolve("openpgp-revocs.d").resolve(fingerprint + ".rev"));
			String other = home.generate(OTHER, "ed25519", "sign,cert", "0");
			otherRevocation = Files
				.readAllBytes(home.directory().resolve("openpgp-revocs.d").resolve(other + ".rev"));
			home.takePrimaryOffline(fingerprint);
			secretAfter = home.exportArmoredSecretKeys(fingerprint);
		}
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
	@DisplayName("a secret copy larger than any exported key is not read and counts as unreadable")
	void anOversizedSecretCopy_isUnreadable() throws IOException
	{
		Path medium = medium("oversized");
		write(medium, "secret", new byte[1024 * 1024 + 1]);

		MediumKey key = OfflineMedium.read(medium).keys().get(0);

		assertEquals(MediumSecret.UNREADABLE, key.secret());
		assertEquals("", key.fingerprint());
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

	@Test
	@DisplayName("an empty medium holds no key, and a folder that is not there is refused")
	void anEmptyMedium_holdsNoKey_aMissingOneIsRefused() throws IOException
	{
		assertEquals(List.of(), OfflineMedium.read(medium("empty")).keys());
		assertThrows(NoSuchFileException.class,
			() -> OfflineMedium.read(directory.resolve("not-mounted")));
	}
}
