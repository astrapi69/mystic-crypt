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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;

import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.astrapi69.mystic.crypt.gnupg.ThrowawayGnuPgHome.ListedKey;
import io.github.astrapi69.mystic.crypt.openpgp.GpgShapedOpenPgpKey;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyRevocations;
import io.github.astrapi69.mystic.crypt.openpgp.signing.SubkeyRevocationReason;

/**
 * {@link GnuPgHome} says of the same keys as gpg that they are revoked, in a home gpg wrote: a
 * certificate one of whose subkeys was replaced, one whose primary key was revoked with the
 * certificate gpg keeps for that, and one of which only the first user ID was revoked. It also says
 * whether what a revoked key signed before still counts
 */
class RevokedKeysOfAGnuPgHomeTest
{

	@TempDir
	Path directory;

	@Test
	void read_agreesWithGpg_onWhichKeysAreRevoked() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String replacing = home.generate("Replacing <replacing@example.org>", "ed25519", "cert",
				"0");
			home.addSubkey(replacing, "ed25519", "sign", "0");
			home.addSubkey(replacing, "ed25519", "sign", "0");
			String replaced = home.listKeys().get(1).fingerprint();
			Instant since = revoke(home, replacing, replaced, SubkeyRevocationReason.SUPERSEDED);
			String givenUp = home.generate("Given up <up@example.org>", "ed25519", "sign,cert",
				"0");
			home.addSubkey(givenUp, "ed25519", "sign", "0");
			home.revokeWithItsCertificate(givenUp);
			String renamed = home.generate("Old name <old@example.org>", "ed25519", "sign,cert",
				"0");
			home.addUserId(renamed, "New name <new@example.org>");
			home.revokeUserId(renamed, "Old name <old@example.org>");

			List<KeyState> read = GnuPgHome.read(home.directory()).stream()
				.flatMap(ring -> ring.keys().stream()).toList();

			assertEquals(revokedAsGpgSays(home), read.stream().filter(key -> key.revoked() != null)
				.map(KeyState::fingerprint).toList());
			assertEquals(3, read.stream().filter(key -> key.revoked() != null).count(),
				"the replaced subkey, and the key given up with its subkey");
			assertEquals(since, stateOf(read, replaced).revoked());
			assertEquals(List.of(givenUp, subkeyOf(home, givenUp)),
				read.stream().filter(KeyState::revokedForEverythingSigned)
					.map(KeyState::fingerprint).toList(),
				"gpg's own certificate names no reason, and the subkey falls with its primary key");
			assertFalse(home.isRevoked(renamed));
		}
	}

	@Test
	@DisplayName("a replaced subkey that turns out to be in other hands is revoked once more, and the home gpg wrote says that nothing it signed counts")
	void read_saysHowFarARevocationReaches_onceASecondOneIsImported() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate("Release Test <release@example.org>", "ed25519", "cert",
				"0");
			home.addSubkey(primary, "ed25519", "sign", "0");
			String subkey = subkeyOf(home, primary);
			Instant replaced = revoke(home, primary, subkey, SubkeyRevocationReason.SUPERSEDED);
			KeyState before = stateOf(keysOf(home), subkey);
			ThrowawayGnuPgHome.waitUntilTheSecondIsOver(replaced);

			revoke(home, primary, subkey, SubkeyRevocationReason.COMPROMISED);

			KeyState after = stateOf(keysOf(home), subkey);
			assertEquals(replaced, before.revoked());
			assertFalse(before.revokedForEverythingSigned());
			assertTrue(after.revokedForEverythingSigned());
			assertFalse(stateOf(keysOf(home), primary).revokedForEverythingSigned());
			assertTrue(home.isRevoked(subkey));
		}
	}

	@Test
	@DisplayName("a key that revoked itself in the format of version 3, as PGP did before OpenPGP, is revoked for both")
	void read_agreesWithGpg_onARevocationInTheFormatOfVersion3() throws Exception
	{
		OpenPGPKey key = ThrowawayOpenPgpKeys.rsaWithoutSubkey("Pretty Old <old@example.org>",
			Instant.now().minus(1, ChronoUnit.DAYS));
		PGPPublicKey primaryKey = key.getPrimaryKey().getPGPPublicKey();
		PGPPublicKey revoked = PGPPublicKey.addCertification(primaryKey,
			GpgShapedOpenPgpKey.revocationOfVersion3(key, primaryKey));
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			home.importKeys(new PGPPublicKeyRing(List.of(revoked)).getEncoded());

			KeyState read = keysOf(home).getFirst();

			assertTrue(home.isRevoked(read.fingerprint()));
			assertTrue(read.revokedForEverythingSigned());
		}
	}

	private static List<KeyState> keysOf(final ThrowawayGnuPgHome home) throws IOException
	{
		return GnuPgHome.read(home.directory()).stream().flatMap(ring -> ring.keys().stream())
			.toList();
	}

	/** The first subkey of a certificate, as gpg lists it right after the primary key */
	private static String subkeyOf(final ThrowawayGnuPgHome home, final String primary)
		throws IOException
	{
		List<String> listed = home.listKeys().stream().map(ListedKey::fingerprint).toList();
		return listed.get(listed.indexOf(primary) + 1);
	}

	private Instant revoke(final ThrowawayGnuPgHome home, final String primary, final String subkey,
		final SubkeyRevocationReason reason) throws Exception
	{
		Path secretKeys = Files.write(directory.resolve("secret.asc"),
			home.exportArmoredSecretKeys(primary));
		Path certificate = Files.write(directory.resolve("public.asc"),
			home.exportArmoredPublicKey(primary));
		Path revoked = directory.resolve("revoked-as-" + reason.reasonName() + ".asc");
		Instant since = OpenPgpSubkeyRevocations
			.revoke(secretKeys, certificate, subkey, reason, revoked, home.passphrase()).revoked();
		home.importKeys(Files.readAllBytes(revoked));
		return since;
	}

	private static List<String> revokedAsGpgSays(final ThrowawayGnuPgHome home) throws IOException
	{
		List<String> revoked = new ArrayList<>();
		for (ListedKey key : home.listKeys())
		{
			if (home.isRevoked(key.fingerprint()))
			{
				revoked.add(key.fingerprint());
			}
		}
		return revoked;
	}

	private static KeyState stateOf(final List<KeyState> keys, final String fingerprint)
	{
		return keys.stream().filter(key -> fingerprint.equals(key.fingerprint())).findFirst()
			.orElseThrow();
	}
}
