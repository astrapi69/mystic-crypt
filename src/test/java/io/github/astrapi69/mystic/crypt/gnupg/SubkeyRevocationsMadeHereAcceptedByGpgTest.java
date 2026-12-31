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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.mystic.crypt.gnupg.ThrowawayGnuPgHome.ListedKey;
import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatures;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyRevocations;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyRevoked;
import io.github.astrapi69.mystic.crypt.openpgp.signing.SubkeyRevocationReason;

/**
 * A revocation {@link OpenPgpSubkeyRevocations} made for a subkey gpg made: gpg imports it into the
 * home the primary key was taken offline from, and signs with that subkey no more.
 */
class SubkeyRevocationsMadeHereAcceptedByGpgTest
{

	private static final byte[] RELEASE = "what is released\n".getBytes(StandardCharsets.UTF_8);

	@TempDir
	Path directory;

	@ParameterizedTest
	@ValueSource(strings = { "ed25519", "rsa3072" })
	void gpgImportsTheRevocation_andSignsWithTheSubkeyNoMore(final String algorithm)
		throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate("Release Signer <release@example.org>", algorithm,
				"cert", "0");
			home.addSubkey(primary, algorithm, "sign", "0");
			String subkey = home.listKeys().stream().filter(key -> !key.primary())
				.map(ListedKey::fingerprint).findFirst().orElseThrow();
			Path offline = Files.write(directory.resolve("primary-secret.asc"),
				home.exportArmoredSecretKeys(primary));
			Path certificate = Files.write(directory.resolve("public.asc"),
				home.exportArmoredPublicKey(primary));
			home.takePrimaryOffline(primary);
			home.detachSign(subkey, RELEASE);
			assertFalse(home.isRevoked(subkey), "gpg signs with it before");
			Path revokedFile = directory.resolve("revoked.asc");

			OpenPgpSubkeyRevoked revoked = OpenPgpSubkeyRevocations.revokeSuperseded(offline,
				certificate, subkey, revokedFile, home.passphrase());
			home.importKeys(Files.readAllBytes(revokedFile));

			assertEquals(primary, revoked.primaryKeyFingerprint());
			assertTrue(home.isRevoked(subkey), "gpg lists the subkey as revoked");
			assertFalse(home.isRevoked(primary), "and not the primary key");
			assertThrows(IOException.class, () -> home.detachSign(subkey, RELEASE));
		}
	}

	/**
	 * The subkey was replaced, and later it turns out that somebody else may have it: gpg takes the
	 * second revocation into the key that carries the first, and hands both on
	 */
	@Test
	void gpgImportsTheSecondRevocation_afterWhichNothingTheSubkeySignedCounts() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate("Release Signer <release@example.org>", "ed25519",
				"cert", "0");
			home.addSubkey(primary, "ed25519", "sign", "0");
			String subkey = home.listKeys().stream().filter(key -> !key.primary())
				.map(ListedKey::fingerprint).findFirst().orElseThrow();
			Path secretKeys = Files.write(directory.resolve("secret.asc"),
				home.exportArmoredSecretKeys(primary));
			Path release = Files.write(directory.resolve("release.zip"), RELEASE);
			Path signature = Files.write(directory.resolve("release.zip.asc"),
				home.detachSign(subkey, RELEASE));

			Path published = Files.write(directory.resolve("public.asc"),
				home.exportArmoredPublicKey(primary));
			assertTrue(OpenPgpSignatures.verifyDetached(release, signature, published).valid());
			for (SubkeyRevocationReason reason : SubkeyRevocationReason.values())
			{
				Path revokedFile = directory.resolve(reason.reasonName() + ".asc");
				OpenPgpSubkeyRevoked revoked = OpenPgpSubkeyRevocations.revoke(secretKeys,
					published, subkey, reason, revokedFile, home.passphrase());
				home.importKeys(Files.readAllBytes(revokedFile));
				assertTrue(home.isRevoked(subkey), "gpg lists the subkey as revoked");
				Files.write(published, home.exportArmoredPublicKey(primary));
				ThrowawayGnuPgHome.waitUntilTheSecondIsOver(revoked.revoked());
			}

			assertFalse(home.isRevoked(primary));
			assertFalse(OpenPgpSignatures.verifyDetached(release, signature, published).valid());
			assertTrue(
				PublicKeys.compare(GnuPgHome.certificateOf(home.directory(), primary).orElseThrow(),
					Files.readAllBytes(published)).isUpToDate());
		}
	}
}
