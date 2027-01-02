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
import java.security.InvalidKeyException;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.astrapi69.mystic.crypt.gnupg.ThrowawayGnuPgHome.ListedKey;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSignatureMade;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSigner;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyRevocations;
import io.github.astrapi69.mystic.crypt.openpgp.signing.SubkeyRevocationReason;

/**
 * A GnuPG home holds the keys of other people too, among them the one a key names as its designated
 * revoker. Once that one has revoked the key, gpg signs nothing with it any more. All keys are made
 * by gpg itself
 */
class SigningWithAKeyItsDesignatedRevokerRevokedTest
{

	private static final String SIGNER = "Plugin Signer <plugins@example.org>";

	private static final byte[] PLUGIN = "the bytes of a plugin zip\n"
		.getBytes(StandardCharsets.UTF_8);

	@TempDir
	Path directory;

	private ThrowawayGnuPgHome home;

	private String revoker;

	private String primaryKey;

	private String subkey;

	private Path plugin;

	private Path signature;

	@BeforeEach
	void aKeyThatNamesItsRevoker() throws IOException
	{
		home = ThrowawayGnuPgHome.create(directory.resolve("home"));
		revoker = home.generateUnprotected("Revoker <revoker@example.org>", "ed25519", "sign");
		primaryKey = home.generateNaming(revoker, SIGNER, "ed25519", "sign,cert");
		subkey = aNewSubkey();
		plugin = Files.write(directory.resolve("plugin.zip"), PLUGIN);
		signature = directory.resolve("plugin.zip.asc");
	}

	@AfterEach
	void removeTheHome() throws IOException
	{
		home.close();
	}

	@Test
	void aSubkeyOfAKeyThatOnlyNamesARevoker_signs() throws Exception
	{
		assertSignsWith(subkey);
	}

	@Test
	void aSubkeyOfTheKeyItsRevokerRevoked_isRefused_asGpgRefusesIt() throws Exception
	{
		home.revokeWithItsDesignatedRevoker(primaryKey);

		assertRefused(subkey);
	}

	@Test
	void thePrimaryKeyItsRevokerRevoked_isRefused_asGpgRefusesIt() throws Exception
	{
		home.revokeWithItsDesignatedRevoker(primaryKey);

		assertRefused(primaryKey);
	}

	@Test
	void aSubkeyBesideOneThatWasRevoked_signs() throws Exception
	{
		String other = aNewSubkey();
		revokeTheSubkey(other);

		assertTrue(home.isRevoked(other));
		assertSignsWith(subkey);
	}

	private String aNewSubkey() throws IOException
	{
		List<String> before = home.listKeys().stream().map(ListedKey::fingerprint).toList();
		home.addSubkey(primaryKey, "ed25519", "sign", "1y");
		return home.listKeys().stream().map(ListedKey::fingerprint)
			.filter(key -> !before.contains(key)).findFirst().orElseThrow();
	}

	private void revokeTheSubkey(final String revoked) throws Exception
	{
		Path revokedFile = directory.resolve("revoked.asc");
		OpenPgpSubkeyRevocations.revoke(
			Files.write(directory.resolve("secret.asc"), home.exportArmoredSecretKeys(primaryKey)),
			Files.write(directory.resolve("public.asc"), home.exportArmoredPublicKey(primaryKey)),
			revoked, SubkeyRevocationReason.SUPERSEDED, revokedFile, home.passphrase());
		home.importKeys(Files.readAllBytes(revokedFile));
	}

	private void assertSignsWith(final String signingKey) throws Exception
	{
		assertEquals(signingKey, signedWith(signingKey).signingKeyFingerprint());
		assertTrue(home.verify(plugin, signature).contains("VALIDSIG " + signingKey));
	}

	private void assertRefused(final String signingKey)
	{
		InvalidKeyException refused = assertThrows(InvalidKeyException.class,
			() -> signedWith(signingKey));

		assertEquals(home.directory() + " holds a revocation of the key " + signingKey
			+ " or of its primary key", refused.getMessage());
		assertFalse(Files.exists(signature), "a refused signature leaves no file behind");
		assertThrows(IOException.class, () -> home.detachSign(signingKey, PLUGIN));
	}

	private OpenPgpSignatureMade signedWith(final String signingKey) throws Exception
	{
		return OpenPgpSigner.signDetachedFromGnuPgHome(plugin, signature, home.directory(),
			signingKey, home.passphrase());
	}
}
