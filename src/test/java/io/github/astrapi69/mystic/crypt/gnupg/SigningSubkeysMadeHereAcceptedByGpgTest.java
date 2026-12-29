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

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import io.github.astrapi69.mystic.crypt.gnupg.ThrowawayGnuPgHome.ListedKey;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSigningSubkeys;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyMade;
import io.github.astrapi69.mystic.crypt.openpgp.signing.SigningSubkeyAlgorithm;

/**
 * A signing subkey {@link OpenPgpSigningSubkeys} made for a primary key gpg made: gpg imports it
 * into the home the primary key was taken offline from, and signs with it.
 */
class SigningSubkeysMadeHereAcceptedByGpgTest
{

	private static final byte[] RELEASE = "what is released\n".getBytes(StandardCharsets.UTF_8);

	@TempDir
	Path directory;

	@ParameterizedTest
	@EnumSource(SigningSubkeyAlgorithm.class)
	void gpgImportsTheSubkey_andSignsWithIt(final SigningSubkeyAlgorithm algorithm) throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate("Release Signer <release@example.org>", "ed25519",
				"cert", "0");
			Path offline = Files.write(directory.resolve("primary-secret.asc"),
				home.exportArmoredSecretKeys(primary));
			home.takePrimaryOffline(primary);
			Instant expires = Instant.now().plus(730, ChronoUnit.DAYS)
				.truncatedTo(ChronoUnit.SECONDS);
			Path subkeyFile = directory.resolve("subkey-secret.asc");

			OpenPgpSubkeyMade made = OpenPgpSigningSubkeys.make(offline, primary, subkeyFile,
				algorithm, expires, home.passphrase());
			home.importKeys(Files.readAllBytes(subkeyFile));

			ListedKey subkey = listed(home, made.subkeyFingerprint());
			assertEquals("s", subkey.capabilities());
			assertEquals(made.created(), subkey.created());
			assertEquals(expires, subkey.expires());
			assertTrue(subkey.secretHere(), "gpg has the subkey's secret part");
			assertFalse(listed(home, primary).secretHere(), "and not the primary key's");
			Path signed = Files.write(directory.resolve("release.zip"), RELEASE);
			Path signature = Files.write(directory.resolve("release.zip.asc"),
				home.detachSign(made.subkeyFingerprint(), RELEASE));
			String status = home.verify(signed, signature);
			assertTrue(status.contains("[GNUPG:] VALIDSIG " + made.subkeyFingerprint() + " "),
				status);
		}
	}

	private static ListedKey listed(final ThrowawayGnuPgHome home, final String fingerprint)
		throws Exception
	{
		return home.listKeys().stream().filter(key -> fingerprint.equals(key.fingerprint()))
			.findFirst().orElseThrow(() -> new AssertionError("gpg does not list " + fingerprint));
	}
}
