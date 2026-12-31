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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.astrapi69.mystic.crypt.gnupg.ThrowawayGnuPgHome.ListedKey;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSecretKeyCopies;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSigner;

/**
 * Copies {@link OpenPgpSecretKeyCopies} made of a key gpg made: gpg imports them into an empty home
 * whose passphrase is another one, first the signing subkey alone, then the primary key, and signs
 * with each.
 */
class SecretKeyCopiesTakenByGpgTest
{

	private static final byte[] RELEASE = "what is released\n".getBytes(StandardCharsets.UTF_8);

	@TempDir
	Path directory;

	@Test
	void gpgImportsTheCopies_oneAfterTheOther_andSignsWithTheirKeys() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home"));
			ThrowawayGnuPgHome restored = ThrowawayGnuPgHome.create(directory.resolve("restored")))
		{
			String primary = home.generate("Release Signer <release@example.org>", "ed25519",
				"sign,cert", "0");
			home.addSubkey(primary, "ed25519", "sign", "1y");
			String subkey = home.listKeys().stream().filter(key -> !key.primary())
				.map(ListedKey::fingerprint).findFirst().orElseThrow();
			Path exported = Files.write(directory.resolve("secret.asc"),
				home.exportArmoredSecretKeys(primary));
			Path subkeyAlone = directory.resolve("subkey.asc");
			Path primaryAlone = directory.resolve("primary.asc");

			OpenPgpSecretKeyCopies.copy(exported, List.of(subkey), subkeyAlone, home.passphrase(),
				restored.passphrase());
			OpenPgpSecretKeyCopies.copy(exported, List.of(primary), primaryAlone, home.passphrase(),
				restored.passphrase());

			restored.importKeys(Files.readAllBytes(subkeyAlone));
			assertEquals(List.of(subkey), secretKeysIn(restored));
			assertSigns(restored, subkey);
			restored.importKeys(Files.readAllBytes(primaryAlone));
			assertEquals(List.of(primary, subkey), secretKeysIn(restored));
			assertSigns(restored, primary);
		}
	}

	@Test
	void aCopyGpgOnlyImported_signsFromTheHome_withThePassphraseOfTheCopy() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home"));
			ThrowawayGnuPgHome restored = ThrowawayGnuPgHome.create(directory.resolve("restored")))
		{
			String primary = home.generate("Release Signer <release@example.org>", "ed25519",
				"sign,cert", "0");
			Path exported = Files.write(directory.resolve("secret.asc"),
				home.exportArmoredSecretKeys(primary));
			Path copy = directory.resolve("copy.asc");
			OpenPgpSecretKeyCopies.copy(exported, List.of(primary), copy, home.passphrase(),
				restored.passphrase());
			restored.importKeys(Files.readAllBytes(copy));
			Path signed = Files.write(directory.resolve("release.zip"), RELEASE);
			Path signature = directory.resolve("release.zip.asc");

			OpenPgpSigner.signDetachedFromGnuPgHome(signed, signature, restored.directory(),
				primary, restored.passphrase());

			String status = restored.verify(signed, signature);
			assertTrue(status.contains("[GNUPG:] VALIDSIG " + primary + " "), status);
		}
	}

	private static List<String> secretKeysIn(final ThrowawayGnuPgHome home) throws Exception
	{
		return home.listKeys().stream().filter(ListedKey::secretHere).map(ListedKey::fingerprint)
			.toList();
	}

	private void assertSigns(final ThrowawayGnuPgHome home, final String fingerprint)
		throws Exception
	{
		Path signed = Files.write(directory.resolve(fingerprint + ".zip"), RELEASE);
		Path signature = Files.write(directory.resolve(fingerprint + ".zip.asc"),
			home.detachSign(fingerprint, RELEASE));
		String status = home.verify(signed, signature);
		assertTrue(status.contains("[GNUPG:] VALIDSIG " + fingerprint + " "), status);
	}
}
