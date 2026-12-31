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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.mystic.crypt.gnupg.ThrowawayGnuPgHome.ListedKey;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSecretKeyCopies;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyExpiries;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyExtended;

/**
 * A new expiry {@link OpenPgpSubkeyExpiries} gave a subkey gpg made: gpg imports it into the home
 * the primary key was taken offline from, lists the new day, and signs with the subkey as before.
 */
class SubkeyExtensionsMadeHereAcceptedByGpgTest
{

	private static final byte[] RELEASE = "what is released\n".getBytes(StandardCharsets.UTF_8);

	@TempDir
	Path directory;

	@ParameterizedTest
	@ValueSource(strings = { "ed25519", "rsa3072" })
	void gpgImportsTheNewExpiry_andSignsWithTheSubkeyAsBefore(final String algorithm)
		throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate("Release Signer <release@example.org>", algorithm,
				"cert", "0");
			home.addSubkey(primary, algorithm, "sign", "30d");
			ListedKey subkey = home.listKeys().stream().filter(key -> !key.primary()).findFirst()
				.orElseThrow();
			Path offline = Files.write(directory.resolve("primary-secret.asc"),
				home.exportArmoredSecretKeys(primary));
			Path certificate = Files.write(directory.resolve("public.asc"),
				home.exportArmoredPublicKey(primary));
			home.takePrimaryOffline(primary);
			Instant newExpiry = subkey.expires().plus(700, ChronoUnit.DAYS);
			Path extendedFile = directory.resolve("extended.asc");
			waitUntilTheSecondIsOver(subkey.created());

			OpenPgpSubkeyExtended extended = OpenPgpSubkeyExpiries.extend(offline, certificate,
				subkey.fingerprint(), newExpiry, extendedFile, home.passphrase());
			home.importKeys(Files.readAllBytes(extendedFile));

			assertEquals(new OpenPgpSubkeyExtended(primary, subkey.fingerprint(), subkey.expires(),
				newExpiry), extended);
			assertEquals(newExpiry, listed(home, subkey.fingerprint()).expires());
			assertNull(listed(home, primary).expires(), "the primary key never expires, as before");
			Path document = Files.write(directory.resolve("release.zip"), RELEASE);
			Path signature = Files.write(directory.resolve("release.zip.asc"),
				home.detachSign(subkey.fingerprint(), RELEASE));
			assertTrue(home.verify(document, signature)
				.contains("[GNUPG:] VALIDSIG " + subkey.fingerprint()));
		}
	}

	/** The way back to an offline medium that is up to date: the old copy and the new public key */
	@Test
	void gpgTakesACopyOfTheOldSecretKeyFile_withTheNewExpiry() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home"));
			ThrowawayGnuPgHome restored = ThrowawayGnuPgHome.create(directory.resolve("restored")))
		{
			String primary = home.generate("Release Signer <release@example.org>", "ed25519",
				"cert", "0");
			home.addSubkey(primary, "ed25519", "sign", "30d");
			ListedKey subkey = home.listKeys().stream().filter(key -> !key.primary()).findFirst()
				.orElseThrow();
			Path oldCopy = Files.write(directory.resolve("secret.asc"),
				home.exportArmoredSecretKeys(primary));
			Path certificate = Files.write(directory.resolve("public.asc"),
				home.exportArmoredPublicKey(primary));
			Instant newExpiry = subkey.expires().plus(700, ChronoUnit.DAYS);
			Path extended = directory.resolve("extended.asc");
			Path newCopy = directory.resolve("copy.asc");
			waitUntilTheSecondIsOver(subkey.created());
			OpenPgpSubkeyExpiries.extend(oldCopy, certificate, subkey.fingerprint(), newExpiry,
				extended, home.passphrase());

			OpenPgpSecretKeyCopies.copy(oldCopy, extended, List.of(primary, subkey.fingerprint()),
				newCopy, home.passphrase(), restored.passphrase());
			restored.importKeys(Files.readAllBytes(newCopy));

			assertEquals(newExpiry, listed(restored, subkey.fingerprint()).expires());
			assertTrue(listed(restored, primary).secretHere());
			Path document = Files.write(directory.resolve("release.zip"), RELEASE);
			Path signature = Files.write(directory.resolve("release.zip.asc"),
				restored.detachSign(subkey.fingerprint(), RELEASE));
			assertTrue(restored.verify(document, signature)
				.contains("[GNUPG:] VALIDSIG " + subkey.fingerprint()));
		}
	}

	/** A binding counts only from the second after the one before it */
	private static void waitUntilTheSecondIsOver(final Instant second) throws InterruptedException
	{
		Thread.sleep(Duration.between(Instant.now(), second.plusSeconds(1)));
	}

	private static ListedKey listed(final ThrowawayGnuPgHome home, final String fingerprint)
		throws Exception
	{
		return home.listKeys().stream().filter(key -> fingerprint.equals(key.fingerprint()))
			.findFirst().orElseThrow();
	}
}
