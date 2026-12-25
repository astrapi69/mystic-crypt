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

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.util.Arrays;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSignatureMade;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSigner;

/**
 * {@link OpenPgpSigner#signDetached} with a key as gpg makes and exports it, and the signature
 * checked by gpg itself. The key has the shape of a release key: its primary key is taken offline,
 * so the secret key file holds only a stub of it and the secret part of the subkey that signs, as
 * {@code gpg --armor --export-secret-subkeys} writes it on a machine that signs.
 */
class SignaturesMadeHereAcceptedByGpgTest
{

	private static final String SIGNER = "Plugin Signer <plugins@example.org>";

	private static final byte[] PLUGIN = "the bytes of a plugin zip, signed here\n"
		.getBytes(StandardCharsets.UTF_8);

	@TempDir
	Path directory;

	@ParameterizedTest(name = "a subkey of algorithm {0}")
	@ValueSource(strings = { "ed25519", "rsa3072" })
	void whatTheLibrarySignsWithASubkeyGpgExported_isValidForGpg(final String algorithm)
		throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate(SIGNER, algorithm, "cert", "0");
			home.addSubkey(primary, algorithm, "sign", "1y");
			String subkey = home.listKeys().stream().filter(listed -> !listed.primary())
				.map(ThrowawayGnuPgHome.ListedKey::fingerprint).findFirst().orElseThrow();
			home.takePrimaryOffline(primary);
			Path secretKeys = Files.write(directory.resolve("signer-secret.asc"),
				home.exportArmoredSecretKeys(primary));
			Path plugin = Files.write(directory.resolve("checksum-plugin-1.0.0.zip"), PLUGIN);
			Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
			char[] passphrase = home.passphrase();

			OpenPgpSignatureMade made = OpenPgpSigner.signDetached(plugin, signature, secretKeys,
				subkey, passphrase);
			String status = home.verify(plugin, signature);

			assertEquals(primary, made.primaryKeyFingerprint());
			assertEquals(subkey, made.signingKeyFingerprint());
			String validSignature = Arrays.stream(status.split("\n"))
				.filter(line -> line.startsWith("[GNUPG:] VALIDSIG ")).findFirst()
				.orElseThrow(() -> new AssertionError("gpg did not accept it: " + status));
			String[] fields = validSignature.split(" ");
			assertEquals(subkey, fields[2], validSignature);
			assertEquals(primary, fields[fields.length - 1], validSignature);
			assertTrue(status.contains("[GNUPG:] GOODSIG "), status);
		}
	}

	@Test
	void aPrimaryKeyTakenOffline_isRefused_sinceTheFileHoldsOnlyItsStub() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate(SIGNER, "ed25519", "sign,cert", "0");
			home.addSubkey(primary, "ed25519", "sign", "1y");
			home.takePrimaryOffline(primary);
			Path secretKeys = Files.write(directory.resolve("signer-secret.asc"),
				home.exportArmoredSecretKeys(primary));
			Path plugin = Files.write(directory.resolve("checksum-plugin-1.0.0.zip"), PLUGIN);
			Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
			char[] passphrase = home.passphrase();

			InvalidKeyException refused = assertThrows(InvalidKeyException.class,
				() -> OpenPgpSigner.signDetached(plugin, signature, secretKeys, primary,
					passphrase));

			assertEquals("the secret key file holds only a stub of the key " + primary
				+ ": its secret part lies elsewhere", refused.getMessage());
			assertFalse(Files.exists(signature));
		}
	}
}
