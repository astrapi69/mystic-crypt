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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatureCheck;
import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatures;

/**
 * {@link OpenPgpSignatures#verifyDetached} against what gpg itself writes: keys gpg generates in a
 * throwaway home, the public key as gpg exports it, a detached signature as
 * {@code gpg --armor --detach-sign} makes it, and the revocation certificate gpg keeps for a new
 * key. The other tests of the check make their keys and signatures with Bouncy Castle; the releases
 * the check is for are signed with gpg.
 */
class SignaturesMadeByGpgTest
{

	private static final String SIGNER = "Release Signer <release@example.org>";

	private static final byte[] RELEASE = "the bytes of a release, signed by gpg\n"
		.getBytes(StandardCharsets.UTF_8);

	@TempDir
	Path directory;

	private Path file(final String name, final byte[] content) throws IOException
	{
		return Files.write(directory.resolve(name), content);
	}

	@Test
	void whatGpgSignsWithAnEd25519PrimaryKey_isValid_forTheKeyGpgExports() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String fingerprint = home.generate(SIGNER, "ed25519", "sign,cert", "0");
			Path signature = file("release.bin.asc", home.detachSign(fingerprint, RELEASE));
			Path key = file("signer.asc", home.exportArmoredPublicKey(fingerprint));

			OpenPgpSignatureCheck check = OpenPgpSignatures
				.verifyDetached(file("release.bin", RELEASE), signature, key);

			assertTrue(check.valid(), check.reason());
			assertEquals(fingerprint, check.primaryKeyFingerprint());
			assertFalse(check.signedBySubkey(), "the primary key signed");
			assertEquals(List.of(SIGNER), check.userIds());
			assertTrue(Duration.between(check.created(), Instant.now()).abs().toMinutes() < 10,
				"the signature was made a moment ago, and says " + check.created());
		}
	}

	@Test
	void whatGpgSignsWithAnRsaSigningSubkey_isValid_andAChangedFileIsNot() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String fingerprint = home.generate(SIGNER, "rsa3072", "sign,cert", "0");
			home.addSubkey(fingerprint, "rsa3072", "sign", "1y");
			String subkey = home.listKeys().stream().filter(listed -> !listed.primary())
				.map(ThrowawayGnuPgHome.ListedKey::fingerprint).findFirst().orElseThrow();
			Path signature = file("release.bin.asc", home.detachSign(subkey, RELEASE));
			Path key = file("signer.asc", home.exportArmoredPublicKey(fingerprint));

			OpenPgpSignatureCheck ofTheFile = OpenPgpSignatures
				.verifyDetached(file("release.bin", RELEASE), signature, key);
			OpenPgpSignatureCheck ofAnother = OpenPgpSignatures.verifyDetached(
				file("another.bin", "other bytes\n".getBytes(StandardCharsets.UTF_8)), signature,
				key);

			assertTrue(ofTheFile.valid(), ofTheFile.reason());
			assertEquals(fingerprint, ofTheFile.primaryKeyFingerprint());
			assertEquals(subkey, ofTheFile.signingKeyFingerprint());
			assertTrue(ofTheFile.signedBySubkey());
			assertFalse(ofAnother.valid());
			assertTrue(ofAnother.reason().startsWith("it does not match the file"),
				ofAnother.reason());
		}
	}

	/**
	 * gpg writes version 5 for an Ed448 key and hashes six more bytes for a detached signature of
	 * that version, which Bouncy Castle leaves out: the two never come to the same hash. The answer
	 * must not say that the file was changed
	 */
	@Test
	void whatGpgSignsWithAnEd448Key_isNotCheckedHere_andTheReasonSaysSo() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String fingerprint = home.generate(SIGNER, "ed448", "sign,cert", "0");
			Path signature = file("release.bin.asc", home.detachSign(fingerprint, RELEASE));
			Path key = file("signer.asc", home.exportArmoredPublicKey(fingerprint));

			OpenPgpSignatureCheck check = OpenPgpSignatures
				.verifyDetached(file("release.bin", RELEASE), signature, key);

			assertFalse(check.valid());
			assertEquals(
				"it has version 5, as gpg writes it for an Ed448 key, and such a "
					+ "signature over a file cannot be checked here; gpg --verify checks it",
				check.reason());
		}
	}

	@Test
	void theRevocationCertificateGpgKeepsForAKey_revokesIt_whenItStandsBesideTheKey()
		throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String fingerprint = home.generate(SIGNER, "ed25519", "sign,cert", "0");
			Path signature = file("release.bin.asc", home.detachSign(fingerprint, RELEASE));
			// gpg comments out the first armor line of the certificate with a colon, so that
			// nobody imports it by accident; whoever revokes the key removes the colon
			String certificate = Files.readString(
				home.directory().resolve("openpgp-revocs.d").resolve(fingerprint + ".rev"),
				StandardCharsets.ISO_8859_1).replace("\n:-----BEGIN", "\n-----BEGIN");
			String key = new String(home.exportArmoredPublicKey(fingerprint),
				StandardCharsets.ISO_8859_1);
			Path keyAlone = file("signer.asc", key.getBytes(StandardCharsets.ISO_8859_1));
			Path keyAndCertificate = file("signer-revoked.asc",
				(key + "\n" + certificate).getBytes(StandardCharsets.ISO_8859_1));
			Path release = file("release.bin", RELEASE);

			OpenPgpSignatureCheck beforeItIsRevoked = OpenPgpSignatures.verifyDetached(release,
				signature, keyAlone);
			OpenPgpSignatureCheck revoked = OpenPgpSignatures.verifyDetached(release, signature,
				keyAndCertificate);

			assertTrue(beforeItIsRevoked.valid(), beforeItIsRevoked.reason());
			assertFalse(revoked.valid());
			assertEquals("the signer's primary key is revoked", revoked.reason());
		}
	}
}
