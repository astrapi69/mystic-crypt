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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import java.nio.file.Path;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@link GnuPgHome#certificateOf} against {@code gpg --export}: gpg keeps what it notes about a key
 * beside it in the keybox, in trust packets, and leaves them out of everything it hands on (RFC
 * 9580, 5.10)
 */
class CertificateOfAGnuPgHomeTest
{

	@TempDir
	Path directory;

	@Test
	@DisplayName("the certificate is byte for byte the one gpg exports, without gpg's trust packets")
	void certificateOf_isWhatGpgExports() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate("Owner <owner@example.org>", "ed25519", "sign,cert",
				"0");
			home.addSubkey(primary, "ed25519", "sign", "1y");

			byte[] certificate = GnuPgHome.certificateOf(home.directory(), primary).orElseThrow();

			assertArrayEquals(home.exportPublicKey(primary), certificate);
		}
	}

	@Test
	@DisplayName("the same holds for a key with a revocation of its own, which stands before the user IDs")
	void certificateOf_aRevokedPrimaryKey_isWhatGpgExports() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate("Owner <owner@example.org>", "ed25519", "sign,cert",
				"0");
			home.revokeWithItsCertificate(primary);

			byte[] certificate = GnuPgHome.certificateOf(home.directory(), primary).orElseThrow();

			assertArrayEquals(home.exportPublicKey(primary), certificate);
		}
	}

	@Test
	@DisplayName("a signature somebody marked as local stays in the home")
	void certificateOf_leavesOutALocalSignature() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String owner = home.generate("Owner <owner@example.org>", "ed25519", "sign,cert", "0");
			String other = home.generate("Other <other@example.org>", "ed25519", "sign,cert", "0");
			byte[] before = GnuPgHome.certificateOf(home.directory(), other).orElseThrow();
			home.signLocally(owner, other);

			byte[] certificate = GnuPgHome.certificateOf(home.directory(), other).orElseThrow();

			assertArrayEquals(before, certificate);
			assertArrayEquals(home.exportPublicKey(other), certificate);
		}
	}
}
