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

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.bcpg.ECDSAPublicBCPGKey;
import org.bouncycastle.bcpg.EdDSAPublicBCPGKey;
import org.bouncycastle.bcpg.RSAPublicBCPGKey;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@link SecretKeyFiles} over key files written here in the extended form gpg writes, without a
 * gpg: the size bound of a key file, a key file whose secret part is on a smartcard, and what the
 * reader logs about the files it passes over. The key files a real gpg writes are read in
 * {@link GnuPgHomeTest}
 */
class SecretKeyFilesTest
{

	private static final BigInteger EXPONENT = BigInteger.valueOf(65537);

	/** The largest key file {@link SecretKeyFiles} parses */
	private static final int LARGEST_KEY_FILE = 64 * 1024;

	private static final String BEFORE_THE_MODULUS = "Key: (private-key (rsa (n #";

	private static final String AFTER_THE_MODULUS = "#)(e #010001#)))\n";

	@TempDir
	Path directory;

	private Path write(final String name, final String content) throws IOException
	{
		return Files.write(directory.resolve(name), content.getBytes(StandardCharsets.US_ASCII));
	}

	private static RSAPublicBCPGKey rsa(final String modulus)
	{
		return new RSAPublicBCPGKey(new BigInteger(modulus, 16), EXPONENT);
	}

	@Test
	@DisplayName("an RSA key whose modulus a key file carries has its secret part here")
	void of_anRsaKeyWithItsKeyFile_isHere() throws IOException
	{
		write("rsa.key", BEFORE_THE_MODULUS + "00C0FFEE" + AFTER_THE_MODULUS);

		SecretKeyFiles keyFiles = SecretKeyFiles.in(directory);

		assertEquals(SecretPart.HERE, keyFiles.of(rsa("C0FFEE")));
		assertEquals(SecretPart.OFFLINE, keyFiles.of(rsa("C0FFEF")));
	}

	@Test
	@DisplayName("an elliptic-curve key whose point a key file carries as q has its secret part here")
	void of_anEllipticCurveKeyWithItsKeyFile_isHere() throws IOException
	{
		write("ecc.key", "Key: (private-key (ecc (curve nistp256)(q #04C0FFEE#)(d #01#)))\n");
		ASN1ObjectIdentifier nistP256 = new ASN1ObjectIdentifier("1.2.840.10045.3.1.7");

		SecretKeyFiles keyFiles = SecretKeyFiles.in(directory);

		assertEquals(SecretPart.HERE,
			keyFiles.of(new ECDSAPublicBCPGKey(nistP256, new BigInteger("04C0FFEE", 16))));
		assertEquals(SecretPart.OFFLINE,
			keyFiles.of(new ECDSAPublicBCPGKey(nistP256, new BigInteger("04C0FFEF", 16))));
	}

	@Test
	@DisplayName("an Ed25519 key whose point the key file carries as a quoted string, as gpg writes a printable one, is unknown: the file is passed over")
	void of_anEd25519KeyWhosePointIsAQuotedString_isUnknown() throws IOException
	{
		write("ed25519.key", "Key: (private-key (ecc (curve Ed25519)(flags eddsa)(q "
			+ "\"@a \\\"quoted\\\" \\\\ point\")(d #01#)))\n");
		byte[] point = "@a \"quoted\" \\ point".getBytes(StandardCharsets.US_ASCII);
		ASN1ObjectIdentifier ed25519 = new ASN1ObjectIdentifier("1.3.6.1.4.1.11591.15.1");

		SecretKeyFiles keyFiles = SecretKeyFiles.in(directory);

		assertEquals(SecretPart.UNKNOWN,
			keyFiles.of(new EdDSAPublicBCPGKey(ed25519, new BigInteger(1, point))));
	}

	@Test
	@DisplayName("a key file of exactly the largest size is still read")
	void of_aKeyFileOfTheLargestSize_isRead() throws IOException
	{
		String modulus = "C0".repeat(
			(LARGEST_KEY_FILE - BEFORE_THE_MODULUS.length() - AFTER_THE_MODULUS.length()) / 2);
		Path file = write("largest.key", BEFORE_THE_MODULUS + modulus + AFTER_THE_MODULUS);
		assertEquals(LARGEST_KEY_FILE, Files.size(file),
			"the file is exactly as large as the reader allows, or this test measures nothing");

		assertEquals(SecretPart.HERE, SecretKeyFiles.in(directory).of(rsa(modulus)));
	}

	@Test
	@DisplayName("a key file over the largest size is not parsed, its keys are unknown, and the log names it")
	void of_aKeyFileOverTheLargestSize_isUnknownAndLogged() throws IOException
	{
		Path file = Files.write(directory.resolve("oversized.key"), new byte[LARGEST_KEY_FILE + 1]);

		try (LoggedRecords logged = LoggedRecords.of(SecretKeyFiles.class))
		{
			assertEquals(SecretPart.UNKNOWN, SecretKeyFiles.in(directory).of(rsa("C0FFEE")));
			assertEquals(List.of("WARNING not read, larger than a key file: " + file),
				logged.lines());
		}
	}

	@Test
	@DisplayName("a key on a smartcard holds no secret part here, its keys are unknown, and the log says so")
	void of_aKeyOnASmartcard_isUnknownAndLogged() throws IOException
	{
		Path file = write("card.key", "Key: (shadowed-private-key (rsa (n #00C0FFEE#)(e #010001#)"
			+ "(shadowed t1-v1 (#D276000124010200# OPENPGP.1))))\n");

		try (LoggedRecords logged = LoggedRecords.of(SecretKeyFiles.class))
		{
			assertEquals(SecretPart.UNKNOWN, SecretKeyFiles.in(directory).of(rsa("C0FFEE")));
			assertEquals(List.of("INFO holds no secret part of its own: " + file), logged.lines());
		}
	}
}
