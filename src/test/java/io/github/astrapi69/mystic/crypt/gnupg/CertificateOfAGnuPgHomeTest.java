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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.stream.Stream;

import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.MPInteger;
import org.bouncycastle.bcpg.SignaturePacket;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.util.BigIntegers;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;
import io.github.astrapi69.mystic.crypt.provider.SecurityProviderSupport;

/**
 * {@link GnuPgHome#certificateOf} against {@code gpg --export}: gpg keeps what it notes about a key
 * beside it in the keybox, in trust packets, and leaves them out of everything it hands on (RFC
 * 9580, 5.10)
 */
class CertificateOfAGnuPgHomeTest
{

	/** The bytes of one of the two numbers of an Ed25519 signature */
	private static final int NUMBER_LENGTH = 32;

	@TempDir
	Path directory;

	@BeforeAll
	static void registerBouncyCastle()
	{
		SecurityProviderSupport.ensureBouncyCastle();
	}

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

	@Test
	@DisplayName("a number of a signature that starts with a zero byte keeps that byte, as gpg keeps and exports it")
	void certificateOf_aNumberThatStartsWithAZeroByte_isWhatGpgExports() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			OpenPGPKey key = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(
				"Owner <owner@example.org>", Instant.now().minus(Duration.ofDays(1)));
			String primary = ThrowawayOpenPgpKeys.fingerprintOf(key);
			SignaturePacket revocation = aRevocationWithANumberThatStartsWithAZeroByte(key);
			byte[] numbers = asGpgWritesThem(revocation.getSignature());
			home.importKeys(
				ThrowawayOpenPgpKeys.publicKeyOf(key).getBytes(StandardCharsets.US_ASCII));
			home.importKeys(withNumbers(revocation, numbers));
			byte[] exported = home.exportPublicKey(primary);
			assertTrue(Hex.toHexString(exported).contains(Hex.toHexString(numbers)),
				"gpg hands the numbers on as they were given to it, else this test checks nothing");

			byte[] certificate = GnuPgHome.certificateOf(home.directory(), primary).orElseThrow();

			assertArrayEquals(exported, certificate);
		}
	}

	/** About one signature in 128 has such a number, so the key is revoked until one comes */
	private static SignaturePacket aRevocationWithANumberThatStartsWithAZeroByte(
		final OpenPGPKey key) throws PGPException, IOException
	{
		Instant revokedAt = key.getPrimaryKey().getCreationTime().toInstant();
		while (true)
		{
			revokedAt = revokedAt.plusSeconds(1);
			OpenPGPKey revoked = ThrowawayOpenPgpKeys.revoked(key, RevocationReasonTags.KEY_RETIRED,
				revokedAt);
			PGPSignature signature = revoked.getPrimaryKey().getPGPPublicKey()
				.getSignaturesOfType(PGPSignature.KEY_REVOCATION).next();
			SignaturePacket revocation = (SignaturePacket)new BCPGInputStream(
				new ByteArrayInputStream(signature.getEncoded())).readPacket();
			if (Stream.of(revocation.getSignature())
				.anyMatch(number -> number.getValue().bitLength() <= 8 * (NUMBER_LENGTH - 1)))
			{
				return revocation;
			}
		}
	}

	/**
	 * The numbers of an Ed25519 signature as the revocation certificate holds them that gpg writes
	 * beside a new key: all bytes of each, a zero byte in front included, and then the length that
	 * counts that byte. Bouncy Castle writes the shortest form
	 */
	private static byte[] asGpgWritesThem(final MPInteger... numbers)
	{
		ByteBuffer written = ByteBuffer.allocate(numbers.length * (2 + NUMBER_LENGTH));
		for (MPInteger number : numbers)
		{
			byte[] allBytes = BigIntegers.asUnsignedByteArray(NUMBER_LENGTH, number.getValue());
			int bits = allBytes[0] == 0 ? 8 * NUMBER_LENGTH : number.getValue().bitLength();
			written.putShort((short)bits).put(allBytes);
		}
		return written.array();
	}

	private static byte[] withNumbers(final SignaturePacket signature, final byte[] numbers)
		throws IOException
	{
		return new SignaturePacket(signature.getVersion(), signature.getSignatureType(),
			signature.getKeyID(), signature.getKeyAlgorithm(), signature.getHashAlgorithm(),
			signature.getHashedSubPackets(), signature.getUnhashedSubPackets(),
			signature.getFingerPrint(), numbers, null).getEncoded();
	}
}
