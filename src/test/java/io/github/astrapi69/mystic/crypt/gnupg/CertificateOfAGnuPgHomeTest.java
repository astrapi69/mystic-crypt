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
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.Locale;
import java.util.Optional;
import java.util.stream.Stream;

import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.MPInteger;
import org.bouncycastle.bcpg.SignaturePacket;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.PGPV3SignatureGenerator;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.BigIntegers;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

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

	private static final int SHA1_LENGTH = 20;

	/** Where a signature packet of 256 bytes and more says its version: behind tag and length */
	private static final int VERSION_OFFSET = 3;

	private static final String OWNER = "Owner <owner@example.org>";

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
			String primary = home.generate(OWNER, "ed25519", "sign,cert", "0");
			home.addSubkey(primary, "ed25519", "sign", "1y");

			byte[] certificate = GnuPgHome.certificateOf(home.directory(), primary).orElseThrow();

			assertArrayEquals(home.exportPublicKey(primary), certificate);
		}
	}

	@Test
	@DisplayName("one certificate read alone is the one the whole home is read with, found by any of its keys")
	void readCertificateOf_isTheOneOfTheWholeHome() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			home.generate("Other <other@example.org>", "ed25519", "sign,cert", "0");
			String primary = home.generate(OWNER, "ed25519", "sign,cert", "0");
			home.addSubkey(primary, "ed25519", "sign", "1y");
			KeyRingState expected = GnuPgHome.read(home.directory()).getLast();
			String subkey = expected.keys().getLast().fingerprint();

			assertEquals(primary, expected.fingerprint());
			assertEquals(Optional.of(expected),
				GnuPgHome.readCertificateOf(home.directory(), primary));
			assertEquals(Optional.of(expected), GnuPgHome.readCertificateOf(home.directory(),
				subkey.toLowerCase(Locale.ROOT).replaceAll("(.{4})", "$1 ")));
			assertEquals(Optional.empty(),
				GnuPgHome.readCertificateOf(home.directory(), "0".repeat(subkey.length())));
		}
	}

	@Test
	@DisplayName("the same holds for a key with a revocation of its own, which stands before the user IDs")
	void certificateOf_aRevokedPrimaryKey_isWhatGpgExports() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate(OWNER, "ed25519", "sign,cert", "0");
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
			String owner = home.generate(OWNER, "ed25519", "sign,cert", "0");
			String other = home.generate("Other <other@example.org>", "ed25519", "sign,cert", "0");
			byte[] before = GnuPgHome.certificateOf(home.directory(), other).orElseThrow();
			home.signLocally(owner, other);

			byte[] certificate = GnuPgHome.certificateOf(home.directory(), other).orElseThrow();

			assertArrayEquals(withItsNumbersInTheShortestForm(before),
				withItsNumbersInTheShortestForm(certificate));
			assertArrayEquals(home.exportPublicKey(other), certificate);
		}
	}

	@Test
	@DisplayName("a number of a signature that starts with a zero byte keeps that byte, as gpg keeps and exports it")
	void certificateOf_aNumberThatStartsWithAZeroByte_isWhatGpgExports() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			OpenPGPKey key = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(OWNER,
				Instant.now().minus(Duration.ofDays(1)));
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

	@ParameterizedTest(name = "{0}")
	@MethodSource("certificationsByOthers")
	@DisplayName("a signature of somebody else on the key is handed on")
	void certificateOf_aSignatureOfSomebodyElse_isWhatGpgExports(final String certification,
		final byte[] signature) throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate(OWNER, "ed25519", "sign,cert", "0");
			byte[] before = home.exportPublicKey(primary);
			home.importKeys(Arrays.concatenate(before, signature));

			byte[] certificate = GnuPgHome.certificateOf(home.directory(), primary).orElseThrow();

			assertTrue(Hex.toHexString(certificate)
				.endsWith(Hex.toHexString(signature).substring(2 * VERSION_OFFSET)));
			assertArrayEquals(home.exportPublicKey(primary), certificate);
		}
	}

	static Stream<Arguments> certificationsByOthers() throws Exception
	{
		return Stream.of(
			Arguments.of("of version 3, which has no subpackets", aCertificationOfVersion3()),
			Arguments.of("that says it may be exported", aCertificationThatMayBeExported()));
	}

	@Test
	@DisplayName("a signature of a version nobody knows is left out, and the rest stands")
	void certificateOf_aSignatureOfAnUnknownVersion_leavesItOut() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate(OWNER, "ed25519", "sign,cert", "0");
			byte[] before = home.exportPublicKey(primary);
			byte[] signature = aCertificationOfVersion3();
			home.importKeys(Arrays.concatenate(before, signature));
			byte[] withTheSignature = home.exportPublicKey(primary);
			byte[] ofAnUnknownVersion = signature.clone();
			ofAnUnknownVersion[VERSION_OFFSET] = 9;
			replaceInTheKeybox(home, signature, ofAnUnknownVersion);

			byte[] certificate = GnuPgHome.certificateOf(home.directory(), primary).orElseThrow();

			assertArrayEquals(
				Arrays.copyOf(withTheSignature, withTheSignature.length - signature.length),
				certificate);
		}
	}

	/**
	 * The certificate as Bouncy Castle writes it, every number of a signature in its shortest form.
	 * gpg writes a number that starts with a zero byte without that byte when it makes the
	 * signature, and with it as soon as it writes the key anew, so about one key in 128 is a byte
	 * longer once something was added to it
	 */
	private static byte[] withItsNumbersInTheShortestForm(final byte[] certificate)
		throws IOException
	{
		return new PGPPublicKeyRing(certificate, new BcKeyFingerprintCalculator()).getEncoded();
	}

	/**
	 * A certification of version 3, the format before RFC 2440, by a key the home does not hold:
	 * gpg keeps such a signature without checking it
	 */
	private static byte[] aCertificationOfVersion3() throws PGPException, IOException
	{
		PGPSecretKey signer = somebodyElse();
		PGPV3SignatureGenerator generator = new PGPV3SignatureGenerator(contentSignerOf(signer));
		generator.init(PGPSignature.DEFAULT_CERTIFICATION, signer.extractPrivateKey(null));
		generator.update(OWNER.getBytes(StandardCharsets.UTF_8));
		return generator.generate().getEncoded();
	}

	/**
	 * A certification of version 4 with the subpacket that marks a local one, set to the contrary
	 */
	private static byte[] aCertificationThatMayBeExported() throws PGPException, IOException
	{
		PGPSecretKey signer = somebodyElse();
		PGPSignatureGenerator generator = new PGPSignatureGenerator(contentSignerOf(signer),
			signer.getPublicKey());
		generator.init(PGPSignature.DEFAULT_CERTIFICATION, signer.extractPrivateKey(null));
		PGPSignatureSubpacketGenerator hashed = new PGPSignatureSubpacketGenerator();
		hashed.setSignatureCreationTime(false, new Date());
		hashed.setExportable(true, true);
		generator.setHashedSubpackets(hashed.generate());
		PGPSignatureSubpacketGenerator unhashed = new PGPSignatureSubpacketGenerator();
		unhashed.setIssuerKeyID(false, signer.getKeyID());
		generator.setUnhashedSubpackets(unhashed.generate());
		generator.update(OWNER.getBytes(StandardCharsets.UTF_8));
		return generator.generate().getEncoded();
	}

	private static PGPSecretKey somebodyElse() throws PGPException
	{
		return ThrowawayOpenPgpKeys.rsaWithoutSubkey("Other <other@example.org>", Instant.now())
			.getPGPSecretKeyRing().getSecretKey();
	}

	private static BcPGPContentSignerBuilder contentSignerOf(final PGPSecretKey signer)
	{
		return new BcPGPContentSignerBuilder(signer.getPublicKey().getAlgorithm(),
			HashAlgorithmTags.SHA256);
	}

	/**
	 * Replaces bytes of the keybox by as many others. Every blob of a keybox begins with its length
	 * in four bytes, and the blob of a key ends with the SHA-1 of what stands before
	 */
	private static void replaceInTheKeybox(final ThrowawayGnuPgHome home, final byte[] present,
		final byte[] replacement) throws IOException, NoSuchAlgorithmException
	{
		Path file = home.directory().resolve(GnuPgHome.KEYBOX);
		byte[] keybox = Files.readAllBytes(file);
		int position = Hex.toHexString(keybox).indexOf(Hex.toHexString(present)) / 2;
		assertTrue(position > 0, "the keybox holds the bytes to replace");
		System.arraycopy(replacement, 0, keybox, position, replacement.length);
		ByteBuffer blobs = ByteBuffer.wrap(keybox);
		int blob = 0;
		while (blob + blobs.getInt(blob) <= position)
		{
			blob += blobs.getInt(blob);
		}
		int checksum = blob + blobs.getInt(blob) - SHA1_LENGTH;
		byte[] digest = MessageDigest.getInstance("SHA-1")
			.digest(Arrays.copyOfRange(keybox, blob, checksum));
		System.arraycopy(digest, 0, keybox, checksum, SHA1_LENGTH);
		Files.write(file, keybox);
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
