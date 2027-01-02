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

import static io.github.astrapi69.mystic.crypt.gnupg.KeyOnDisk.fingerprintOf;
import static io.github.astrapi69.mystic.crypt.gnupg.KeyOnDisk.signaturesOf;
import static io.github.astrapi69.mystic.crypt.gnupg.KeyOnDisk.subkeyOf;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeout;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.sig.RevocationKey;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.PGPUtil;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.mystic.crypt.openpgp.GpgShapedOpenPgpKey;
import io.github.astrapi69.mystic.crypt.openpgp.KeyPackets;
import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatureCheck;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;

/**
 * A key can name another one that may revoke it, its designated revoker (RFC 9580, 5.2.3.23). gpg
 * still makes such a key ({@code --add-desig-revoker}) and such a revocation
 * ({@code --desig-revoke})
 */
// Bouncy Castle has deprecated RevocationKey as the RFC has: a test needs the keys that still have
// it
@SuppressWarnings("deprecation")
class DesignatedRevokerTest
{

	private static final Instant NOW = Instant.now().truncatedTo(ChronoUnit.SECONDS);

	private static final Instant MADE = NOW.minus(400, ChronoUnit.DAYS);

	private static final Instant BEFORE = NOW.minus(200, ChronoUnit.DAYS);

	private static final Instant REVOKED = NOW.minus(100, ChronoUnit.DAYS);

	private static final Instant LATER = NOW.minus(50, ChronoUnit.DAYS);

	private static final int NAMES_A_REVOKER = 0x80;

	/** Says as well that the revoker is nobody else's business */
	private static final int SENSITIVE = 0xC0;

	private static final int SHA_1 = HashAlgorithmTags.SHA1;

	private static final int SHA_512 = HashAlgorithmTags.SHA512;

	/** Far more than a key ever names, and still no large file */
	private static final int MANY = 2000;

	/** A few megabytes; the key files of large projects are no smaller */
	private static final int MANY_KEYS = 20_000;

	private static final String IS_REVOKED = "the signer's primary key is revoked";

	@TempDir
	Path directory;

	private OpenPGPKey revoker;

	private OpenPGPKey somebodyElse;

	/** What gpg answers as well: the key is revoked */
	enum Revoked
	{
		BY_THE_REVOKER {
			@Override
			void happens(final DesignatedRevokerTest to) throws Exception
			{
				to.revoked(to.naming(to.revoker), SHA_512);
			}
		},

		WITH_SHA_1 {
			@Override
			void happens(final DesignatedRevokerTest to) throws Exception
			{
				to.revoked(to.naming(to.revoker), SHA_1);
			}
		},

		BY_ONE_NAMED_IN_A_SIGNATURE_WITH_SHA_1 {
			@Override
			void happens(final DesignatedRevokerTest to) throws Exception
			{
				to.revoked(to.newKey().signedAlone(MADE, names(to.revoker, NAMES_A_REVOKER), SHA_1),
					SHA_512);
			}
		},

		BY_ONE_THE_LATEST_SIGNATURE_DOES_NOT_NAME {
			@Override
			void happens(final DesignatedRevokerTest to) throws Exception
			{
				GpgShapedOpenPgpKey named = to.naming(to.revoker);
				to.revoked(named.signedAlone(BEFORE, GpgShapedOpenPgpKey.SIGNS, null), SHA_512);
			}
		},

		BY_ONE_NAMED_IN_A_SIGNATURE_THAT_HAS_EXPIRED {
			@Override
			void happens(final DesignatedRevokerTest to) throws Exception
			{
				PGPSignatureSubpacketGenerator says = names(to.revoker, NAMES_A_REVOKER);
				says.setSignatureExpirationTime(false, Duration.between(MADE, BEFORE).toSeconds());
				to.revoked(to.newKey().signedAlone(MADE, says), SHA_512);
			}
		},

		BY_ONE_NAMED_ONLY_LATER {
			@Override
			void happens(final DesignatedRevokerTest to) throws Exception
			{
				to.revoked(to.newKey().signedAlone(LATER, names(to.revoker, NAMES_A_REVOKER)),
					SHA_512);
			}
		},

		BY_ONE_NAMED_AS_SENSITIVE {
			@Override
			void happens(final DesignatedRevokerTest to) throws Exception
			{
				to.revoked(to.newKey().signedAlone(MADE, names(to.revoker, SENSITIVE)), SHA_512);
			}
		},

		BY_THE_SECOND_OF_TWO {
			@Override
			void happens(final DesignatedRevokerTest to) throws Exception
			{
				PGPSignatureSubpacketGenerator says = names(to.somebodyElse, NAMES_A_REVOKER);
				says.addCustomSubpacket(subpacketNaming(to.revoker, NAMES_A_REVOKER));
				to.revoked(to.newKey().signedAlone(MADE, says), SHA_512);
			}
		},

		/** Nobody asks whether the revoker's own key still counts */
		BY_ONE_WHOSE_KEY_WAS_REVOKED {
			@Override
			void happens(final DesignatedRevokerTest to) throws Exception
			{
				to.revoker = to.newKey().keyRevoked(BEFORE, RevocationReasonTags.KEY_COMPROMISED)
					.key();
				to.revoked(to.naming(to.revoker), SHA_512);
			}
		},

		BY_ONE_WHOSE_KEY_HAS_EXPIRED {
			@Override
			void happens(final DesignatedRevokerTest to) throws Exception
			{
				to.revoker = GpgShapedOpenPgpKey.madeAt(MADE)
					.certified("Revoker <revoker@example.org>", MADE, BEFORE, false).key();
				to.revoked(to.naming(to.revoker), SHA_512);
			}
		};

		abstract void happens(DesignatedRevokerTest to) throws Exception;
	}

	/** What gpg does not take for a revocation either, with every key there to check it */
	enum NotRevoked
	{
		ONLY_NAMED {
			@Override
			void happens(final DesignatedRevokerTest to) throws Exception
			{
				to.history = to.naming(to.revoker);
			}
		},

		BY_SOMEBODY_ELSE {
			@Override
			void happens(final DesignatedRevokerTest to) throws Exception
			{
				to.history = to.naming(to.revoker);
				to.history.with(to.revocationBy(to.somebodyElse, REVOKED, SHA_512));
			}
		},

		BY_ONE_NAMED_WITHOUT_THE_BIT_THAT_SAYS_SO {
			@Override
			void happens(final DesignatedRevokerTest to) throws Exception
			{
				to.revoked(to.newKey().signedAlone(MADE, names(to.revoker, 0)), SHA_512);
			}
		};

		abstract void happens(DesignatedRevokerTest to) throws Exception;
	}

	private static final String OWNER = "Release Signer <release@example.org>";

	/** The key that is revoked, as it is made step by step */
	private GpgShapedOpenPgpKey history;

	@BeforeEach
	void makeTheRevokers() throws Exception
	{
		revoker = newKey().key();
		somebodyElse = newKey().key();
	}

	private GpgShapedOpenPgpKey newKey() throws PGPException
	{
		return GpgShapedOpenPgpKey.madeAt(MADE).certified(OWNER, MADE, null, false);
	}

	private static RevocationKey subpacketNaming(final OpenPGPKey revoker, final int kind)
	{
		return subpacketNaming(revoker.getPrimaryKey().getPGPPublicKey(), kind);
	}

	private static RevocationKey subpacketNaming(final PGPPublicKey named, final int kind)
	{
		return new RevocationKey(false, (byte)kind, named.getAlgorithm(), named.getFingerprint());
	}

	/** Like gpg it says nothing else about the key, not even what it is for */
	private static PGPSignatureSubpacketGenerator names(final OpenPGPKey revoker, final int kind)
	{
		PGPSignatureSubpacketGenerator says = new PGPSignatureSubpacketGenerator();
		says.addCustomSubpacket(subpacketNaming(revoker, kind));
		return says;
	}

	/** A key that names its revoker as gpg writes it */
	private GpgShapedOpenPgpKey naming(final OpenPGPKey named) throws PGPException
	{
		return newKey().signedAlone(MADE, names(named, NAMES_A_REVOKER));
	}

	private PGPSignature revocationBy(final OpenPGPKey maker, final Instant at, final int hash)
		throws PGPException, IOException
	{
		return history.revocationBy(maker, history.key().getPrimaryKey().getPGPPublicKey(), at,
			RevocationReasonTags.KEY_SUPERSEDED, hash);
	}

	private void revoked(final GpgShapedOpenPgpKey named, final int hash) throws Exception
	{
		history = named;
		history.with(revocationBy(revoker, REVOKED, hash));
	}

	private static byte[] publicKeyOf(final OpenPGPKey key) throws IOException
	{
		return key.getPGPPublicKeyRing().getEncoded();
	}

	private Path fileOf(final byte[]... parts) throws IOException
	{
		return Files.write(directory.resolve("public.gpg"), KeyPackets.joined(parts));
	}

	private KeyOnDisk files() throws Exception
	{
		return new KeyOnDisk(directory, history.key());
	}

	private List<String> reasons(final Path publicKeys, final Instant signed) throws Exception
	{
		List<String> signatures = signaturesOf(history.key(), signed);
		return List.of(files().check(signatures.getFirst(), publicKeys).reason(),
			files().check(signatures.getLast(), publicKeys).reason());
	}

	/** The words gpg has for the signature of the primary key and for that of the subkey */
	private void assertGpgSays(final String expected, final Path publicKeys, final Instant signed)
		throws Exception
	{
		for (String signature : signaturesOf(history.key(), signed))
		{
			try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome
				.create(Files.createTempDirectory(directory, "home")))
			{
				take(home, publicKeys);
				String status = home.verify(files().release(), files().signatureFile(signature));
				assertTrue(status.contains("[GNUPG:] " + expected + " "), status);
			}
		}
	}

	/**
	 * gpg takes the keys, and ends with an error for a signature whose maker it does not know yet
	 */
	private static void take(final ThrowawayGnuPgHome home, final Path publicKeys)
		throws IOException
	{
		try
		{
			home.importKeys(Files.readAllBytes(publicKeys));
		}
		catch (IOException notEverythingChecked)
		{
			String answer = notEverythingChecked.getMessage();
			assertTrue(answer.contains(" not checked due to a missing key"), answer);
		}
	}

	private String mayBeRevoked(final String key)
	{
		return key + " may be revoked: a revocation of it names its designated revoker "
			+ fingerprintOf(revoker.getPrimaryKey())
			+ ", whose public key is not there to check it with";
	}

	/** Whichever of the two keys comes first */
	@ParameterizedTest(name = "{0}")
	@EnumSource
	void aRevocationByTheDesignatedRevoker_countsAsWithGpg(final Revoked itWasRevoked)
		throws Exception
	{
		itWasRevoked.happens(this);
		byte[] key = publicKeyOf(history.key());
		byte[] theRevoker = publicKeyOf(revoker);
		Instant signed = NOW.minusSeconds(60);

		assertGpgSays("REVKEYSIG", fileOf(key, theRevoker), signed);
		assertEquals(List.of(IS_REVOKED, IS_REVOKED), reasons(fileOf(key, theRevoker), signed));
		assertEquals(List.of(IS_REVOKED, IS_REVOKED), reasons(fileOf(theRevoker, key), signed));
	}

	@ParameterizedTest(name = "{0}")
	@EnumSource
	void whatGpgDoesNotTakeForARevocation_isNone(final NotRevoked itWasNot) throws Exception
	{
		itWasNot.happens(this);
		Path publicKeys = fileOf(publicKeyOf(history.key()), publicKeyOf(revoker),
			publicKeyOf(somebodyElse));
		Instant signed = NOW.minusSeconds(60);

		assertGpgSays("GOODSIG", publicKeys, signed);
		assertEquals(List.of("", ""), reasons(publicKeys, signed));
	}

	/** gpg complains that the subpacket is too short and passes over it */
	@ParameterizedTest(name = "{0} bytes")
	@ValueSource(ints = { 2, 12, 21 })
	void aRevokerNamedByLessThanItsFingerprint_isNone(final int length) throws Exception
	{
		PGPSignatureSubpacketGenerator says = new PGPSignatureSubpacketGenerator();
		says.addCustomSubpacket(new RevocationKey(false, false,
			Arrays.copyOf(subpacketNaming(revoker, NAMES_A_REVOKER).getData(), length)));
		revoked(newKey().signedAlone(MADE, says), SHA_512);

		assertEquals(List.of("", ""), reasons(
			fileOf(publicKeyOf(history.key()), publicKeyOf(revoker)), NOW.minusSeconds(60)));
	}

	/** Its key is there and says that the revoker did not make it */
	@Test
	void aBrokenRevocationThatNamesTheRevoker_isNone() throws Exception
	{
		history = naming(revoker);
		byte[] broken = KeyPackets.manyBroken(revocationBy(revoker, REVOKED, SHA_512).getEncoded(),
			1);
		Path publicKeys = fileOf(KeyPackets.publicKeyWith(history.key(), broken,
			KeyPackets.Place.BEHIND_THE_PRIMARY_KEY), publicKeyOf(revoker));
		Instant signed = NOW.minusSeconds(60);

		assertGpgSays("GOODSIG", publicKeys, signed);
		assertEquals(List.of("", ""), reasons(publicKeys, signed));
	}

	/** gpg passes over it there; a revocation by the key itself counts wherever it stands */
	@Test
	void aRevocationByTheRevoker_countsWhereverItStands() throws Exception
	{
		history = naming(revoker);
		byte[] key = publicKeyOf(history.key());
		byte[] theRevoker = publicKeyOf(revoker);
		byte[] revocation = revocationBy(revoker, REVOKED, SHA_512).getEncoded();
		Instant signed = NOW.minusSeconds(60);
		List<String> revoked = List.of(IS_REVOKED, IS_REVOKED);

		assertEquals(revoked, reasons(fileOf(key, revocation, theRevoker), signed));
		assertEquals(revoked, reasons(fileOf(key, theRevoker, revocation), signed));
		assertEquals(revoked, reasons(fileOf(PublicKeys.armored(key),
			PublicKeys.armored(theRevoker), inABlockOfItsOwn(revocation)), signed));
	}

	/** As gpg writes a revocation certificate */
	private static byte[] inABlockOfItsOwn(final byte[] revocation) throws IOException
	{
		return new String(PublicKeys.armored(revocation), StandardCharsets.US_ASCII)
			.replace("PGP SIGNATURE", "PGP PUBLIC KEY BLOCK").getBytes(StandardCharsets.US_ASCII);
	}

	/** RFC 9580, 5.2.1.12: gpg does not read it */
	@Test
	void aSubkeyTheDesignatedRevokerRevoked_isRevoked() throws Exception
	{
		history = naming(revoker);
		byte[] revocation = history.revocationBy(revoker, subkeyOf(history.key()).getPGPPublicKey(),
			REVOKED, RevocationReasonTags.KEY_SUPERSEDED, SHA_512).getEncoded();
		byte[] key = publicKeyOf(history.key());
		Instant signed = NOW.minusSeconds(60);

		assertEquals(List.of("", "the subkey that signed is revoked"),
			reasons(fileOf(key, revocation, publicKeyOf(revoker)), signed));
		assertEquals(List.of("", mayBeRevoked("the subkey that signed")),
			reasons(fileOf(key, revocation), signed));
	}

	/** A key that was replaced counts for what it signed before, whoever revoked it */
	@Test
	void whatWasSignedBeforeTheKeyWasReplaced_stillCounts() throws Exception
	{
		revoked(naming(revoker), SHA_512);
		byte[] key = publicKeyOf(history.key());

		assertEquals(List.of("", ""), reasons(fileOf(key, publicKeyOf(revoker)), BEFORE));
		assertEquals(List.of("", ""), reasons(fileOf(key), BEFORE));
	}

	@Test
	void nothingCounts_whenTheRevokerSaysTheKeyWasCompromised() throws Exception
	{
		history = naming(revoker);
		history.with(history.revocationBy(revoker, history.key().getPrimaryKey().getPGPPublicKey(),
			REVOKED, RevocationReasonTags.KEY_COMPROMISED, SHA_512));
		byte[] key = publicKeyOf(history.key());

		assertEquals(List.of(IS_REVOKED, IS_REVOKED),
			reasons(fileOf(key, publicKeyOf(revoker)), BEFORE));
		assertEquals(List.of(mayBeRevoked("the signer's primary key"),
			mayBeRevoked("the signer's primary key")), reasons(fileOf(key), BEFORE));
	}

	/** gpg says "Good signature" and at most warns: nobody has checked the revocation */
	@Test
	void aRevocationNobodyCanCheck_isRefusedWithTheRevokerItNeeds() throws Exception
	{
		revoked(naming(revoker), SHA_512);
		Path publicKeys = fileOf(publicKeyOf(history.key()), publicKeyOf(somebodyElse));
		Instant signed = NOW.minusSeconds(60);

		assertGpgSays("GOODSIG", publicKeys, signed);
		assertEquals(List.of(mayBeRevoked("the signer's primary key"),
			mayBeRevoked("the signer's primary key")), reasons(publicKeys, signed));
	}

	/** One revoker for all the keys of a project, and one of them was revoked */
	@Test
	void aRevocationNobodyCanCheck_isThatOfTheKeyItStandsWith() throws Exception
	{
		revoked(naming(revoker), SHA_512);
		byte[] another = publicKeyOf(history.key());
		history = naming(revoker);
		Path publicKeys = fileOf(publicKeyOf(history.key()), another);
		Instant signed = NOW.minusSeconds(60);

		assertGpgSays("GOODSIG", publicKeys, signed);
		assertEquals(List.of("", ""), reasons(publicKeys, signed));
	}

	/**
	 * gpg reads a revocation only with the key it stands with, and says "Good signature" of both
	 */
	@Test
	void aRevocationNobodyCanCheck_isFoundWhereverItStands() throws Exception
	{
		history = naming(revoker);
		byte[] key = publicKeyOf(history.key());
		byte[] revocation = revocationBy(revoker, REVOKED, SHA_512).getEncoded();
		byte[] another = publicKeyOf(naming(revoker).key());
		Instant signed = NOW.minusSeconds(60);
		List<String> mayBeRevoked = List.of(mayBeRevoked("the signer's primary key"),
			mayBeRevoked("the signer's primary key"));

		assertEquals(mayBeRevoked, reasons(fileOf(key, another, revocation), signed));
		assertEquals(mayBeRevoked, reasons(fileOf(PublicKeys.armored(key),
			PublicKeys.armored(another), inABlockOfItsOwn(revocation)), signed));
	}

	/**
	 * Two bytes of the digest tell whose revocation it is, and nothing protects them: a copy of the
	 * key in which they differ takes nothing away from the other one. gpg says "Good signature"
	 */
	@ParameterizedTest(name = "the changed copy stands first: {0}")
	@ValueSource(booleans = { true, false })
	void aRevocationNobodyCanCheck_isReadInEveryCopyOfTheKey(final boolean changedFirst)
		throws Exception
	{
		history = naming(revoker);
		PGPSignature revocation = revocationBy(revoker, REVOKED, SHA_512);
		byte[] genuine = KeyPackets.publicKeyWith(history.key(), revocation.getEncoded(),
			KeyPackets.Place.BEHIND_THE_PRIMARY_KEY);
		byte[] changed = KeyPackets.publicKeyWith(history.key(),
			KeyPackets.withOtherBytesOfTheDigest(revocation).getEncoded(),
			KeyPackets.Place.BEHIND_THE_PRIMARY_KEY);
		Path publicKeys = changedFirst ? fileOf(changed, genuine) : fileOf(genuine, changed);
		Instant signed = NOW.minusSeconds(60);

		assertGpgSays("GOODSIG", publicKeys, signed);
		assertEquals(List.of(mayBeRevoked("the signer's primary key"),
			mayBeRevoked("the signer's primary key")), reasons(publicKeys, signed));
	}

	/** The two bytes say nothing where the revoker's key is there to check it with */
	@Test
	void aRevocationWithOtherBytesOfTheDigest_countsWhenTheRevokersKeyIsThere() throws Exception
	{
		history = naming(revoker);
		history.with(KeyPackets.withOtherBytesOfTheDigest(revocationBy(revoker, REVOKED, SHA_512)));

		assertEquals(List.of(IS_REVOKED, IS_REVOKED), reasons(
			fileOf(publicKeyOf(history.key()), publicKeyOf(revoker)), NOW.minusSeconds(60)));
	}

	/** It stands with this one, and is that of another key with the same revoker */
	@Test
	void theRevocationOfAnotherKeyThatNobodyCanCheck_isNoneOfThisOne() throws Exception
	{
		history = naming(revoker);
		byte[] another = publicKeyOf(history.key());
		byte[] revocation = revocationBy(revoker, REVOKED, SHA_512).getEncoded();
		history = naming(revoker);
		Path publicKeys = fileOf(another, publicKeyOf(history.key()), revocation);
		Instant signed = NOW.minusSeconds(60);

		assertGpgSays("GOODSIG", publicKeys, signed);
		assertEquals(List.of("", ""), reasons(publicKeys, signed));
	}

	/** Nobody can tell whose revocation it is then, so it may be that of any key it stands with */
	@Test
	void aRevocationOfAnUnknownDigestNobodyCanCheck_isRefused() throws Exception
	{
		history = naming(revoker);
		history.with(KeyPackets.withAnUnknownDigest(revocationBy(revoker, REVOKED, SHA_512)));

		assertEquals(
			List.of(mayBeRevoked("the signer's primary key"),
				mayBeRevoked("the signer's primary key")),
			reasons(fileOf(publicKeyOf(history.key())), NOW.minusSeconds(60)));
	}

	/**
	 * gpg makes an Ed448 key in the format of version 5, and its revocation of any key as well. The
	 * revocation stands in the file as gpg wrote it: Bouncy Castle leaves out a zero byte a number
	 * of the signature begins with, and gpg does not take the shorter number of an Ed448 signature
	 * for what it wrote itself
	 */
	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = { "ed448", "ed25519", "nistp256", "rsa2048" })
	void aRevocationMadeByGpg_counts(final String algorithm) throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome
			.create(Files.createTempDirectory(directory, "home")))
		{
			byte[] theRevoker = aRevokerBothKnowByOneFingerprint(home, algorithm);
			PGPSignatureSubpacketGenerator says = new PGPSignatureSubpacketGenerator();
			says.addCustomSubpacket(subpacketNaming(primaryKeyOf(theRevoker), NAMES_A_REVOKER));
			history = newKey().signedAlone(MADE, says);
			home.importKeys(publicKeyOf(history.key()));
			byte[] revocation = KeyPackets.firstSignatureIn(dearmored(
				home.revokeAsItsDesignatedRevoker(fingerprintOf(history.key().getPrimaryKey()))));
			byte[] key = KeyPackets.publicKeyWith(history.key(), revocation,
				KeyPackets.Place.BEHIND_THE_PRIMARY_KEY);
			Instant signed = NOW.minusSeconds(60);

			assertGpgSays("REVKEYSIG", fileOf(key, theRevoker), signed);
			assertEquals(List.of(IS_REVOKED, IS_REVOKED), reasons(fileOf(key, theRevoker), signed));
			assertEquals(List.of(IS_REVOKED, IS_REVOKED), reasons(fileOf(theRevoker, key), signed));
		}
	}

	/**
	 * Has gpg make the key of a revoker. Bouncy Castle leaves out a zero byte the public point of
	 * an Ed448 key begins with, as one in 256 does, and then computes another fingerprint than gpg,
	 * so gpg does not find the revoker that is named by it. Such a key is followed by another
	 */
	private static byte[] aRevokerBothKnowByOneFingerprint(final ThrowawayGnuPgHome home,
		final String algorithm) throws IOException
	{
		for (int number = 1; number <= 5; number++)
		{
			String fingerprint = home.generateUnprotected(
				"Revoker %1$d <revoker-%1$d@example.org>".formatted(number), algorithm, "sign");
			byte[] publicKey = home.exportPublicKey(fingerprint);
			if (fingerprint.equals(
				HexFormat.of().withUpperCase().formatHex(primaryKeyOf(publicKey).getFingerprint())))
			{
				return publicKey;
			}
		}
		throw new IOException("gpg made five " + algorithm
			+ " keys, and Bouncy Castle computes another fingerprint for each");
	}

	private static PGPPublicKey primaryKeyOf(final byte[] publicKey) throws IOException
	{
		return new PGPPublicKeyRing(dearmored(publicKey), new BcKeyFingerprintCalculator())
			.getPublicKey();
	}

	private static byte[] dearmored(final byte[] written) throws IOException
	{
		return PGPUtil.getDecoderStream(new ByteArrayInputStream(written)).readAllBytes();
	}

	/** As PGP made them before OpenPGP; gpg still reads such a signature */
	@Test
	void aRevocationInTheFormatOfVersion3_counts() throws Exception
	{
		revoker = ThrowawayOpenPgpKeys.rsaWithoutSubkey("Revoker <revoker@example.org>", MADE);
		history = naming(revoker);
		history.with(history.revocationOfVersion3By(revoker));
		byte[] key = publicKeyOf(history.key());
		Path publicKeys = fileOf(key, publicKeyOf(revoker));
		Instant signed = NOW.minusSeconds(60);

		assertGpgSays("REVKEYSIG", publicKeys, signed);
		assertEquals(List.of(IS_REVOKED, IS_REVOKED), reasons(publicKeys, signed));
		assertEquals(List.of(mayBeRevoked("the signer's primary key"),
			mayBeRevoked("the signer's primary key")), reasons(fileOf(key), signed));
	}

	/** Which gpg does not read, whichever of the two is one */
	@ParameterizedTest(name = "a key of version {0}, its revoker of version {1}")
	@CsvSource({ "6, 6", "4, 6", "6, 4" })
	void aRevocationWithAKeyOfVersion6_counts(final int version, final int versionOfTheRevoker)
		throws Exception
	{
		revoker = ofVersion(versionOfTheRevoker).key();
		PGPSignatureSubpacketGenerator says = names(revoker, NAMES_A_REVOKER);
		says.setKeyFlags(true, GpgShapedOpenPgpKey.SIGNS);
		revoked(ofVersion(version).signedAlone(MADE, says), SHA_512);
		byte[] key = publicKeyOf(history.key());
		Instant signed = NOW.minusSeconds(60);

		assertEquals(List.of(IS_REVOKED, IS_REVOKED),
			reasons(fileOf(key, publicKeyOf(revoker)), signed));
		assertEquals(List.of(mayBeRevoked("the signer's primary key"),
			mayBeRevoked("the signer's primary key")), reasons(fileOf(key), signed));
	}

	private static GpgShapedOpenPgpKey ofVersion(final int version) throws PGPException
	{
		return GpgShapedOpenPgpKey
			.anotherCopyOf(ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(version,
				"Replaced <replaced@example.org>", MADE))
			.signedAlone(MADE, GpgShapedOpenPgpKey.SIGNS, null).certified(OWNER, MADE, null, false);
	}

	/** Somebody the key does not name can revoke nothing, whether his key is there or not */
	@Test
	void aRevocationBySomebodyWhoseKeyIsNotThere_isNone() throws Exception
	{
		history = naming(revoker);
		history.with(revocationBy(somebodyElse, REVOKED, SHA_512));
		Path publicKeys = fileOf(publicKeyOf(history.key()));
		Instant signed = NOW.minusSeconds(60);

		assertGpgSays("GOODSIG", publicKeys, signed);
		assertEquals(List.of("", ""), reasons(publicKeys, signed));
	}

	/** Anybody can write there */
	@Test
	void aRevokerNamedInTheUnsignedPart_isNone() throws Exception
	{
		history = newKey();
		byte[] revocation = revocationBy(revoker, REVOKED, SHA_512).getEncoded();
		PGPSignature alone = newCopySignedAlone();
		Path publicKeys = fileOf(KeyPackets.publicKeyWith(history.key(),
			KeyPackets.joined(
				KeyPackets.sayingUnsigned(alone, subpacketNaming(revoker, NAMES_A_REVOKER)),
				revocation),
			KeyPackets.Place.BEHIND_THE_PRIMARY_KEY), publicKeyOf(revoker));
		Instant signed = NOW.minusSeconds(60);

		assertGpgSays("GOODSIG", publicKeys, signed);
		assertEquals(List.of("", ""), reasons(publicKeys, signed));
	}

	/** What the primary key says over itself, taken from a copy of the key */
	private PGPSignature newCopySignedAlone() throws Exception
	{
		return GpgShapedOpenPgpKey.anotherCopyOf(history.key()).certified(OWNER, MADE, null, false)
			.signedAlone(MADE, GpgShapedOpenPgpKey.SIGNS, null).key().getPrimaryKey()
			.getPGPPublicKey().getSignaturesOfType(PGPSignature.DIRECT_KEY).next();
	}

	@Test
	void aRevocationThatNamesItsMakerInTheUnsignedPart_counts() throws Exception
	{
		history = naming(revoker);
		history.with(history.revocationInTheOldShapeBy(revoker, REVOKED));
		byte[] key = publicKeyOf(history.key());
		Path publicKeys = fileOf(key, publicKeyOf(revoker));
		Instant signed = NOW.minusSeconds(60);

		assertGpgSays("REVKEYSIG", publicKeys, signed);
		assertEquals(List.of(IS_REVOKED, IS_REVOKED), reasons(publicKeys, signed));
		assertEquals(List.of(mayBeRevoked("the signer's primary key"),
			mayBeRevoked("the signer's primary key")), reasons(fileOf(key), signed));
	}

	/** On either side of the comparison */
	@Test
	void aRevocationByTheRevoker_isADifferenceBetweenTwoCopies() throws Exception
	{
		history = naming(revoker);
		byte[] before = publicKeyOf(history.key());
		history.with(revocationBy(revoker, REVOKED, SHA_512));
		byte[] after = KeyPackets.joined(publicKeyOf(history.key()), publicKeyOf(revoker));

		assertEquals(
			List.of(new KeyDifference(fingerprintOf(history.key().getPrimaryKey()), true,
				KeyDifferenceKind.REVOKED_ONLY_THERE, null, REVOKED)),
			PublicKeys.compare(before, after).differences());
	}

	/** The key of the revoker is one of the keys the home holds */
	@Test
	void aKeyOfAGnuPgHome_isRevokedByItsRevoker() throws Exception
	{
		revoked(naming(revoker), SHA_512);
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome
			.create(Files.createTempDirectory(directory, "home")))
		{
			take(home, fileOf(publicKeyOf(history.key()), publicKeyOf(revoker)));

			KeyRingState key = GnuPgHome.find(GnuPgHome.read(home.directory()),
				fingerprintOf(history.key().getPrimaryKey())).orElseThrow();

			assertEquals(List.of(REVOKED, REVOKED),
				key.keys().stream().map(KeyState::revoked).toList());
		}
	}

	/**
	 * Who works with the own key has it at hand and not that of the revoker, and nothing to give it
	 * with. gpg signs with such a key as well
	 */
	@Test
	void aKeyThatMayBeRevoked_canStillBeWorkedWith() throws Exception
	{
		revoked(GpgShapedOpenPgpKey.madeAt(MADE, NOW.plus(100, ChronoUnit.DAYS))
			.certified(OWNER, MADE, null, false).signedAlone(MADE, names(revoker, NAMES_A_REVOKER)),
			SHA_512);

		assertDoesNotThrow(
			() -> files().sign(subkeyOf(history.key()), directory.resolve("release.bin.sig")));
		assertDoesNotThrow(() -> files().addSubkey(directory.resolve("subkey.asc")));
		assertDoesNotThrow(() -> files().extendTheSubkey(directory.resolve("extended.asc")));
		assertDoesNotThrow(() -> files().revokeTheSubkey(directory.resolve("revoked.asc")));
	}

	/** The key it names is its own, and says that the revocation is a broken one */
	@Test
	void aKeyThatNamesItself_signsDespiteABrokenRevocation() throws Exception
	{
		history = newKey();
		history.signedAlone(MADE, names(history.key(), NAMES_A_REVOKER));
		byte[] broken = KeyPackets
			.manyBroken(revocationBy(history.key(), REVOKED, SHA_512).getEncoded(), 1);
		OpenPGPKey key = KeyPackets.keyWith(history.key(), broken,
			KeyPackets.Place.BEHIND_THE_PRIMARY_KEY);
		KeyOnDisk signing = new KeyOnDisk(directory, key);
		Path signature = directory.resolve("release.bin.sig");

		signing.sign(subkeyOf(key), signature);

		assertEquals(List.of("", ""), reasons(fileOf(publicKeyOf(key)), NOW.minusSeconds(60)));
	}

	/** gpg looks for it among the primary keys only and passes over the revocation */
	@Test
	void aRevokerWhoseKeyIsThereAsASubkey_isFound() throws Exception
	{
		revoked(naming(revoker), SHA_512);
		Path publicKeys = fileOf(publicKeyOf(history.key()), publicKeyOf(somebodyElse),
			KeyPackets.asSubkey(publicKeyOf(revoker)));

		assertEquals(List.of(IS_REVOKED, IS_REVOKED), reasons(publicKeys, NOW.minusSeconds(60)));
	}

	/** Every one of them could be that of every revoker */
	@Test
	void thousandsOfRevokersAndRevocations_areReadInTime() throws Exception
	{
		PGPSignatureSubpacketGenerator says = names(revoker, NAMES_A_REVOKER);
		for (int number = 0; number < MANY; number++)
		{
			byte[] fingerprint = revoker.getPrimaryKey().getPGPPublicKey().getFingerprint();
			fingerprint[0] ^= (byte)(number + 1);
			fingerprint[1] ^= (byte)(number >> 8);
			fingerprint[2] ^= 1;
			says.addCustomSubpacket(new RevocationKey(false, (byte)NAMES_A_REVOKER,
				revoker.getPrimaryKey().getAlgorithm(), fingerprint));
		}
		history = newKey().signedAlone(MADE, says);
		byte[] broken = KeyPackets.manyBroken(revocationBy(revoker, REVOKED, SHA_512).getEncoded(),
			MANY);
		Path publicKeys = fileOf(KeyPackets.publicKeyWith(history.key(), broken,
			KeyPackets.Place.BEHIND_THE_PRIMARY_KEY), publicKeyOf(revoker));
		String signature = signaturesOf(history.key(), NOW.minusSeconds(60)).getFirst();

		OpenPgpSignatureCheck check = assertTimeout(Duration.ofSeconds(10),
			() -> files().check(signature, publicKeys));

		assertEquals(false, check.valid());
	}

	/** Whoever writes a key of version 3 chooses its key ID; no signature here names one */
	@Test
	void thousandsOfKeysWithChosenKeyIds_areReadInTime() throws Exception
	{
		revoked(naming(revoker), SHA_512);
		ByteArrayOutputStream chosen = new ByteArrayOutputStream();
		for (long number = 1; number <= MANY_KEYS; number++)
		{
			chosen.writeBytes(KeyPackets.version3WithKeyId(number << Integer.SIZE | 1, MADE));
		}
		Path publicKeys = fileOf(publicKeyOf(history.key()), publicKeyOf(revoker),
			chosen.toByteArray());
		String signature = signaturesOf(history.key(), NOW.minusSeconds(60)).getFirst();

		OpenPgpSignatureCheck check = assertTimeout(Duration.ofSeconds(10),
			() -> files().check(signature, publicKeys));

		assertEquals(IS_REVOKED, check.reason());
	}
}
