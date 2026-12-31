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
package io.github.astrapi69.mystic.crypt.openpgp.signing;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.security.UnrecoverableKeyException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.UUID;

import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.SignatureSubpacketTags;
import org.bouncycastle.bcpg.sig.RevocationReason;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPObjectFactory;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureList;
import org.bouncycastle.openpgp.api.OpenPGPApi;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.astrapi69.mystic.crypt.gnupg.ThrowawayGnuPgHome;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * The revocation certificate of a primary key: what it says, that gpg takes it for one, and that it
 * does nothing before somebody means it
 */
class OpenPgpRevocationCertificatesTest
{

	private static final OpenPGPApi API = new BcOpenPGPApi();

	private static final String OWNER = "Release Signer <release@example.org>";

	private static final Instant NOW = Instant.now().truncatedTo(ChronoUnit.SECONDS);

	private static final Instant MADE = NOW.minus(30, ChronoUnit.DAYS);

	/** Handed on only as a copy: Bouncy Castle 1.87 zero-fills the array a key is built with */
	private static final char[] PASSPHRASE = ("throwaway-" + UUID.randomUUID()).toCharArray();

	private static OpenPGPKey protectedKey;

	@TempDir
	Path directory;

	@BeforeAll
	static void makeTheKey() throws Exception
	{
		protectedKey = API.generateKey(PublicKeyPacket.VERSION_4, Date.from(MADE))
			.withPrimaryKey(generator -> generator.generateLegacyEd25519KeyPair())
			.addSigningSubkey(generator -> generator.generateLegacyEd25519KeyPair())
			.addUserId(OWNER).build(PASSPHRASE.clone());
	}

	private Path secretKeyFile(final OpenPGPKey key) throws IOException
	{
		return Files.writeString(directory.resolve("primary-secret.asc"),
			key.toAsciiArmoredString(), StandardCharsets.US_ASCII);
	}

	private Path certificateFile()
	{
		return directory.resolve("release-key-revoke.asc");
	}

	private Instant make(final OpenPGPKey key, final String fingerprint, final char[] passphrase)
		throws Exception
	{
		return OpenPgpRevocationCertificates.make(secretKeyFile(key), fingerprint,
			certificateFile(), passphrase, Clock.fixed(NOW.plusMillis(700), ZoneOffset.UTC),
			new BcOpenPGPImplementation());
	}

	private String written() throws IOException
	{
		return Files.readString(certificateFile(), StandardCharsets.US_ASCII);
	}

	private static String withoutTheColon(final String certificate)
	{
		return certificate.replace("\n:-----BEGIN", "\n-----BEGIN");
	}

	@Test
	@DisplayName("the certificate revokes the primary key, names no reason and says when it was made")
	void make_signsAKeyRevocation_withoutAReason() throws Exception
	{
		String fingerprint = ThrowawayOpenPgpKeys.fingerprintOf(protectedKey);

		assertEquals(NOW, make(protectedKey, fingerprint, PASSPHRASE.clone()));

		String block = written().substring(written().indexOf("\n:-----BEGIN") + 2);
		PGPSignature revocation = ((PGPSignatureList)new PGPObjectFactory(
			ThrowawayOpenPgpKeys.withoutArmor(block), new BcKeyFingerprintCalculator())
				.nextObject()).get(0);
		assertEquals(PGPSignature.KEY_REVOCATION, revocation.getSignatureType());
		assertEquals(Date.from(NOW), revocation.getCreationTime());
		RevocationReason reason = (RevocationReason)revocation.getHashedSubPackets()
			.getSubpacket(SignatureSubpacketTags.REVOCATION_REASON);
		assertEquals(RevocationReasonTags.NO_REASON, reason.getRevocationReason());
		assertEquals("", reason.getRevocationDescription());
		assertArrayEquals(protectedKey.getFingerprint(),
			revocation.getHashedSubPackets().getIssuerFingerprint().getFingerprint());
	}

	@Test
	@DisplayName("the file says which key it ends, what it is for and why a colon stands in it")
	void make_writesTheExplanationAboveTheBlock() throws Exception
	{
		String fingerprint = ThrowawayOpenPgpKeys.fingerprintOf(protectedKey);

		make(protectedKey, fingerprint, PASSPHRASE.clone());

		List<String> lines = written().lines().toList();
		assertEquals("This is a revocation certificate for the OpenPGP key", lines.get(0));
		assertEquals("      " + String.join(" ", fingerprint.split("(?<=\\G.{4})")), lines.get(2));
		int block = lines.indexOf(":-----BEGIN PGP PUBLIC KEY BLOCK-----");
		assertTrue(block > 3, written());
		assertEquals("Comment: This is a revocation certificate", lines.get(block + 1));
		assertEquals("-----END PGP PUBLIC KEY BLOCK-----", lines.getLast());
		assertFalse(written().contains("PGP SIGNATURE"), written());
	}

	@Test
	@DisplayName("gpg does not take the file with its colon, and revokes the key without it")
	void gpg_revokesTheKey_onlyOnceTheColonIsGone() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate(OWNER, "ed25519", "sign,cert", "0");
			Path secretKeys = Files.write(directory.resolve("secret.asc"),
				home.exportArmoredSecretKeys(primary));

			OpenPgpRevocationCertificates.make(secretKeys, primary, certificateFile(),
				home.passphrase());

			byte[] asWritten = Files.readAllBytes(certificateFile());
			assertThrows(IOException.class, () -> home.importKeys(asWritten));
			assertFalse(home.isRevoked(primary));
			home.importKeys(withoutTheColon(written()).getBytes(StandardCharsets.US_ASCII));
			assertTrue(home.isRevoked(primary));
		}
	}

	@Test
	@DisplayName("a file that is there stays as it was")
	void make_neverOverwritesAFile() throws Exception
	{
		Files.writeString(certificateFile(), "a certificate that is there already");

		assertThrows(FileAlreadyExistsException.class, () -> make(protectedKey,
			ThrowawayOpenPgpKeys.fingerprintOf(protectedKey), PASSPHRASE.clone()));

		assertEquals("a certificate that is there already", written());
	}

	@Test
	@DisplayName("the copy of the passphrase is overwritten, the caller's own is not")
	void make_overwritesItsCopyOfThePassphrase_andNotTheCallersOwn() throws Exception
	{
		char[] given = PASSPHRASE.clone();
		List<Object> overwritten = new ArrayList<>();

		try (SecretCopies.Watch _ = SecretCopies.watch(overwritten::add))
		{
			make(protectedKey, ThrowawayOpenPgpKeys.fingerprintOf(protectedKey), given);
		}

		assertArrayEquals(PASSPHRASE, given);
		assertEquals(1, overwritten.size());
		assertArrayEquals(new char[PASSPHRASE.length], (char[])overwritten.getFirst());
	}

	@Test
	@DisplayName("a wrong passphrase, a subkey, a stub, a foreign secret part and an unknown key are refused")
	void make_refusesWhatCannotRevokeTheKey() throws Exception
	{
		String primary = ThrowawayOpenPgpKeys.fingerprintOf(protectedKey);
		String subkey = OpenPgpSecretKeys.fingerprintOf(protectedKey.getKeys().getLast());
		String unknown = "0123456789ABCDEF0123456789ABCDEF01234567";

		assertRefused(UnrecoverableKeyException.class,
			"the passphrase does not open the secret key of " + primary, protectedKey, primary,
			("wrong-" + UUID.randomUUID()).toCharArray());
		assertRefused(InvalidKeyException.class,
			"the key " + subkey
				+ " is a subkey: a revocation certificate is made for a primary key",
			protectedKey, subkey, PASSPHRASE.clone());
		assertRefused(InvalidKeyException.class, "holds no key with the fingerprint " + unknown,
			protectedKey, unknown, PASSPHRASE.clone());
		assertRefused(InvalidKeyException.class, "holds only a stub of the key " + primary,
			OpenPgpSubkeyRevocationsTest.withAStubOfThePrimaryKey(protectedKey), primary,
			PASSPHRASE.clone());
		OpenPGPKey foreign = OpenPgpSubkeyRevocationsTest.withTheSecretPartOf(
			OpenPgpSubkeyRevocationsTest.unprotected(), OpenPgpSubkeyRevocationsTest.unprotected());
		assertRefused(InvalidKeyException.class,
			"does not belong to its public key: the revocation it signed does not verify", foreign,
			ThrowawayOpenPgpKeys.fingerprintOf(foreign), new char[0]);
	}

	@Test
	@DisplayName("a refusal of the implementation is passed on with its own words")
	void make_passesOnTheImplementationsRefusalToSign_andWritesNothing() throws Exception
	{
		PGPException noSigner = new PGPException("this implementation signs nothing");
		String primary = ThrowawayOpenPgpKeys.fingerprintOf(protectedKey);
		Path secretKeys = secretKeyFile(protectedKey);

		InvalidKeyException refused = assertThrows(InvalidKeyException.class,
			() -> OpenPgpRevocationCertificates.make(secretKeys, primary, certificateFile(),
				PASSPHRASE.clone(), Clock.systemUTC(),
				OpenPgpSubkeyRevocationsTest.signingNothing(noSigner)));

		assertEquals("the primary key " + primary
			+ " cannot revoke itself: this implementation signs nothing", refused.getMessage());
		assertSame(noSigner, refused.getCause());
		assertFalse(Files.exists(certificateFile()));
	}

	private void assertRefused(final Class<? extends Exception> expected, final String reason,
		final OpenPGPKey key, final String fingerprint, final char[] passphrase)
	{
		Exception refusal = assertThrows(expected, () -> make(key, fingerprint, passphrase));
		assertTrue(refusal.getMessage().contains(reason), refusal.getMessage());
		assertFalse(Files.exists(certificateFile()));
	}
}
