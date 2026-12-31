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

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.UnrecoverableKeyException;
import java.util.List;
import java.util.Optional;

import org.bouncycastle.bcpg.KeyIdentifier;
import org.bouncycastle.bcpg.S2K;
import org.bouncycastle.bcpg.SecretKeyPacket;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.gpg.SExprParser;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPrivateKey;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPKey.OpenPGPSecretKey;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder;
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider;
import org.bouncycastle.openpgp.operator.jcajce.JcePBEProtectionRemoverFactory;

import io.github.astrapi69.mystic.crypt.gnupg.KeyFileExpression;
import io.github.astrapi69.mystic.crypt.provider.SecurityProviderSupport;

/**
 * Opens the secret part of one key as gpg's agent keeps it in a GnuPG home: one file in
 * {@code private-keys-v1.d}, protected with the key's passphrase. Bouncy Castle's
 * {@link SExprParser} reads both protections gpg writes, {@code openpgp-s2k3-ocb-aes} and the older
 * {@code openpgp-s2k3-sha1-aes-cbc}, and checks the checksum of the latter. It is given the file in
 * the canonical notation {@link KeyFileExpression} puts it in, since gpg writes a salt, a nonce or
 * a point whose bytes are printable as a quoted string, which the parser cannot read as bytes. A
 * key gpg has imported and not opened yet lies there as it was imported, which the parser does not
 * read; {@link ImportedKeyFile} does.
 * <p>
 * The opened key is put into a secret key ring of its certificate's primary key and itself, the
 * primary key as a stub when another key signs, so that the signer treats it as any other secret
 * key. Only the named key is opened; the other keys of the certificate are left out.
 */
final class GnuPgKeyFile
{

	static
	{
		SecurityProviderSupport.ensureBouncyCastle();
	}

	private GnuPgKeyFile()
	{
	}

	/**
	 * Opens the key file with the passphrase
	 *
	 * @param certificate
	 *            the certificate that holds the key
	 * @param signingKey
	 *            the key whose secret part the file holds
	 * @param keyFile
	 *            the file, as {@code GnuPgHome.secretKeyFileOf} found it
	 * @param passphrase
	 *            the passphrase gpg protects the key with; ignored when the file is not protected
	 * @param fingerprint
	 *            the key's fingerprint, for the message of a refusal
	 * @param implementation
	 *            the OpenPGP implementation that signs
	 * @return the secret key, open
	 * @throws IOException
	 *             if the file cannot be read, holds no key as gpg writes one, or one that was
	 *             imported under a protection not read here; the message names it
	 * @throws UnrecoverableKeyException
	 *             if the passphrase does not open it
	 */
	static OpenPGPSecretKey opened(final PGPPublicKeyRing certificate,
		final PGPPublicKey signingKey, final Path keyFile, final char[] passphrase,
		final String fingerprint, final OpenPGPImplementation implementation)
		throws IOException, UnrecoverableKeyException
	{
		PGPSecretKey opened = decrypted(KeyFileExpression.canonicalOf(Files.readAllBytes(keyFile)),
			signingKey, passphrase, fingerprint);
		List<PGPSecretKey> ring = signingKey.isMasterKey()
			? List.of(opened)
			: List.of(stubOf(certificate.getPublicKey()), opened);
		return new OpenPGPKey(new PGPSecretKeyRing(ring), implementation)
			.getSecretKey(new KeyIdentifier(signingKey.getFingerprint()));
	}

	/**
	 * The secret key the file holds, decrypted, and joined to the key of the certificate. Whatever
	 * fails here fails on the protection: the file was already read and matched by its public part
	 * when it was found, so a failure now is the passphrase, or a protection this reader cannot
	 * open, and the cause says which.
	 * <p>
	 * The parser is not given the certificate's key to compare the file with, since it refuses
	 * every Ed25519 key gpg writes that way: the certificate names the curve by its OpenPGP
	 * identifier 1.3.6.1.4.1.11591.15.1, the parser derives the key from the file with RFC 8410's
	 * 1.3.101.112 and compares the two identifiers, not only the points (Bouncy Castle 1.87,
	 * {@code SExprParser.assertEccPublicKeyMath}, reported as bcgit/bc-java#2627; once a release
	 * fixes it, the key can be handed to the parser again). The match by the public part is the one
	 * the lookup already made; the secret part is then taken out of what the parser derived and put
	 * under the certificate's own key packet. That the secret part belongs to the certificate is
	 * checked on what it signs: the signer verifies each signature with the certificate's key
	 * before it writes it.
	 */
	private static PGPSecretKey decrypted(final byte[] canonicalKey, final PGPPublicKey publicKey,
		final char[] passphrase, final String fingerprint)
		throws IOException, UnrecoverableKeyException
	{
		Optional<PGPSecretKey> imported = ImportedKeyFile.secretKeyOf(canonicalKey, publicKey);
		try
		{
			PGPPrivateKey privateKey = imported.isPresent()
				? openedAsImported(imported.get(), passphrase)
				: openedAsGpgProtectsIt(canonicalKey, passphrase);
			byte[] secretPart = privateKey.getPrivateKeyDataPacket().getEncoded();
			return new PGPSecretKey(new SecretKeyPacket(publicKey.getPublicKeyPacket(),
				SymmetricKeyAlgorithmTags.NULL, null, null, secretPart), publicKey);
		}
		catch (PGPException | IOException | RuntimeException refused)
		{
			UnrecoverableKeyException unopened = new UnrecoverableKeyException(
				"the passphrase does not open the secret key of " + fingerprint);
			unopened.initCause(refused);
			throw unopened;
		}
	}

	/** Opens a key gpg keeps as it was imported, as every secret key packet is opened */
	private static PGPPrivateKey openedAsImported(final PGPSecretKey imported,
		final char[] passphrase) throws PGPException
	{
		return imported.extractPrivateKey(
			new BcPBESecretKeyDecryptorBuilder(new BcPGPDigestCalculatorProvider())
				.build(passphrase));
	}

	/** Opens a key under a protection of gpg's own */
	private static PGPPrivateKey openedAsGpgProtectsIt(final byte[] canonicalKey,
		final char[] passphrase) throws PGPException, IOException
	{
		BcPGPDigestCalculatorProvider digests = new BcPGPDigestCalculatorProvider();
		return new SExprParser(digests)
			.parseSecretKey(new ByteArrayInputStream(canonicalKey),
				new JcePBEProtectionRemoverFactory(passphrase, digests).setProvider(
					BouncyCastleProvider.PROVIDER_NAME),
				new BcKeyFingerprintCalculator())
			.extractPrivateKey(null);
	}

	/**
	 * A secret key without its secret part, as gpg writes it for a primary key taken offline (GNU
	 * extension 1001 of the S2K specifier). The usage octet is the one Bouncy Castle names for
	 * version 4 keys; a stub holds nothing it could protect
	 */
	static PGPSecretKey stubOf(final PGPPublicKey publicKey)
	{
		return new PGPSecretKey(new SecretKeyPacket(publicKey.getPublicKeyPacket(),
			SymmetricKeyAlgorithmTags.NULL, SecretKeyPacket.USAGE_SHA1,
			S2K.gnuDummyS2K(S2K.GNUDummyParams.noPrivateKey()), null, new byte[0]), publicKey);
	}
}
