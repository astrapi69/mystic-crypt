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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPKey;

import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatureCheck;
import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatures;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSigner;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSigningSubkeys;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyExpiries;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyRevocations;
import io.github.astrapi69.mystic.crypt.openpgp.signing.SigningSubkeyAlgorithm;
import io.github.astrapi69.mystic.crypt.openpgp.signing.SubkeyRevocationReason;

/**
 * A throwaway key in files of its own, a release to sign with it, and what its owner and the reader
 * of a signature do with them
 *
 * @param directory
 *            where the files go
 * @param key
 *            the key, not protected with a passphrase, with a subkey that signs
 */
record KeyOnDisk(Path directory, OpenPGPKey key) {

	/** What is signed */
	static final byte[] RELEASE = "the bytes of a release\n".getBytes(StandardCharsets.UTF_8);

	private static final HexFormat UPPER_CASE_HEX = HexFormat.of().withUpperCase();

	/** One signature by the primary key and one by the subkey, made at the given time */
	static List<String> signaturesOf(final OpenPGPKey key, final Instant made)
		throws PGPException, IOException
	{
		return List.of(ThrowawayOpenPgpKeys.signWithPrimaryKey(key, RELEASE, made),
			ThrowawayOpenPgpKeys.sign(key, RELEASE, made));
	}

	static String fingerprintOf(final OpenPGPComponentKey key)
	{
		return UPPER_CASE_HEX.formatHex(key.getPGPPublicKey().getFingerprint());
	}

	/** The subkey, the first one when there are several */
	static OpenPGPComponentKey subkeyOf(final OpenPGPKey key)
	{
		return key.getSubkeys().values().iterator().next();
	}

	Path release() throws IOException
	{
		return Files.write(directory.resolve("release.bin"), RELEASE);
	}

	Path signatureFile(final String signature) throws IOException
	{
		return Files.writeString(directory.resolve("release.bin.asc"), signature);
	}

	Path publicKeyFile() throws IOException
	{
		return Files.writeString(directory.resolve("public.asc"),
			ThrowawayOpenPgpKeys.publicKeyOf(key));
	}

	Path secretKeyFile() throws IOException
	{
		return Files.writeString(directory.resolve("secret.asc"), key.toAsciiArmoredString());
	}

	/** Checks a signature with the public key as it is */
	OpenPgpSignatureCheck check(final String signature) throws IOException
	{
		return check(signature, publicKeyFile());
	}

	/** Checks a signature with the public keys of a file somebody else may have changed */
	OpenPgpSignatureCheck check(final String signature, final Path publicKeys) throws IOException
	{
		return OpenPgpSignatures.verifyDetached(release(), signatureFile(signature), publicKeys);
	}

	/** Signs the release with the primary key or the subkey */
	void sign(final OpenPGPComponentKey signer, final Path signature)
		throws IOException, GeneralSecurityException
	{
		OpenPgpSigner.signDetached(release(), signature, secretKeyFile(), fingerprintOf(signer),
			new char[0]);
	}

	/** Makes one more subkey that signs */
	void addSubkey(final Path written) throws IOException, GeneralSecurityException
	{
		OpenPgpSigningSubkeys.make(secretKeyFile(), fingerprintOf(key.getPrimaryKey()), written,
			SigningSubkeyAlgorithm.ED25519, Instant.now().plus(50, ChronoUnit.DAYS),
			("throwaway-" + UUID.randomUUID()).toCharArray());
	}

	/** Has the subkey expire in two hundred days */
	void extendTheSubkey(final Path written) throws IOException, GeneralSecurityException
	{
		OpenPgpSubkeyExpiries.extend(secretKeyFile(), publicKeyFile(), fingerprintOf(subkeyOf(key)),
			Instant.now().plus(200, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS), written,
			new char[0]);
	}

	/** Revokes the subkey, which another one has replaced */
	void revokeTheSubkey(final Path written) throws IOException, GeneralSecurityException
	{
		OpenPgpSubkeyRevocations.revoke(secretKeyFile(), publicKeyFile(),
			fingerprintOf(subkeyOf(key)), SubkeyRevocationReason.SUPERSEDED, written, new char[0]);
	}
}
