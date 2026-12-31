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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.util.Optional;

import org.bouncycastle.bcpg.MPInteger;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.RSAPublicBCPGKey;
import org.bouncycastle.bcpg.S2K;
import org.bouncycastle.bcpg.SecretKeyPacket;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.gpg.SExpression;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPUtil;

/**
 * Reads a key file of a GnuPG home that keeps a secret key as it was imported. {@code gpg --batch
 * --import} does not ask for the passphrase, so gpg's agent cannot protect the key its own way: it
 * keeps the fields of the OpenPGP secret key packet the key came in, one by one, under the
 * protection {@code openpgp-native}, and protects the key its own way once it has opened it for the
 * first time ({@code agent/keyformat.txt} and {@code agent/cvt-openpgp.c} of GnuPG 2.4.8). Bouncy
 * Castle 1.87 does not read that protection ({@code org.bouncycastle.gpg.SExprParser}).
 * <p>
 * The fields are put together into the packet they were taken from, and Bouncy Castle opens it as
 * it opens every secret key packet. Nothing is opened here.
 */
final class ImportedKeyFile
{

	/** The protection of a key gpg keeps as it was imported */
	private static final String AS_IMPORTED = "openpgp-native";

	/** How deep the lists of a key file may lie in each other; gpg writes five */
	private static final int DEEPEST_LIST = 16;

	/** The marker of a value of the secret key that is encrypted */
	private static final String ENCRYPTED = "e";

	/** The secret values of an RSA key: d, p, q and u. Every other signing key has one */
	private static final int RSA_SECRET_VALUES = 4;

	private ImportedKeyFile()
	{
	}

	/**
	 * The secret key the file keeps as it was imported, still protected as it was then
	 *
	 * @param canonicalKey
	 *            the key of the file in canonical notation
	 * @param publicKey
	 *            the key of the certificate the file was found for
	 * @return the secret key, or empty when gpg keeps the key its own way
	 * @throws IOException
	 *             if the key is protected in a way gpg does not write
	 */
	static Optional<PGPSecretKey> secretKeyOf(final byte[] canonicalKey,
		final PGPPublicKey publicKey) throws IOException
	{
		SExpression protection = SExpression.parse(canonicalKey, DEEPEST_LIST).getExpression(1)
			.getExpressionWithLabel("protected");
		if (protection == null || !AS_IMPORTED.equals(protection.getString(1)))
		{
			return Optional.empty();
		}
		return Optional.of(new PGPSecretKey(
			packetOf(protection.getExpressionWithLabelOrFail("openpgp-private-key"),
				publicKey.getPublicKeyPacket()),
			publicKey));
	}

	private static SecretKeyPacket packetOf(final SExpression imported,
		final PublicKeyPacket publicKey) throws IOException
	{
		SExpression values = imported.getExpressionWithLabelOrFail("skey");
		SExpression protection = imported.getExpressionWithLabelOrFail("protection");
		String checksum = protection.getString(1);
		return switch (checksum)
		{
			case "none" -> new SecretKeyPacket(publicKey, SymmetricKeyAlgorithmTags.NULL, null,
				null, secretValuesOf(values, publicKey));
			case "sha1" -> protectedPacketOf(values, protection, publicKey);
			case "sum" -> throw new IOException(
				"the imported key is protected with the old checksum of two octets, which does not show"
					+ " that a key was changed; sign once with gpg, which then protects it its own way");
			default -> throw new IOException("unknown checksum of an imported key: " + checksum);
		};
	}

	/** The packet of a protected key, whose secret values and their checksum are one value */
	private static SecretKeyPacket protectedPacketOf(final SExpression values,
		final SExpression protection, final PublicKeyPacket publicKey) throws IOException
	{
		int last = values.getValues().size() - 1;
		if (!ENCRYPTED.equals(values.getString(last - 1)))
		{
			throw new IOException("the secret part of the imported key is not encrypted");
		}
		return new SecretKeyPacket(publicKey, cipherOf(protection.getString(2)),
			SecretKeyPacket.USAGE_SHA1, passphraseHashingOf(protection), protection.getBytes(3),
			values.getBytes(last));
	}

	/** The cipher gpg names so ({@code openpgp_cipher_algo_name}) */
	private static int cipherOf(final String name) throws IOException
	{
		return switch (name)
		{
			case "IDEA" -> SymmetricKeyAlgorithmTags.IDEA;
			case "3DES" -> SymmetricKeyAlgorithmTags.TRIPLE_DES;
			case "CAST5" -> SymmetricKeyAlgorithmTags.CAST5;
			case "BLOWFISH" -> SymmetricKeyAlgorithmTags.BLOWFISH;
			case "AES" -> SymmetricKeyAlgorithmTags.AES_128;
			case "AES192" -> SymmetricKeyAlgorithmTags.AES_192;
			case "AES256" -> SymmetricKeyAlgorithmTags.AES_256;
			case "TWOFISH" -> SymmetricKeyAlgorithmTags.TWOFISH;
			case "CAMELLIA128" -> SymmetricKeyAlgorithmTags.CAMELLIA_128;
			case "CAMELLIA192" -> SymmetricKeyAlgorithmTags.CAMELLIA_192;
			case "CAMELLIA256" -> SymmetricKeyAlgorithmTags.CAMELLIA_256;
			default -> throw new IOException("unknown cipher of an imported key: " + name);
		};
	}

	/** How the key of the cipher is made of the passphrase: the hash, its salt and its count */
	private static S2K passphraseHashingOf(final SExpression protection) throws IOException
	{
		int mode = protection.getInt(4);
		if (mode != S2K.SALTED_AND_ITERATED)
		{
			throw new IOException(
				"the passphrase of the imported key is hashed in a way not read here: mode "
					+ mode);
		}
		return S2K.saltedAndIteratedS2K(PGPUtil.getDigestIDForName(protection.getString(5)),
			protection.getBytes(6), protection.getInt(7));
	}

	/**
	 * The secret values of a key that is not protected, which follow the public ones, each behind
	 * its marker
	 */
	private static byte[] secretValuesOf(final SExpression values, final PublicKeyPacket publicKey)
		throws IOException
	{
		int secretValues = publicKey.getKey() instanceof RSAPublicBCPGKey ? RSA_SECRET_VALUES : 1;
		int end = values.getValues().size();
		ByteArrayOutputStream written = new ByteArrayOutputStream();
		for (int left = secretValues; left > 0; left--)
		{
			written.writeBytes(
				new MPInteger(new BigInteger(1, values.getBytes(end - 2 * left + 1))).getEncoded());
		}
		return written.toByteArray();
	}
}
