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
package io.github.astrapi69.mystic.crypt.openpgp;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;

import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.ElGamalPublicBCPGKey;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.Packet;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.PublicSubkeyPacket;
import org.bouncycastle.bcpg.RSAPublicBCPGKey;
import org.bouncycastle.bcpg.SignaturePacket;
import org.bouncycastle.bcpg.SignatureSubpacket;
import org.bouncycastle.bcpg.UserIDPacket;
import org.bouncycastle.bcpg.sig.IssuerKeyID;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder;

/**
 * The packets of a key as somebody else can change them: a public key is no secret, and nothing
 * protects the order of its packets, the unsigned part of a signature or the place where one more
 * is added
 */
public final class KeyPackets
{

	private static final long ANOTHER_KEY_ID = 0x1122334455667788L;

	private static final int NO_HASH_ALGORITHM = 99;

	/** Where a packet that is added stands in a key */
	public enum Place
	{
		/** Behind the primary key and before its user IDs, where its own signatures stand */
		BEHIND_THE_PRIMARY_KEY,

		/** Behind the user IDs and before the subkeys */
		BEHIND_THE_USER_IDS,

		/** Behind everything else: what {@code gpg --dearmor} writes is just appended there */
		AT_THE_END
	}

	private KeyPackets()
	{
	}

	/**
	 * The public key with one more packet, or several
	 *
	 * @param key
	 *            the key
	 * @param added
	 *            the encoded packets
	 * @param place
	 *            where they go
	 * @return the public key as a file holds it, without armor
	 */
	public static byte[] publicKeyWith(final OpenPGPKey key, final byte[] added, final Place place)
		throws IOException
	{
		byte[] ring = key.getPGPPublicKeyRing().getEncoded();
		PGPPublicKey primaryKey = key.getPrimaryKey().getPGPPublicKey();
		int before = switch (place)
		{
			case BEHIND_THE_PRIMARY_KEY -> primaryKey.getPublicKeyPacket().getEncoded().length;
			case BEHIND_THE_USER_IDS -> primaryKey.getEncoded().length;
			case AT_THE_END -> ring.length;
		};
		ByteArrayOutputStream file = new ByteArrayOutputStream();
		file.write(ring, 0, before);
		file.writeBytes(added);
		file.write(ring, before, ring.length - before);
		return file.toByteArray();
	}

	/**
	 * The key with one more packet in its public and in its secret half
	 *
	 * @param key
	 *            the key with its secret parts
	 * @param added
	 *            the encoded packets
	 * @param place
	 *            where they go
	 * @return the key as Bouncy Castle reads it back
	 */
	public static OpenPGPKey keyWith(final OpenPGPKey key, final byte[] added, final Place place)
		throws IOException
	{
		PGPPublicKeyRing certificate = new PGPPublicKeyRing(publicKeyWith(key, added, place),
			new BcKeyFingerprintCalculator());
		return new OpenPGPKey(
			PGPSecretKeyRing.replacePublicKeys(key.getPGPSecretKeyRing(), certificate));
	}

	/**
	 * A signature whose unsigned part names another key as its maker. It is as good as before,
	 * since nothing that was signed has changed
	 *
	 * @param signature
	 *            the signature
	 * @return its encoded packet
	 */
	public static byte[] namingAnotherMaker(final PGPSignature signature) throws IOException
	{
		return sayingUnsigned(signature, ANOTHER_KEY_ID, new IssuerKeyID(false, ANOTHER_KEY_ID));
	}

	/**
	 * A signature with another unsigned part. It is as good as before, since nothing that was
	 * signed has changed
	 *
	 * @param signature
	 *            the signature
	 * @param unsigned
	 *            what its unsigned part says besides the key ID of its maker
	 * @return its encoded packet
	 */
	public static byte[] sayingUnsigned(final PGPSignature signature,
		final SignatureSubpacket unsigned) throws IOException
	{
		long maker = signature.getKeyID();
		return sayingUnsigned(signature, maker, new IssuerKeyID(false, maker), unsigned);
	}

	private static byte[] sayingUnsigned(final PGPSignature signature, final long maker,
		final SignatureSubpacket... unsigned) throws IOException
	{
		SignaturePacket packet = packetOf(signature);
		return new SignaturePacket(packet.getVersion(), packet.getSignatureType(), maker,
			packet.getKeyAlgorithm(), packet.getHashAlgorithm(), packet.getHashedSubPackets(),
			unsigned, packet.getFingerPrint(), packet.getSignature()).getEncoded();
	}

	/**
	 * A revocation that says the key made it, made by an RSA key instead: anybody can make one for
	 * the key of somebody else
	 *
	 * @param key
	 *            the key it names, not an RSA key
	 * @param revoked
	 *            which of its keys it says it revokes
	 * @param at
	 *            when it says it was made
	 * @return its encoded packet
	 */
	public static byte[] forgedRevocation(final OpenPGPKey key, final PGPPublicKey revoked,
		final Instant at) throws PGPException, IOException
	{
		OpenPGPKey forger = ThrowawayOpenPgpKeys.rsaWithoutSubkey("Forger <forger@example.org>",
			at);
		PGPPublicKey named = key.getPrimaryKey().getPGPPublicKey();
		PGPSignatureSubpacketGenerator says = new PGPSignatureSubpacketGenerator();
		says.setSignatureCreationTime(false, Date.from(at));
		says.setIssuerFingerprint(false, named);
		says.setRevocationReason(false, RevocationReasonTags.KEY_COMPROMISED, "");
		PGPSignatureSubpacketGenerator unsigned = new PGPSignatureSubpacketGenerator();
		unsigned.setIssuerKeyID(false, named.getKeyID());
		PGPPublicKey forging = forger.getPrimaryKey().getPGPPublicKey();
		PGPSignatureGenerator generator = new PGPSignatureGenerator(
			new BcPGPContentSignerBuilder(forging.getAlgorithm(), HashAlgorithmTags.SHA512),
			forging);
		generator.init(
			revoked.isMasterKey() ? PGPSignature.KEY_REVOCATION : PGPSignature.SUBKEY_REVOCATION,
			forger.getPrimarySecretKey().unlock().getKeyPair().getPrivateKey());
		generator.setHashedSubpackets(says.generate());
		generator.setUnhashedSubpackets(unsigned.generate());
		return (revoked.isMasterKey()
			? generator.generateCertification(named)
			: generator.generateCertification(named, revoked)).getEncoded();
	}

	/** The parts one after the other, as a file of several keys holds them */
	public static byte[] joined(final byte[]... parts)
	{
		ByteArrayOutputStream whole = new ByteArrayOutputStream();
		Arrays.stream(parts).forEach(whole::writeBytes);
		return whole.toByteArray();
	}

	/**
	 * The first signature among the packets of a key, byte for byte as it stands there. Read and
	 * written anew by Bouncy Castle, a number that begins with a zero byte loses that byte
	 *
	 * @param packets
	 *            the packets, without armor
	 * @return the encoded packet
	 */
	public static byte[] firstSignatureIn(final byte[] packets) throws IOException
	{
		ByteArrayInputStream rest = new ByteArrayInputStream(packets);
		BCPGInputStream reader = new BCPGInputStream(rest);
		int begins = 0;
		for (Packet packet = reader.readPacket(); packet != null; packet = reader.readPacket())
		{
			int ends = packets.length - rest.available();
			if (packet instanceof SignaturePacket)
			{
				return Arrays.copyOfRange(packets, begins, ends);
			}
			begins = ends;
		}
		throw new IOException("no signature among " + packets.length + " bytes of packets");
	}

	/**
	 * Copies of a signature none of which verifies, and no two of which are equal
	 *
	 * @param signature
	 *            the encoded packet
	 * @param count
	 *            how many, at most 4095
	 * @return the encoded packets
	 */
	public static byte[] manyBroken(final byte[] signature, final int count)
	{
		ByteArrayOutputStream broken = new ByteArrayOutputStream();
		for (int number = 1; number <= count; number++)
		{
			byte[] one = signature.clone();
			one[one.length - 1] ^= (byte)number;
			one[one.length - 2] ^= (byte)(number >> 8);
			one[one.length - 3] ^= 0x10;
			broken.writeBytes(one);
		}
		return broken.toByteArray();
	}

	/**
	 * The signature with other two bytes of its digest. They only tell a wrong key early and are
	 * not signed, so it verifies all the same
	 *
	 * @param signature
	 *            the signature
	 * @return the signature with both bytes changed
	 */
	public static PGPSignature withOtherBytesOfTheDigest(final PGPSignature signature)
		throws PGPException, IOException
	{
		SignaturePacket packet = packetOf(signature);
		byte[] begins = packet.getFingerPrint();
		byte[] others = { (byte)~begins[0], (byte)~begins[1] };
		byte[] changed = new SignaturePacket(packet.getVersion(), packet.getSignatureType(),
			packet.getKeyID(), packet.getKeyAlgorithm(), packet.getHashAlgorithm(),
			packet.getHashedSubPackets(), packet.getUnhashedSubPackets(), others,
			packet.getSignature()).getEncoded();
		return new PGPSignature(new BCPGInputStream(new ByteArrayInputStream(changed)));
	}

	/**
	 * The signature with a digest algorithm nobody has assigned a number to
	 *
	 * @param signature
	 *            the signature
	 * @return one that nobody can check
	 */
	public static PGPSignature withAnUnknownDigest(final PGPSignature signature)
		throws PGPException, IOException
	{
		SignaturePacket packet = packetOf(signature);
		byte[] unknown = new SignaturePacket(packet.getVersion(), packet.getSignatureType(),
			packet.getKeyID(), packet.getKeyAlgorithm(), NO_HASH_ALGORITHM,
			packet.getHashedSubPackets(), packet.getUnhashedSubPackets(), packet.getFingerPrint(),
			packet.getSignature()).getEncoded();
		return new PGPSignature(new BCPGInputStream(new ByteArrayInputStream(unknown)));
	}

	/** An ElGamal key as a primary key, with a user ID, as somebody can put into any file */
	public static byte[] primaryKeyOnlyForEncrypting(final Instant made) throws IOException
	{
		return withAUserId(new PublicKeyPacket(PublicKeyPacket.VERSION_4,
			PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT, Date.from(made),
			new ElGamalPublicBCPGKey(randomNumber(128), BigInteger.TWO, randomNumber(127))));
	}

	/** The primary key at the beginning of the given packets, as a subkey */
	public static byte[] asSubkey(final byte[] primaryKey) throws IOException
	{
		PublicKeyPacket packet = (PublicKeyPacket)new BCPGInputStream(
			new ByteArrayInputStream(primaryKey)).readPacket();
		return new PublicSubkeyPacket(packet.getVersion(), packet.getAlgorithm(), packet.getTime(),
			packet.getKey()).getEncoded();
	}

	/** A key of version 3 with a key ID of somebody else's choice */
	public static byte[] version3WithKeyId(final long keyId, final Instant made) throws IOException
	{
		byte[] modulus = randomNumber(128).toByteArray();
		System.arraycopy(ByteBuffer.allocate(Long.BYTES).putLong(keyId).array(), 0, modulus,
			modulus.length - Long.BYTES, Long.BYTES);
		return version3(new BigInteger(modulus), BigInteger.valueOf(65537), made);
	}

	/** Two keys of version 3 that differ in where the modulus ends, which the fingerprint omits */
	public static byte[] twoOfVersion3WithOneFingerprint(final Instant made) throws IOException
	{
		byte[] digits = randomNumber(130).setBit(15).toByteArray();
		byte[] numbers = Arrays.copyOfRange(digits, digits.length - 130, digits.length);
		return joined(version3(numbers, 128, made), version3(numbers, 129, made));
	}

	private static byte[] version3(final byte[] numbers, final int modulusEnds, final Instant made)
		throws IOException
	{
		return version3(new BigInteger(1, numbers, 0, modulusEnds),
			new BigInteger(1, numbers, modulusEnds, numbers.length - modulusEnds), made);
	}

	private static byte[] version3(final BigInteger modulus, final BigInteger exponent,
		final Instant made) throws IOException
	{
		return withAUserId(
			new PublicKeyPacket(PublicKeyPacket.VERSION_3, PublicKeyAlgorithmTags.RSA_GENERAL,
				Date.from(made), new RSAPublicBCPGKey(modulus, exponent)));
	}

	private static byte[] withAUserId(final PublicKeyPacket primaryKey) throws IOException
	{
		return joined(primaryKey.getEncoded(),
			new UserIDPacket("Of No Use <of-no-use@example.org>").getEncoded());
	}

	/** An odd number of exactly that many bytes, the last but one of which is odd as well */
	private static BigInteger randomNumber(final int bytes)
	{
		return new BigInteger(bytes * 8, new SecureRandom()).setBit(bytes * 8 - 1).setBit(8)
			.setBit(0);
	}

	private static SignaturePacket packetOf(final PGPSignature signature) throws IOException
	{
		return (SignaturePacket)new BCPGInputStream(
			new ByteArrayInputStream(signature.getEncoded())).readPacket();
	}
}
