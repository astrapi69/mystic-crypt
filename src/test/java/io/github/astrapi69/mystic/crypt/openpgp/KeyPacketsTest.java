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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;

import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.SignaturePacket;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * What the tests take out of the packets of a key has to be what stands there, or they check
 * something nobody wrote
 */
class KeyPacketsTest
{

	/** As long as a number of an Ed448 signature */
	private static final int LENGTH_OF_A_NUMBER = 57;

	@Test
	@DisplayName("the first signature is handed out as it was written, a zero byte in front of a number included")
	void firstSignatureIn_handsOutTheBytesAsTheyWereWritten() throws Exception
	{
		OpenPGPKey key = ThrowawayOpenPgpKeys.rsaWithoutSubkey("Signer <signer@example.org>",
			Instant.now().truncatedTo(ChronoUnit.SECONDS));
		byte[] primaryKey = key.getPrimaryKey().getPGPPublicKey().getPublicKeyPacket().getEncoded();
		byte[] later = KeyPackets
			.namingAnotherMaker(key.getPrimaryKey().getPGPPublicKey().getSignatures().next());
		byte[] inFull = withNumbersThatBeginWithAZeroByte(later);

		byte[] first = KeyPackets.firstSignatureIn(KeyPackets.joined(primaryKey, inFull, later));

		assertArrayEquals(inFull, first);
		assertEquals(inFull.length - 2, writtenAnew(inFull).length,
			"Bouncy Castle leaves both zero bytes out");
	}

	@Test
	@DisplayName("packets without a signature are refused")
	void firstSignatureIn_refusesPacketsWithoutASignature() throws Exception
	{
		byte[] primaryKey = KeyPackets.primaryKeyOnlyForEncrypting(Instant.now());

		IOException refusal = assertThrows(IOException.class,
			() -> KeyPackets.firstSignatureIn(primaryKey));

		assertEquals("no signature among " + primaryKey.length + " bytes of packets",
			refusal.getMessage());
	}

	/** The signature with two other numbers, as gpg writes them when they begin with a zero byte */
	private static byte[] withNumbersThatBeginWithAZeroByte(final byte[] signature)
		throws IOException
	{
		byte[] number = new byte[LENGTH_OF_A_NUMBER];
		Arrays.fill(number, 1, number.length, (byte)0xFF);
		byte[] numbers = ByteBuffer.allocate(2 * (2 + number.length))
			.putShort((short)(8 * number.length)).put(number).putShort((short)(8 * number.length))
			.put(number).array();
		SignaturePacket packet = read(signature);
		return new SignaturePacket(packet.getVersion(), packet.getSignatureType(),
			packet.getKeyID(), PublicKeyAlgorithmTags.EDDSA_LEGACY, packet.getHashAlgorithm(),
			packet.getHashedSubPackets(), packet.getUnhashedSubPackets(), packet.getFingerPrint(),
			numbers, null).getEncoded();
	}

	private static byte[] writtenAnew(final byte[] signature) throws IOException
	{
		return read(signature).getEncoded();
	}

	private static SignaturePacket read(final byte[] signature) throws IOException
	{
		return (SignaturePacket)new BCPGInputStream(new ByteArrayInputStream(signature))
			.readPacket();
	}
}
