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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Arrays;
import java.util.Objects;
import java.util.stream.Stream;

import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.Packet;
import org.bouncycastle.bcpg.SignaturePacket;
import org.bouncycastle.bcpg.SignatureSubpacket;
import org.bouncycastle.bcpg.TrustPacket;
import org.bouncycastle.bcpg.UnsupportedPacketVersionException;
import org.bouncycastle.bcpg.sig.Exportable;
import org.bouncycastle.openpgp.PGPPublicKeyRing;

/**
 * A certificate of gpg's keybox
 *
 * @param ring
 *            the certificate as Bouncy Castle reads it
 * @param packets
 *            the packets of the certificate, byte for byte as gpg keeps them
 */
record KeyboxCertificate(PGPPublicKeyRing ring, byte[] packets) {

	/**
	 * The certificate without what gpg keeps for itself: signatures marked as local, and the trust
	 * packets of the keybox (RFC 9580, 5.10). Every other packet is copied as it stands, since
	 * Bouncy Castle would write some in a form of its own: gpg keeps the zero byte a number of an
	 * Ed25519 signature came with, Bouncy Castle leaves it out. A signature of a version Bouncy
	 * Castle does not know is left out, as it is when Bouncy Castle reads the certificate
	 *
	 * @return the certificate as {@code gpg --export} writes it
	 * @throws IOException
	 *             when a packet cannot be read
	 */
	byte[] asExported() throws IOException
	{
		ByteArrayOutputStream exported = new ByteArrayOutputStream();
		ByteArrayInputStream unread = new ByteArrayInputStream(packets);
		BCPGInputStream reader = new BCPGInputStream(unread);
		int start = 0;
		while (start < packets.length)
		{
			boolean handedOn = isHandedOn(reader);
			int end = packets.length - unread.available();
			if (handedOn)
			{
				exported.write(packets, start, end - start);
			}
			start = end;
		}
		return exported.toByteArray();
	}

	/** Reads the next packet and says whether gpg hands it on */
	private static boolean isHandedOn(final BCPGInputStream reader) throws IOException
	{
		try
		{
			return !staysInTheHome(reader.readPacket());
		}
		catch (UnsupportedPacketVersionException unknownVersion)
		{
			return false;
		}
	}

	private static boolean staysInTheHome(final Packet packet)
	{
		return packet instanceof TrustPacket
			|| packet instanceof SignaturePacket signature && isLocal(signature);
	}

	/** A signature of version 3 has no subpackets, and so nothing that could say it is local */
	private static boolean isLocal(final SignaturePacket signature)
	{
		return Stream.of(signature.getHashedSubPackets(), signature.getUnhashedSubPackets())
			.filter(Objects::nonNull).flatMap(Arrays::stream)
			.anyMatch(KeyboxCertificate::saysItIsLocal);
	}

	private static boolean saysItIsLocal(final SignatureSubpacket subpacket)
	{
		return subpacket instanceof Exportable exportable && !exportable.isExportable();
	}
}
