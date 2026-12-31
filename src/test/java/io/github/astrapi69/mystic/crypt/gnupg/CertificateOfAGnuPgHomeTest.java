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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.Packet;
import org.bouncycastle.bcpg.PacketTags;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@link GnuPgHome#certificateOf} against {@code gpg --export}: gpg keeps what it notes about a key
 * beside it in the keybox, in trust packets, and leaves them out of everything it hands on (RFC
 * 9580, 5.10)
 */
class CertificateOfAGnuPgHomeTest
{

	@TempDir
	Path directory;

	@Test
	@DisplayName("the certificate holds the trust packets gpg notes for itself, which its export leaves out")
	void certificateOf_holdsGpgsTrustPackets() throws Exception
	{
		try (ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(directory.resolve("home")))
		{
			String primary = home.generate("Owner <owner@example.org>", "ed25519", "sign,cert",
				"0");
			home.addSubkey(primary, "ed25519", "sign", "1y");

			byte[] certificate = GnuPgHome.certificateOf(home.directory(), primary).orElseThrow();

			assertFalse(packetsOf(home.exportPublicKey(primary)).contains(PacketTags.TRUST));
			assertTrue(packetsOf(certificate).contains(PacketTags.TRUST));
		}
	}

	private static List<Integer> packetsOf(final byte[] certificate) throws IOException
	{
		List<Integer> tags = new ArrayList<>();
		try (BCPGInputStream packets = new BCPGInputStream(new ByteArrayInputStream(certificate)))
		{
			for (Packet packet = packets.readPacket(); packet != null; packet = packets
				.readPacket())
			{
				tags.add(packet.getPacketTag());
			}
		}
		return tags;
	}
}
