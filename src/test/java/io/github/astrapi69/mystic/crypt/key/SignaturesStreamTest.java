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
package io.github.astrapi69.mystic.crypt.key;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.KeyPair;
import java.util.Random;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.mystic.crypt.provider.SecurityProviderSupport;

/**
 * The stream overloads of {@link Signatures#sign(String, java.security.PrivateKey, InputStream)}
 * and {@link Signatures#verify(String, java.security.PublicKey, InputStream, byte[])} (#384): the
 * classical families take the input in blocks, the others hold it whole, and both give the
 * signature the array overloads give.
 */
class SignaturesStreamTest
{

	/** The largest block a read of the classical families may ask for */
	private static final int LARGEST_BLOCK = 64 * 1024;

	@BeforeAll
	static void registerBouncyCastle()
	{
		SecurityProviderSupport.ensureBouncyCastle();
	}

	private static byte[] someBytes(int length)
	{
		byte[] bytes = new byte[length];
		new Random(384).nextBytes(bytes);
		return bytes;
	}

	/** A stream that hands out at most a few bytes per read, as a pipe does */
	private static InputStream dribbling(byte[] bytes)
	{
		ByteArrayInputStream source = new ByteArrayInputStream(bytes);
		return new InputStream()
		{
			@Override
			public int read()
			{
				return source.read();
			}

			@Override
			public int read(byte[] target, int offset, int length)
			{
				return source.read(target, offset, Math.min(length, 7));
			}
		};
	}

	/** A stream that refuses to be read whole or in a read larger than a block */
	private static InputStream blockwiseOnly(byte[] bytes)
	{
		ByteArrayInputStream source = new ByteArrayInputStream(bytes);
		return new InputStream()
		{
			@Override
			public int read()
			{
				return source.read();
			}

			@Override
			public int read(byte[] target, int offset, int length)
			{
				assertTrue(length <= LARGEST_BLOCK, "a read asked for " + length + " bytes");
				return source.read(target, offset, length);
			}

			@Override
			public byte[] readAllBytes() throws IOException
			{
				throw new IOException("the whole input must not be read at once");
			}

			@Override
			public byte[] readNBytes(int length) throws IOException
			{
				throw new IOException("the whole input must not be read at once");
			}
		};
	}

	@ParameterizedTest
	@ValueSource(strings = { "RSA", "EC", "DSA", "SHA512withRSA", "Ed25519", "ML-DSA-44",
			"SLH-DSA-SHA2-128F" })
	void aSignatureOfAStream_verifiesAgainstTheArray_inEveryFamily(String algorithm)
		throws Exception
	{
		KeyPair keyPair = SignaturesTest.newKeyPair(algorithm);
		byte[] data = someBytes(100_003);

		byte[] signature = Signatures.sign(algorithm, keyPair.getPrivate(), dribbling(data));

		assertTrue(Signatures.verify(algorithm, keyPair.getPublic(), data, signature));
	}

	@ParameterizedTest
	@ValueSource(strings = { "RSA", "EC", "DSA", "Ed25519", "ML-DSA-44", "SLH-DSA-SHA2-128F" })
	void aSignatureOfTheArray_verifiesAgainstAStream_inEveryFamily(String algorithm)
		throws Exception
	{
		KeyPair keyPair = SignaturesTest.newKeyPair(algorithm);
		byte[] data = someBytes(100_003);
		byte[] signature = Signatures.sign(algorithm, keyPair.getPrivate(), data);

		assertTrue(Signatures.verify(algorithm, keyPair.getPublic(), dribbling(data), signature));
		assertFalse(Signatures.verify(algorithm, keyPair.getPublic(), dribbling(someBytes(100_004)),
			signature), "other data must not verify");
	}

	/** RSA with PKCS#1 v1.5 is deterministic, so the two overloads give the same bytes */
	@Test
	void rsaSignsAStreamToTheBytesItSignsTheArrayTo() throws Exception
	{
		KeyPair keyPair = SignaturesTest.newKeyPair("RSA");
		byte[] data = someBytes(70_001);

		assertArrayEquals(Signatures.sign("RSA", keyPair.getPrivate(), data),
			Signatures.sign("RSA", keyPair.getPrivate(), new ByteArrayInputStream(data)));
	}

	@ParameterizedTest
	@ValueSource(ints = { 0, 1, 8191, 8192, 8193 })
	void theClassicalFamilies_readInBlocks_atEveryBoundary(int length) throws Exception
	{
		KeyPair keyPair = SignaturesTest.newKeyPair("RSA");
		byte[] data = someBytes(length);

		byte[] signature = Signatures.sign("RSA", keyPair.getPrivate(), blockwiseOnly(data));

		assertTrue(Signatures.verify("RSA", keyPair.getPublic(), blockwiseOnly(data), signature));
		assertEquals(Signatures.sign("RSA", keyPair.getPrivate(), data).length, signature.length);
	}

	@Test
	void aStreamOfAnUnknownSuite_isRefusedOnSignAndVerify() throws Exception
	{
		KeyPair keyPair = SignaturesTest.newKeyPair("Ed25519");

		IllegalArgumentException onSign = assertThrows(IllegalArgumentException.class,
			() -> Signatures.sign("NOPE", keyPair.getPrivate(),
				new ByteArrayInputStream(new byte[1])));
		IllegalArgumentException onVerify = assertThrows(IllegalArgumentException.class,
			() -> Signatures.verify("NOPE", keyPair.getPublic(),
				new ByteArrayInputStream(new byte[1]), new byte[64]));

		assertTrue(onSign.getMessage().contains("'NOPE'"), onSign.getMessage());
		assertTrue(onVerify.getMessage().contains("'NOPE'"), onVerify.getMessage());
	}

	@ParameterizedTest
	@NullSource
	void aNullSuiteOrStream_isRefused(String suite) throws Exception
	{
		KeyPair keyPair = SignaturesTest.newKeyPair("Ed25519");

		assertThrows(NullPointerException.class, () -> Signatures.sign(suite, keyPair.getPrivate(),
			new ByteArrayInputStream(new byte[1])));
		assertThrows(NullPointerException.class,
			() -> Signatures.sign("Ed25519", keyPair.getPrivate(), (InputStream)null));
		assertThrows(NullPointerException.class, () -> Signatures.verify("RSA",
			SignaturesTest.newKeyPair("RSA").getPublic(), (InputStream)null, new byte[1]));
	}
}
