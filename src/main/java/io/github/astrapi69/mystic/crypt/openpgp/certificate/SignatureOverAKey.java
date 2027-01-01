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
package io.github.astrapi69.mystic.crypt.openpgp.certificate;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.List;
import java.util.function.ToIntFunction;

import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.operator.PGPDigestCalculator;
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider;
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider;

import io.github.astrapi69.throwable.RuntimeExceptionDecorator;

/**
 * A signature over a primary key, or over one of its subkeys and the primary key, together with
 * what it is made over (RFC 9580, 5.2.4). A few bytes stand before each key there, and they differ
 * between the versions. The RFC goes by the version of the signature, gpg by that of the key, and
 * the two differ as soon as a key of one version revokes one of another: gpg makes Ed448 keys of
 * version 5, which sign that way. What verifies either way is good
 */
final class SignatureOverAKey
{

	/** Up to this version the length of a key is written in two bytes, in four since */
	private static final int LAST_WITH_A_SHORT_LENGTH = 4;

	/** What stands before a key of that version; it counts up with the later ones */
	private static final int BEFORE_VERSION_4 = 0x99;

	private static final int WITH_A_SALT = 6;

	private final PGPSignature signature;

	/** What was signed, as gpg reads it and as the RFC has it */
	private final List<byte[]> contents;

	/**
	 * Reads what a signature is over, if it is over this key
	 *
	 * @param signature
	 *            the signature, checked or not
	 * @param primaryKey
	 *            the primary key
	 * @param key
	 *            the primary key itself or one of its subkeys
	 */
	SignatureOverAKey(final PGPSignature signature, final PGPPublicKey primaryKey,
		final PGPPublicKey key)
	{
		this.signature = signature;
		List<PGPPublicKey> signed = key.isMasterKey()
			? List.of(primaryKey)
			: List.of(primaryKey, key);
		byte[] asGpgReadsIt = contentOf(signed, PGPPublicKey::getVersion);
		byte[] asTheRfcHasIt = contentOf(signed, any -> signature.getVersion());
		this.contents = Arrays.equals(asGpgReadsIt, asTheRfcHasIt)
			? List.of(asGpgReadsIt)
			: List.of(asGpgReadsIt, asTheRfcHasIt);
	}

	private static byte[] contentOf(final List<PGPPublicKey> keys,
		final ToIntFunction<PGPPublicKey> versionOf)
	{
		ByteArrayOutputStream content = new ByteArrayOutputStream();
		for (PGPPublicKey key : keys)
		{
			byte[] body = bodyOf(key);
			int version = Math.max(LAST_WITH_A_SHORT_LENGTH, versionOf.applyAsInt(key));
			byte[] length = ByteBuffer.allocate(Integer.BYTES).putInt(body.length).array();
			int unwritten = version == LAST_WITH_A_SHORT_LENGTH ? Short.BYTES : 0;
			content.write(BEFORE_VERSION_4 + version - LAST_WITH_A_SHORT_LENGTH);
			content.write(length, unwritten, length.length - unwritten);
			content.writeBytes(body);
		}
		return content.toByteArray();
	}

	private static byte[] bodyOf(final PGPPublicKey key)
	{
		return RuntimeExceptionDecorator
			.decorate(() -> key.getPublicKeyPacket().getEncodedContents());
	}

	/**
	 * Whether a key made the signature
	 *
	 * @param maker
	 *            the key
	 * @return whether it verifies with it
	 * @throws PGPException
	 *             when the signature cannot be checked, for example because of its hash algorithm
	 */
	boolean isMadeBy(final PGPPublicKey maker) throws PGPException
	{
		try
		{
			for (byte[] content : contents)
			{
				signature.init(new BcPGPContentVerifierBuilderProvider(), maker);
				signature.update(content);
				if (signature.verify())
				{
					return true;
				}
			}
			return false;
		}
		catch (RuntimeException ofAnotherKind)
		{
			// Bouncy Castle checks a signature with a key of another algorithm all the same and
			// fails on the way: a key of another kind made it, whoever put it here
			return false;
		}
	}

	/**
	 * Whether the signature can be one over this key, asked without the key that made it. The first
	 * two bytes of the digest stand in the signature, so one over another key passes once in 65536
	 * times. Nobody signed those two bytes: whoever can take the signature away can change them as
	 * well
	 *
	 * @return false when it is over something else, true also when nobody can tell: when its hash
	 *         algorithm is unknown, or in version 6, whose salt Bouncy Castle does not give away
	 */
	boolean canBeOverIt()
	{
		return signature.getVersion() == WITH_A_SALT
			|| contents.stream().anyMatch(this::beginsWithTheSameDigest);
	}

	private boolean beginsWithTheSameDigest(final byte[] content)
	{
		try
		{
			PGPDigestCalculator calculator = new BcPGPDigestCalculatorProvider()
				.get(signature.getHashAlgorithm());
			OutputStream digested = calculator.getOutputStream();
			digested.write(content);
			digested.write(signature.getSignatureTrailer());
			byte[] begins = signature.getDigestPrefix();
			return Arrays.equals(begins, Arrays.copyOf(calculator.getDigest(), begins.length));
		}
		catch (PGPException | IOException nobodyCanTell)
		{
			return true;
		}
	}
}
