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

import java.util.Collection;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignature;

/**
 * What stands in the same file as a certificate
 *
 * @param signatures
 *            signatures over a key that stand elsewhere in the file: a revocation certificate in a
 *            block of its own, for example, or a revocation behind another key or behind another
 *            copy of this one. Those of the certificate itself can be among them
 * @param keys
 *            the keys of the file, those of the certificate too, primary keys and subkeys, by their
 *            {@link #fingerprintOf fingerprints}
 */
record RestOfTheFile(List<PGPSignature> signatures, Map<String, PGPPublicKey> keys) {

	private static final HexFormat UPPER_CASE_HEX = HexFormat.of().withUpperCase();

	/**
	 * For a certificate that is read by itself
	 *
	 * @param certificate
	 *            the keys of the certificate, which can name one of themselves as well
	 * @return no signature, and these keys
	 */
	static RestOfTheFile nothingBut(final Iterable<PGPPublicKey> certificate)
	{
		return new RestOfTheFile(List.of(), byFingerprint(List.of(certificate)));
	}

	/**
	 * Every key of the certificates by its fingerprint. The key ID of a key is no name to look it
	 * up by: whoever writes one of version 3 chooses it, and thousands can have the same
	 *
	 * @param certificates
	 *            the keys of each certificate
	 * @return the first key with each fingerprint
	 */
	static Map<String, PGPPublicKey> byFingerprint(
		final Collection<? extends Iterable<PGPPublicKey>> certificates)
	{
		Map<String, PGPPublicKey> keys = new HashMap<>();
		certificates.forEach(certificate -> certificate
			.forEach(key -> keys.putIfAbsent(fingerprintOf(key.getFingerprint()), key)));
		return keys;
	}

	/** A fingerprint as it is written in an answer */
	static String fingerprintOf(final byte[] fingerprint)
	{
		return UPPER_CASE_HEX.formatHex(fingerprint);
	}
}
