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

import java.time.Instant;

/**
 * The detached signature {@link OpenPgpSigner} wrote: which key made it and when
 *
 * @param primaryKeyFingerprint
 *            the fingerprint of the signer's primary key, upper case hex
 * @param signingKeyFingerprint
 *            the fingerprint of the key that signed, upper case hex: the primary key's own, or that
 *            of the subkey that signed
 * @param created
 *            the time the signature states it was made
 */
public record OpenPgpSignatureMade(String primaryKeyFingerprint, String signingKeyFingerprint,
	Instant created) {

	/**
	 * Whether a subkey made the signature, not the primary key itself
	 *
	 * @return true when the key that signed is a subkey of the primary key
	 */
	public boolean signedBySubkey()
	{
		return !primaryKeyFingerprint.equals(signingKeyFingerprint);
	}
}
