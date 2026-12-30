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

import java.util.List;

/**
 * What {@link OpenPgpSecretKeyCopies} wrote into a copy of a secret key
 *
 * @param primaryKeyFingerprint
 *            the fingerprint of the primary key, upper case hex, whether its secret part is in the
 *            copy or only a stub of it
 * @param copiedFingerprints
 *            the fingerprints of the keys whose secret part is in the copy, upper case hex, in the
 *            order of the copy
 */
public record OpenPgpSecretKeysCopied(String primaryKeyFingerprint,
	List<String> copiedFingerprints) {

	/**
	 * Copies the list, so that the answer cannot change afterwards
	 */
	public OpenPgpSecretKeysCopied {
		copiedFingerprints = List.copyOf(copiedFingerprints);
	}
}
