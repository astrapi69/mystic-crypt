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

import java.time.Instant;

/**
 * One key that is not the same in a public key and in the copy somebody else hands out
 *
 * @param fingerprint
 *            the fingerprint of the key, upper case hex without spaces
 * @param primary
 *            whether it is the primary key
 * @param kind
 *            what differs
 * @param here
 *            the time the public key says: when the key expires, for
 *            {@link KeyDifferenceKind#ANOTHER_EXPIRY}, or since when it is revoked, for
 *            {@link KeyDifferenceKind#REVOCATION_NOT_PUBLISHED} and the two kinds of a wider
 *            revocation; null when it says none
 * @param there
 *            the time the copy says: when the key expires, for
 *            {@link KeyDifferenceKind#ANOTHER_EXPIRY}, or since when it is revoked, for
 *            {@link KeyDifferenceKind#REVOKED_ONLY_THERE} and the two kinds of a wider revocation;
 *            null when it says none
 */
public record KeyDifference(String fingerprint, boolean primary, KeyDifferenceKind kind,
	Instant here, Instant there) {
}
