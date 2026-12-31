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

/**
 * What differs between a key of a public key and the copy somebody else hands out
 */
public enum KeyDifferenceKind
{

	/** The copy does not hold the key, or not the signature that binds it to its primary key */
	NOT_PUBLISHED,

	/** The key expires at another time in the copy, or in one of the two never */
	ANOTHER_EXPIRY,

	/** The key is revoked, and the copy does not say so: others still accept what it signs */
	REVOCATION_NOT_PUBLISHED,

	/** The copy says that the key is revoked, and the public key does not */
	REVOKED_ONLY_THERE,

	/**
	 * Both say that the key is revoked, and only the public key says so for everything the key ever
	 * signed, as a revocation because of a compromise does: others still accept what is dated
	 * before
	 */
	WIDER_REVOCATION_NOT_PUBLISHED,

	/** Both say that the key is revoked, and only the copy says so for everything it ever signed */
	WIDER_REVOCATION_ONLY_THERE,

	/** The copy holds a key of the same primary key that the public key does not hold */
	NOT_KNOWN_HERE
}
