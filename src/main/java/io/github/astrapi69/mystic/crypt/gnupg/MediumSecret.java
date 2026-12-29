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
 * What the secret copy of a key on an offline medium holds for its primary key, the copy of
 * {@code <keyid>-secret.asc} in lethenon's release-key steps (mystic-crypt-ui#642). The order is
 * what several secret copies of one key are judged by: the first that one of them reaches
 */
public enum MediumSecret
{

	/** The copy holds the primary key's secret part: the medium can certify and renew */
	PRIMARY,

	/**
	 * The copy holds only a stub of the primary key's secret part, as gpg exports it from a home
	 * whose primary key was already taken offline. It cannot stand in for the offline primary key
	 */
	STUB,

	/** There is no secret copy of this key on the medium */
	NONE,

	/** The secret copy could not be read as an OpenPGP secret key ring of this key */
	UNREADABLE
}
