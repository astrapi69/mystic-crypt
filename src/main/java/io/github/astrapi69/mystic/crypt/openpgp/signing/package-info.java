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
/**
 * This package does what needs an OpenPGP secret key. It is the only package of this library that
 * opens one: with the passphrase the caller hands in, for that one call, and it keeps neither.
 * <ul>
 * <li>{@link io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSigner} makes a detached
 * signature over a file, with exactly the one key the caller names by its fingerprint</li>
 * <li>{@link io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSigningSubkeys} makes a new
 * signing subkey for a primary key</li>
 * <li>{@link io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyRevocations} revokes a
 * subkey another one has taken the place of</li>
 * <li>{@link io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyExpiries} extends the
 * expiry of a subkey</li>
 * <li>{@link io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpRevocationCertificates} makes
 * the revocation certificate of a primary key, to be kept for the day it is needed</li>
 * <li>{@link io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSecretKeyCopies} copies single
 * secret keys into a file of their own, under a passphrase of its own</li>
 * </ul>
 * The key files they read stay as they are, and a key, a revocation or a new expiry is only ever
 * written into a new file; a signature replaces one that is there. Checking a signature stays in
 * {@link io.github.astrapi69.mystic.crypt.openpgp}, reading a GnuPG home in
 * {@link io.github.astrapi69.mystic.crypt.gnupg}; neither of them holds a secret key.
 */
package io.github.astrapi69.mystic.crypt.openpgp.signing;
