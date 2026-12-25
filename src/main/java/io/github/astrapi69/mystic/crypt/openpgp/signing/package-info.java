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
 * This package makes detached OpenPGP signatures over files. Its entry point is
 * {@link io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSigner}, which signs with exactly
 * the one key the caller names by its fingerprint and answers with an
 * {@link io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSignatureMade}. It is the only
 * package of this library that opens an OpenPGP secret key: it does so with the passphrase the
 * caller hands in, for that one key and that one signature, and keeps neither. Checking a signature
 * stays in {@link io.github.astrapi69.mystic.crypt.openpgp}, reading a GnuPG home in
 * {@link io.github.astrapi69.mystic.crypt.gnupg}; neither of them holds a secret key.
 */
package io.github.astrapi69.mystic.crypt.openpgp.signing;
