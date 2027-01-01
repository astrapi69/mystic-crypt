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
 * This package reads what an OpenPGP certificate says about its own keys, where Bouncy Castle's
 * answer is not the one to give: the keys of a file with everything the file holds about them
 * ({@link io.github.astrapi69.mystic.crypt.openpgp.certificate.ImportedKeys}), which signatures of
 * the primary key have the last word on when a key expires, what it is for and whether it counts
 * ({@link io.github.astrapi69.mystic.crypt.openpgp.certificate.KeySelfSignatures}), and whether a
 * key was revoked ({@link io.github.astrapi69.mystic.crypt.openpgp.certificate.KeyRevocations}).
 * Every signature is verified by Bouncy Castle's OpenPGP implementation.
 * <p>
 * The module does not export this package. That holds on the module path only: on the class path
 * every public type here can be reached, and none of them is API, so their names and signatures can
 * change in any release.
 */
package io.github.astrapi69.mystic.crypt.openpgp.certificate;
