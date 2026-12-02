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
 * This package checks OpenPGP signatures over files. Its entry point is
 * {@link io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatures}, which verifies a detached
 * signature ({@code <file>.asc}) against the public keys the caller names, and answers with an
 * {@link io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatureCheck}. Whether a key is valid
 * when it signs is judged by Bouncy Castle's OpenPGP implementation and its policy, not by code of
 * this library. Nothing that signs, decrypts or holds a secret key belongs here.
 */
package io.github.astrapi69.mystic.crypt.openpgp;
