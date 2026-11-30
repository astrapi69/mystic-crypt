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
 * This package provides the handling of secrets themselves: splitting a secret into shares and
 * putting it back together, and buffers and writers that can be wiped. Its entry points are
 * {@link io.github.astrapi69.mystic.crypt.secret.SecretSharing} for Shamir's scheme with shares
 * that know their split, {@link io.github.astrapi69.mystic.crypt.secret.FeldmanVSS} for shares that
 * can be verified, and {@link io.github.astrapi69.mystic.crypt.secret.SecretBuffers} for converting
 * a secret without leaving a {@link String} behind. Encrypting with a secret does not belong here;
 * that is {@code pw} for a passphrase and {@code aead} for a key.
 */
package io.github.astrapi69.mystic.crypt.secret;
