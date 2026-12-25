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
 * This package holds the binary envelope that
 * {@link io.github.astrapi69.mystic.crypt.key.PublicKeyEncryptor} writes around a hybrid ciphertext
 * since 14.0 and {@link io.github.astrapi69.mystic.crypt.key.PrivateKeyDecryptor} reads back:
 * {@link io.github.astrapi69.mystic.crypt.envelope.KeyEnvelope}, the key transports it can name,
 * {@link io.github.astrapi69.mystic.crypt.envelope.KeyTransport}, and the ciphers of its content,
 * {@link io.github.astrapi69.mystic.crypt.envelope.EnvelopeCipher}.
 * <p>
 * The module does not export this package. That holds on the module path only: on the class path
 * every public type here can be reached, and none of them is API, so their names and signatures can
 * change in any release. The layout of the envelope is a different matter: it is a persisted
 * format, and it changes only with a new envelope version.
 */
package io.github.astrapi69.mystic.crypt.envelope;
