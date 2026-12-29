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
 * One key's copies on an offline medium, found by the long key id their file names start with, or
 * by the name {@code release-key} and the key they hold
 *
 * @param keyId
 *            the long key id of the primary key, in upper case; {@code release-key} when the copies
 *            are named so and none could be read
 * @param fingerprint
 *            the primary key's fingerprint, read from the secret or public copy; empty when neither
 *            could be read
 * @param secret
 *            what the secret copy holds for the primary key
 * @param publicCopy
 *            whether a public copy, {@code <keyid>-public.asc}, is there
 * @param revocationCertificate
 *            what the revocation certificate, {@code <keyid>-revoke.asc}, holds, judged against the
 *            primary key
 * @param expires
 *            when the primary key expires, {@code null} for never or when it could not be read
 */
public record MediumKey(String keyId, String fingerprint, MediumSecret secret, boolean publicCopy,
	RevocationCertificate revocationCertificate, Instant expires) {
}
