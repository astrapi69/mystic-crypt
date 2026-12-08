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
package io.github.astrapi69.mystic.crypt.openpgp;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * The answer of {@link OpenPgpSignatures#verifyDetached}: whether a detached OpenPGP signature over
 * a file is valid for one of the given keys, and which key made it.
 * <p>
 * Valid means: the file is the one that was signed, by a key of the given set that was bound to its
 * primary key, not expired and not revoked when it signed. What "the one that was signed" means
 * depends on the {@link #kind() kind} of the signature: byte for byte for a binary signature, the
 * same text whatever its line endings for a text signature. It does not mean trusted. Whose key
 * that is, and whether to rely on it, is decided by whoever chose the key file.
 * <p>
 * Two components hold text that whoever made the key or the signature chose: {@link #userIds()},
 * which are the key's own, and {@link #reason()}, which can quote a file name and the message of
 * the OpenPGP implementation about the signature. Such text can hold control characters, the
 * bidirectional overrides or a line separator, and is not safe to show as it is;
 * {@link io.github.astrapi69.mystic.crypt.text.PrintableText#neutralize(String)} makes it safe.
 *
 * @param valid
 *            whether the signature is valid for one of the given keys
 * @param reason
 *            why the signature is not valid, in one sentence without a full stop; empty for a valid
 *            signature. Not safe to show as it is, see above
 * @param kind
 *            what the signature covers: the bytes of the file, its text without its line endings,
 *            or no file at all
 * @param primaryKeyFingerprint
 *            the full fingerprint of the signer's primary key in upper case hex; empty when the
 *            signer is none of the given keys
 * @param signingKeyFingerprint
 *            the full fingerprint of the key that signed, which is the primary key or one of its
 *            subkeys; empty when the signer is none of the given keys
 * @param userIds
 *            the user IDs of the signer's key: for a valid signature those the key validly carried
 *            when the signature was made, otherwise all it carries; empty when the signer is none
 *            of the given keys. The key's own text, not safe to show as it is, see above
 * @param created
 *            the creation time the signature states. For a signature that is not valid it is a
 *            claim of the signature packet and nothing more
 */
public record OpenPgpSignatureCheck(boolean valid, String reason, OpenPgpSignatureKind kind,
	String primaryKeyFingerprint, String signingKeyFingerprint, List<String> userIds,
	Instant created) {

	/**
	 * Instantiates a new {@link OpenPgpSignatureCheck}
	 *
	 * @param valid
	 *            whether the signature is valid for one of the given keys
	 * @param reason
	 *            why it is not valid; empty for a valid signature
	 * @param kind
	 *            what the signature covers
	 * @param primaryKeyFingerprint
	 *            the fingerprint of the signer's primary key, or empty
	 * @param signingKeyFingerprint
	 *            the fingerprint of the key that signed, or empty
	 * @param userIds
	 *            the user IDs of the signer's key, or empty
	 * @param created
	 *            the creation time the signature states
	 */
	public OpenPgpSignatureCheck {
		Objects.requireNonNull(reason, "reason");
		Objects.requireNonNull(kind, "kind");
		Objects.requireNonNull(primaryKeyFingerprint, "primaryKeyFingerprint");
		Objects.requireNonNull(signingKeyFingerprint, "signingKeyFingerprint");
		Objects.requireNonNull(created, "created");
		userIds = List.copyOf(userIds);
		if (valid != reason.isEmpty())
		{
			throw new IllegalArgumentException(
				"a valid signature has no reason, and one that is not valid has one");
		}
	}

	/**
	 * Whether the signature was made by a subkey of the signer's key, as gpg does by default, and
	 * not by the primary key itself
	 *
	 * @return true when the key that signed is a subkey of a given key
	 */
	public boolean signedBySubkey()
	{
		return !signingKeyFingerprint.isEmpty()
			&& !signingKeyFingerprint.equals(primaryKeyFingerprint);
	}
}
