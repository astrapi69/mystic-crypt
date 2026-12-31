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

import java.util.List;

/**
 * What differs between a public key and the copy somebody else hands out, a key server for one
 *
 * @param fingerprint
 *            the fingerprint of the primary key, upper case hex without spaces
 * @param differences
 *            the keys that are not the same on both sides, in the order of the public key, with the
 *            keys only the copy holds last; empty when every key is
 * @param publishedUserIds
 *            the valid user IDs of the copy. A key server may hold back those whose e-mail address
 *            nobody confirmed. They are text somebody else wrote: neutralize it before it is shown
 * @param userIdsNotPublished
 *            the valid user IDs of the public key the copy does not hold
 */
public record PublicKeyComparison(String fingerprint, List<KeyDifference> differences,
	List<String> publishedUserIds, List<String> userIdsNotPublished) {

	/**
	 * Copies the lists, so a comparison cannot change after it was made
	 */
	public PublicKeyComparison {
		differences = List.copyOf(differences);
		publishedUserIds = List.copyOf(publishedUserIds);
		userIdsNotPublished = List.copyOf(userIdsNotPublished);
	}

	/**
	 * Whether the copy does for others what the public key does: every key of it is the same, and
	 * at least one user ID is there when the public key has one. A new reader's gpg takes no key
	 * without a user ID
	 *
	 * @return whether nothing has to be published
	 */
	public boolean isUpToDate()
	{
		return differences.isEmpty()
			&& (!publishedUserIds.isEmpty() || userIdsNotPublished.isEmpty());
	}
}
