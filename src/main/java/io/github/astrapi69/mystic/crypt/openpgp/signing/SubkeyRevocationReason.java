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
package io.github.astrapi69.mystic.crypt.openpgp.signing;

import java.util.Arrays;
import java.util.Locale;
import java.util.stream.Collectors;

import org.bouncycastle.bcpg.sig.RevocationReasonTags;

/**
 * Why {@link OpenPgpSubkeyRevocations} revokes a subkey. The reason decides what becomes of the
 * signatures the subkey made before (RFC 9580, 5.2.3.31)
 */
public enum SubkeyRevocationReason
{

	/**
	 * Another subkey has taken its place (code 1): what it signed before the revocation still
	 * counts, and nothing it signs afterwards does
	 */
	SUPERSEDED(RevocationReasonTags.KEY_SUPERSEDED),

	/**
	 * Somebody else has its secret part, or may have it (code 2): nothing it ever signed counts any
	 * more, since whoever has it can date a signature back
	 */
	COMPROMISED(RevocationReasonTags.KEY_COMPROMISED);

	private final byte code;

	SubkeyRevocationReason(final byte code)
	{
		this.code = code;
	}

	/**
	 * The reason of that name
	 *
	 * @param name
	 *            {@code superseded} or {@code compromised}
	 * @return the reason
	 * @throws IllegalArgumentException
	 *             if no subkey is revoked for a reason of that name
	 */
	public static SubkeyRevocationReason named(final String name)
	{
		return Arrays.stream(values()).filter(reason -> reason.reasonName().equals(name))
			.findFirst()
			.orElseThrow(() -> new IllegalArgumentException("unknown reason '" + name
				+ "' to revoke a subkey for. Use " + Arrays.stream(values())
					.map(SubkeyRevocationReason::reasonName).collect(Collectors.joining(" or "))));
	}

	/**
	 * The name the reason is given by on the command line
	 *
	 * @return for example {@code superseded}
	 */
	public String reasonName()
	{
		return name().toLowerCase(Locale.ROOT);
	}

	/** The code of the reason in the revocation (RFC 9580, table 10) */
	byte code()
	{
		return code;
	}
}
