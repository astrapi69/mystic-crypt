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
package io.github.astrapi69.mystic.crypt.pw;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import javax.crypto.Cipher;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.mystic.crypt.secret.EmptiedCharacters;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * Unit tests for {@link HeldPassword}: nothing of a password is left once it was reset, and the
 * password of a call is a copy of its own
 */
class HeldPasswordTest
{

	private final List<Object> shown = new ArrayList<>();

	private final byte[] salt = PbeCipherSupport.newSalt();

	private String password;

	@BeforeEach
	void makeUpAPassword()
	{
		password = UUID.randomUUID().toString();
	}

	@Test
	@DisplayName("the characters it is given are overwritten")
	void theGivenCharacters_areOverwritten()
	{
		char[] given = password.toCharArray();

		new HeldPassword(given);

		assertArrayEquals(new char[password.length()], given);
	}

	@Test
	@DisplayName("the copy of a call is overwritten when the cipher is made, and the next call has the password again")
	void theCopyOfACall_isOverwrittenAndTheNextCallHasThePasswordAgain() throws Exception
	{
		HeldPassword held = new HeldPassword(password.toCharArray());
		byte[] plain = password.getBytes();

		byte[] encrypted;
		try (SecretCopies.Watch _ = SecretCopies.watch(shown::add))
		{
			encrypted = held.newCipher(Cipher.ENCRYPT_MODE, salt).doFinal(plain);
		}

		assertEquals(1, EmptiedCharacters.count(shown, password.length()));
		assertArrayEquals(plain, held.newCipher(Cipher.DECRYPT_MODE, salt).doFinal(encrypted));
	}

	@Test
	@DisplayName("a reset overwrites the password, and no cipher can be made any more")
	void aReset_overwritesThePasswordAndNoCipherCanBeMadeAnyMore()
	{
		HeldPassword held = new HeldPassword(password.toCharArray());

		try (SecretCopies.Watch _ = SecretCopies.watch(shown::add))
		{
			held.reset();
		}

		assertEquals(1, EmptiedCharacters.count(shown, password.length()));
		NullPointerException refusal = assertThrows(NullPointerException.class,
			() -> held.newCipher(Cipher.ENCRYPT_MODE, salt));
		assertEquals("the password was reset", refusal.getMessage());
	}

	@Test
	@DisplayName("no password at all is refused")
	void noPasswordAtAll_isRefused()
	{
		assertThrows(NullPointerException.class, () -> new HeldPassword(null));
	}

	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = { "", "only ASCII", "Gr\u00fc\u00dfe", "\u02ff" })
	@DisplayName("no text is made of a password whose characters all stand before the first accent")
	void aPasswordWithoutAnAccentBehindItsLetter_isNeverMadeAText(final String typed)
	{
		char[] given = typed.toCharArray();

		char[] inNfc = HeldPassword.inNfc(given, characters -> {
			throw new AssertionError("the normalizer was asked");
		});

		assertArrayEquals(typed.toCharArray(), inNfc);
		assertNotSame(given, inNfc);
	}

	@ParameterizedTest(name = "{2}")
	@CsvSource(textBlock = """
		'e\u0300',       '\u00e8',       the accent the normalizer is asked from on
		'pa\u0308ss',    'p\u00e4ss',    an accent behind a letter
		'\u2126\u2126',  '\u03a9\u03a9', only characters NFC writes differently
		'\u03b1\u03b2',  '\u03b1\u03b2', characters behind the accents that are in NFC already
		""")
	@DisplayName("two spellings of one password make ciphers that understand each other")
	void twoSpellingsOfOnePassword_areOnePassword(final String typed, final String inNfc,
		final String description) throws Exception
	{
		byte[] plain = password.getBytes();

		byte[] encrypted = new HeldPassword(typed.toCharArray())
			.newCipher(Cipher.ENCRYPT_MODE, salt).doFinal(plain);

		assertArrayEquals(plain, PbeCipherSupport
			.newCipher(inNfc.toCharArray(), Cipher.DECRYPT_MODE, salt).doFinal(encrypted));
	}
}
