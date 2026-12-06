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
package io.github.astrapi69.mystic.crypt.sha;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.function.Consumer;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Unit tests for {@link BcryptHasher}.
 */
class BcryptHasherTest
{

	/**
	 * The promise of #293: a password longer than {@link BcryptHasher#MAX_PASSWORD_BYTES} UTF-8
	 * BYTES (not characters) is refused by hash and by verify with the same exception type the API
	 * uses for invalid input, with a message that names the lengths and never the password - bcrypt
	 * would read only the first 72 bytes, and verify would accept every password sharing them
	 */
	@Test
	public void hashAndVerify_refuseAPasswordOverSeventyTwoUtf8Bytes()
	{
		// 36 x the two-byte character is exactly 72 UTF-8 bytes; one more character crosses it
		char[] seventyThreeBytes = ("ü".repeat(36) + "a").toCharArray();
		String hashOfShortPassword = BcryptHasher.hash("short".toCharArray());

		IllegalArgumentException refusedHash = assertThrows(IllegalArgumentException.class,
			() -> BcryptHasher.hash(seventyThreeBytes.clone()));
		IllegalArgumentException refusedVerify = assertThrows(IllegalArgumentException.class,
			() -> BcryptHasher.verify(seventyThreeBytes.clone(), hashOfShortPassword));

		for (IllegalArgumentException refusal : java.util.List.of(refusedHash, refusedVerify))
		{
			assertTrue(
				refusal.getMessage().contains("73") && refusal.getMessage()
					.contains(String.valueOf(BcryptHasher.MAX_PASSWORD_BYTES)),
				"the message names the lengths: " + refusal.getMessage());
			assertFalse(refusal.getMessage().contains("ü"),
				"the message never carries the password");
		}
	}

	/**
	 * Every UTF-8 width counts correctly: a three-byte character, a surrogate pair (four bytes) and
	 * an unpaired surrogate (encoded as three bytes) - measured at the 72-byte limit, so a miscount
	 * would flip the answer
	 */
	@Test
	public void theLimit_countsEveryUtf8Width()
	{
		// 24 x the three-byte euro sign is exactly 72 bytes
		assertTrue(
			BcryptHasher.verify("\u20ac".repeat(24).toCharArray(),
				BcryptHasher.hash("\u20ac".repeat(24).toCharArray())),
			"24 three-byte characters are exactly 72 bytes and pass");
		// 18 surrogate pairs (four bytes each) are exactly 72 bytes; one more byte is refused
		String eighteenEmojis = "\ud83d\ude00".repeat(18);
		assertTrue(
			BcryptHasher.verify(eighteenEmojis.toCharArray(),
				BcryptHasher.hash(eighteenEmojis.toCharArray())),
			"18 surrogate pairs are exactly 72 bytes and pass");
		assertThrows(IllegalArgumentException.class,
			() -> BcryptHasher.hash((eighteenEmojis + "a").toCharArray()));
		// an unpaired high surrogate encodes as three bytes: 70 + 3 = 73 is refused before the
		// password reaches the algorithm; a high surrogate followed by a non-surrogate the same
		char[] loneSurrogateLast = ("a".repeat(70) + "\ud83d").toCharArray();
		assertThrows(IllegalArgumentException.class, () -> BcryptHasher.hash(loneSurrogateLast));
		char[] loneSurrogateInside = ("a".repeat(70) + "\ud83dx").toCharArray();
		assertThrows(IllegalArgumentException.class, () -> BcryptHasher.hash(loneSurrogateInside));
	}

	/**
	 * The count at the edges of each UTF-8 width: the last one-byte and the first two-byte
	 * character, the last two-byte and the first three-byte one. As many as make 72 bytes are
	 * hashed and verified, one more is refused with the number of bytes. A miscount at an edge
	 * would not end in a refusal at all: Bouncy Castle's bcrypt (bcprov 1.87) takes the first 72
	 * bytes of a longer password without a word
	 */
	@ParameterizedTest(name = "U+{0}, {1} bytes each")
	@CsvSource({ "007F, 1", "0080, 2", "07FF, 2", "0800, 3" })
	void theLimit_countsTheEdgesOfEveryUtf8Width(final String codePoint, final int width)
	{
		final String character = String.valueOf((char)Integer.parseInt(codePoint, 16));
		final String exactlySeventyTwoBytes = character
			.repeat(BcryptHasher.MAX_PASSWORD_BYTES / width);

		assertTrue(BcryptHasher.verify(exactlySeventyTwoBytes.toCharArray(),
			BcryptHasher.hash(exactlySeventyTwoBytes.toCharArray(), BcryptHasher.MIN_LOG_ROUNDS)));
		final IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> BcryptHasher.hash((exactlySeventyTwoBytes + character).toCharArray(),
				BcryptHasher.MIN_LOG_ROUNDS));
		assertTrue(
			refused.getMessage().startsWith(
				"the password is " + (BcryptHasher.MAX_PASSWORD_BYTES + width) + " bytes in UTF-8"),
			refused.getMessage());
	}

	/**
	 * hashWithSalt refuses a password over {@link BcryptHasher#MAX_PASSWORD_BYTES} UTF-8 bytes as
	 * hash and verify do (#293); nothing behind it would, Bouncy Castle's bcrypt takes the first 72
	 * bytes and hashes them
	 */
	@Test
	void hashWithSalt_refusesAPasswordOverSeventyTwoUtf8Bytes()
	{
		final IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> BcryptHasher.hashWithSalt("a".repeat(73).toCharArray(), new byte[16],
				BcryptHasher.MIN_LOG_ROUNDS));

		assertTrue(refused.getMessage().startsWith("the password is 73 bytes in UTF-8"),
			refused.getMessage());
	}

	/**
	 * A refused password is wiped as a hashed one is: each of hash, hashWithSalt and verify leaves
	 * it zero-filled
	 */
	@ParameterizedTest(name = "{0}")
	@MethodSource("everyCallThatRefusesALongPassword")
	void aRefusedPassword_isZeroFilled(final String name, final Consumer<char[]> call)
	{
		final char[] password = "a".repeat(73).toCharArray();

		assertThrows(IllegalArgumentException.class, () -> call.accept(password));

		assertArrayEquals(new char[73], password);
	}

	static Stream<Arguments> everyCallThatRefusesALongPassword()
	{
		final String hash = BcryptHasher.hash("short".toCharArray(), BcryptHasher.MIN_LOG_ROUNDS);
		return Stream.of(
			Arguments.of("hash", (Consumer<char[]>)password -> BcryptHasher.hash(password)),
			Arguments.of("hashWithSalt",
				(Consumer<char[]>)password -> BcryptHasher.hashWithSalt(password, new byte[16],
					BcryptHasher.MIN_LOG_ROUNDS)),
			Arguments.of("verify",
				(Consumer<char[]>)password -> BcryptHasher.verify(password, hash)));
	}

	/**
	 * The limit counts UTF-8 bytes, not characters: 36 two-byte characters are exactly 72 bytes and
	 * hash and verify round-trip, while the 73rd byte above is refused
	 */
	@Test
	public void hashAndVerify_acceptAPasswordOfExactlySeventyTwoUtf8Bytes()
	{
		char[] exactlySeventyTwoBytes = "ü".repeat(36).toCharArray();

		String hash = BcryptHasher.hash(exactlySeventyTwoBytes.clone());

		assertTrue(BcryptHasher.verify(exactlySeventyTwoBytes.clone(), hash));
	}

	@Test
	void testHashWithDefaultRounds()
	{
		final char[] password = "testPassword123".toCharArray();
		final String hash = BcryptHasher.hash(password);

		assertNotNull(hash);
		assertTrue(hash.startsWith("$2"));
		assertEquals(60, hash.length());
	}

	@Test
	void testHashWithCustomRounds()
	{
		final char[] password = "testPassword123".toCharArray();
		final String hash = BcryptHasher.hash(password, 12);

		assertNotNull(hash);
		assertTrue(hash.startsWith("$2y$12$"));
	}

	@Test
	void testHashWithInvalidRounds()
	{
		final char[] password = "testPassword123".toCharArray();

		assertThrows(IllegalArgumentException.class, () -> {
			BcryptHasher.hash(password, 3);
		});

		assertThrows(IllegalArgumentException.class, () -> {
			BcryptHasher.hash(password, 32);
		});
	}

	@Test
	void testHashWithNullPassword()
	{
		assertThrows(IllegalArgumentException.class, () -> {
			BcryptHasher.hash(null);
		});
	}

	@Test
	void testVerifyCorrectPassword()
	{
		final char[] password = "testPassword123".toCharArray();
		final String hash = BcryptHasher.hash(password.clone(), 10);

		assertTrue(BcryptHasher.verify(password, hash));
	}

	@Test
	void testVerifyWrongPassword()
	{
		final char[] password = "testPassword123".toCharArray();
		final String hash = BcryptHasher.hash(password.clone(), 10);

		final char[] wrongPassword = "wrongPassword".toCharArray();
		assertFalse(BcryptHasher.verify(wrongPassword, hash));
	}

	@Test
	void testVerifyWithNullPassword()
	{
		assertThrows(IllegalArgumentException.class, () -> {
			BcryptHasher.verify(null, "$2a$10$...");
		});
	}

	@Test
	void testVerifyWithNullHash()
	{
		final char[] password = "testPassword123".toCharArray();
		assertThrows(IllegalArgumentException.class, () -> {
			BcryptHasher.verify(password, null);
		});
	}

	@Test
	void testGetLogRounds()
	{
		final char[] password = "testPassword123".toCharArray();

		final String hash10 = BcryptHasher.hash(password.clone(), 10);
		assertEquals(10, BcryptHasher.getLogRounds(hash10));

		final String hash14 = BcryptHasher.hash(password.clone(), 14);
		assertEquals(14, BcryptHasher.getLogRounds(hash14));
	}

	@Test
	void testHashProducesDifferentSalts()
	{
		final char[] password = "testPassword123".toCharArray();

		final String hash1 = BcryptHasher.hash(password.clone(), 10);
		final String hash2 = BcryptHasher.hash(password.clone(), 10);

		assertNotSame(hash1, hash2);
		assertTrue(BcryptHasher.verify(password.clone(), hash1));
		assertTrue(BcryptHasher.verify(password.clone(), hash2));
	}

	@Test
	void testPasswordArrayCleared()
	{
		final char[] password = "testPassword123".toCharArray();
		final char[] originalCopy = password.clone();

		BcryptHasher.hash(password, 10);

		assertFalse(java.util.Arrays.equals(originalCopy, password));
		assertArrayEquals(new char[originalCopy.length], password);
	}

	@Test
	void testHashWithSalt()
	{
		final char[] password = "testPassword123".toCharArray();
		final byte[] salt = new byte[16];
		new java.security.SecureRandom().nextBytes(salt);

		final String hash = BcryptHasher.hashWithSalt(password.clone(), salt, 10);

		assertNotNull(hash);
		assertTrue(hash.startsWith("$2y$10$"));
		assertTrue(BcryptHasher.verify(password, hash));
	}

	@Test
	void testHashWithSaltTooShort()
	{
		final char[] password = "testPassword123".toCharArray();
		final byte[] shortSalt = new byte[8];

		assertThrows(IllegalArgumentException.class, () -> {
			BcryptHasher.hashWithSalt(password, shortSalt, 10);
		});
	}

}
