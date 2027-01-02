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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.UUID;
import java.util.function.BiPredicate;
import java.util.function.Function;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.mystic.crypt.provider.SecurityProviderSupport;

/**
 * Unit tests for the methods of {@link PasswordEncryptor} that take the password as characters: the
 * same hash as from a {@link String}, and nothing of the password left in the array afterwards
 */
class PasswordEncryptorCharactersTest
{

	private static final PasswordEncryptor ENCRYPTOR = PasswordEncryptor.getInstance();

	/**
	 * One algorithm with its pair of methods, and the pair that takes a {@link String}
	 *
	 * @param format
	 *            the format the algorithm encodes its hash in
	 * @param hash
	 *            hashes characters
	 * @param match
	 *            compares characters with an encoded hash
	 * @param hashOfText
	 *            hashes a text
	 * @param matchOfText
	 *            compares a text with an encoded hash
	 */
	private record Algorithm(PasswordHashFormat format, Function<char[], String> hash,
		BiPredicate<char[], String> match, Function<String, String> hashOfText,
		BiPredicate<String, String> matchOfText) {

		@Override
		public String toString()
		{
			return format.name();
		}
	}

	private String password;

	@BeforeAll
	static void registerBouncyCastle()
	{
		SecurityProviderSupport.ensureBouncyCastle();
	}

	@BeforeEach
	void makeUpAPassword()
	{
		password = UUID.randomUUID().toString();
	}

	@SuppressWarnings("deprecation")
	private static Stream<Algorithm> algorithms()
	{
		return Stream.of(new Algorithm(PasswordHashFormat.ARGON2ID, ENCRYPTOR::hashPasswordArgon2id,
			ENCRYPTOR::matchArgon2id, ENCRYPTOR::hashPasswordArgon2id, ENCRYPTOR::matchArgon2id),
			new Algorithm(PasswordHashFormat.PBKDF2, ENCRYPTOR::hashPasswordPbkdf2,
				ENCRYPTOR::matchPbkdf2, ENCRYPTOR::hashPasswordPbkdf2, ENCRYPTOR::matchPbkdf2),
			new Algorithm(PasswordHashFormat.BCRYPT, ENCRYPTOR::hashPasswordBcrypt,
				ENCRYPTOR::matchBcrypt, ENCRYPTOR::hashPasswordBcrypt, ENCRYPTOR::matchBcrypt),
			new Algorithm(PasswordHashFormat.SCRYPT, ENCRYPTOR::hashPasswordScrypt,
				ENCRYPTOR::matchScrypt, ENCRYPTOR::hashPasswordScrypt, ENCRYPTOR::matchScrypt));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("algorithms")
	@DisplayName("a hash made from characters is of its algorithm and only the same password matches it")
	void aHashFromCharacters_matchesOnlyTheSamePassword(final Algorithm algorithm)
	{
		String encodedHash = algorithm.hash().apply(password.toCharArray());

		assertEquals(algorithm.format(), PasswordHashFormat.of(encodedHash));
		assertTrue(algorithm.match().test(password.toCharArray(), encodedHash));
		assertFalse(algorithm.match().test((password + "x").toCharArray(), encodedHash));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("algorithms")
	@DisplayName("a hash made from a text before is matched by the same characters")
	void aHashFromAText_isMatchedByTheSameCharacters(final Algorithm algorithm)
	{
		String encodedHash = algorithm.hashOfText().apply(password);

		assertTrue(algorithm.match().test(password.toCharArray(), encodedHash));
		assertTrue(ENCRYPTOR.matchEncodedHash(password.toCharArray(), encodedHash));
		assertFalse(ENCRYPTOR.matchEncodedHash((password + "x").toCharArray(), encodedHash));
	}

	@SuppressWarnings("deprecation")
	@ParameterizedTest(name = "{0}")
	@MethodSource("algorithms")
	@DisplayName("a hash made from characters is matched by the same text and by no other")
	void aHashFromCharacters_isMatchedByTheSameText(final Algorithm algorithm)
	{
		String encodedHash = algorithm.hash().apply(password.toCharArray());

		assertTrue(algorithm.matchOfText().test(password, encodedHash));
		assertFalse(algorithm.matchOfText().test(password + "x", encodedHash));
		assertTrue(ENCRYPTOR.matchEncodedHash(password, encodedHash));
		assertFalse(ENCRYPTOR.matchEncodedHash(password + "x", encodedHash));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("algorithms")
	@DisplayName("the characters are overwritten by hashing and by every comparison")
	void theCharacters_areOverwritten(final Algorithm algorithm)
	{
		char[] hashed = password.toCharArray();
		String encodedHash = algorithm.hash().apply(hashed);
		char[] compared = password.toCharArray();
		algorithm.match().test(compared, encodedHash);
		char[] wrong = (password + "x").toCharArray();
		algorithm.match().test(wrong, encodedHash);
		char[] comparedByItsFormat = password.toCharArray();
		ENCRYPTOR.matchEncodedHash(comparedByItsFormat, encodedHash);

		assertArrayEquals(new char[password.length()], hashed);
		assertArrayEquals(new char[password.length()], compared);
		assertArrayEquals(new char[password.length() + 1], wrong);
		assertArrayEquals(new char[password.length()], comparedByItsFormat);
	}

	@Test
	@DisplayName("a hash of no known algorithm is refused, and the characters are overwritten all the same")
	void aHashOfNoKnownAlgorithm_isRefusedAndTheCharactersAreOverwritten()
	{
		char[] compared = password.toCharArray();

		IllegalArgumentException refusal = assertThrows(IllegalArgumentException.class,
			() -> ENCRYPTOR.matchEncodedHash(compared, "no hash at all"));

		assertEquals(assertThrows(IllegalArgumentException.class,
			() -> PasswordHashFormat.of("no hash at all")).getMessage(), refusal.getMessage());
		assertArrayEquals(new char[password.length()], compared);
	}
}
