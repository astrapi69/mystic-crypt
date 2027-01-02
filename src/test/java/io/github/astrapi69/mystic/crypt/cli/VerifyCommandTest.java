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
package io.github.astrapi69.mystic.crypt.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * Unit tests for the {@code verify} subcommand: exit code 0 = matches, 1 = does not match, 2 = the
 * hash belongs to no algorithm this tool knows.
 * <p>
 * {@code verify} takes no {@code --algorithm}: every encoding says what produced it, and reading it
 * from the hash removes the way of getting it wrong.
 */
class VerifyCommandTest extends AbstractCliTest
{

	private String hash(String algorithm, String password)
	{
		assertEquals(0,
			runWithStdin(password + "\n", "hash", "--algorithm", algorithm, "--password-stdin"),
			"hashing with " + algorithm + " failed, stderr was: '" + err + "'");
		return out.strip();
	}

	@ParameterizedTest
	@ValueSource(strings = { "argon2id", "pbkdf2", "bcrypt", "scrypt" })
	void aCorrectPasswordVerifiesWithoutBeingToldTheAlgorithm(String algorithm)
	{
		String hash = hash(algorithm, PASSWORD);

		assertEquals(0, runWithStdin(PASSWORD + "\n", "verify", "--hash", hash, "--password-stdin"),
			"stderr was: '" + err + "'");
		assertTrue(out.contains("matches"), "stdout was: '" + out + "'");
	}

	@ParameterizedTest
	@ValueSource(strings = { "argon2id", "pbkdf2", "bcrypt", "scrypt" })
	void aWrongPasswordDoesNotVerify(String algorithm)
	{
		String hash = hash(algorithm, PASSWORD);

		assertEquals(1,
			runWithStdin(PASSWORD + "-wrong\n", "verify", "--hash", hash, "--password-stdin"));
		assertTrue(out.contains("does not match"), "stdout was: '" + out + "'");
	}

	/**
	 * The encoding each algorithm writes, which is what makes the detection possible. The bcrypt
	 * revision here is {@code 2y}, which is what this library's hasher actually produces; hashes
	 * written as {@code 2a} and {@code 2b} are the same construction and are recognised too.
	 */
	@ParameterizedTest
	@CsvSource({ "argon2id, $argon2id$, ARGON2ID", "pbkdf2, $pbkdf2-sha256$, PBKDF2",
			"bcrypt, $2y$, BCRYPT", "scrypt, $scrypt$, SCRYPT" })
	void eachAlgorithmWritesItsOwnPrefixAndIsNamedBackOnVerifying(String algorithm, String prefix,
		String reportedFormat)
	{
		String hash = hash(algorithm, PASSWORD);
		assertTrue(hash.startsWith(prefix),
			algorithm + " must encode as " + prefix + ", but was: '" + hash + "'");

		assertEquals(0,
			runWithStdin(PASSWORD + "\n", "verify", "--hash", hash, "--password-stdin"));
		assertTrue(out.contains(reportedFormat),
			"the answer must name the algorithm it detected, but was: '" + out + "'");
	}

	@Test
	void aHashOfNoKnownAlgorithmIsAnErrorNotAMismatch()
	{
		int exitCode = runWithStdin("whatever\n", "verify", "--hash", "not-a-hash-of-anything",
			"--password-stdin");

		assertEquals(2, exitCode,
			"an unreadable hash is not the negative answer, stderr was: '" + err + "'");
		assertTrue(err.contains("$argon2id$") && err.contains("$2a$"),
			"the message must list the encodings it knows, but was: '" + err + "'");
	}

	@Test
	void theAlgorithmOptionIsGoneSinceTheHashCarriesIt()
	{
		String hash = hash("pbkdf2", PASSWORD);

		assertNotEquals(0, runWithStdin(PASSWORD + "\n", "verify", "--algorithm", "pbkdf2",
			"--hash", hash, "--password-stdin"),
			"--algorithm must no longer be accepted on verify");
	}

	@Test
	void readsPasswordFromStdin()
	{
		String hash = hash("pbkdf2", "piped");

		assertEquals(0, runWithStdin("piped\n", "verify", "--hash", hash, "--password-stdin"));
	}

	@Test
	void twoHashesOfTheSamePasswordDifferBecauseOfTheSalt()
	{
		assertNotEquals(hash("scrypt", "same"), hash("scrypt", "same"),
			"a fresh salt per hash must make two hashes of the same password differ");
		assertNotEquals(hash("bcrypt", "same"), hash("bcrypt", "same"));
	}

	@ParameterizedTest
	@CsvSource({ "the right password, '', 0", "a wrong password, x, 1", "no hash at all, '', 2" })
	void thePasswordIsOverwrittenWhateverTheAnswerIs(String what, String ending, int expected)
	{
		String password = UUID.randomUUID().toString();
		String encodedHash = expected == 2 ? what : hash("pbkdf2", password);
		List<Object> overwritten = new ArrayList<>();

		try (SecretCopies.Watch _ = SecretCopies.watch(overwritten::add))
		{
			assertEquals(expected, runWithStdin(password + ending + "\n", "verify", "--hash",
				encodedHash, "--password-stdin"), err);
		}

		assertTheCommandOverwroteItsCharacters(overwritten, password + ending);
	}
}
