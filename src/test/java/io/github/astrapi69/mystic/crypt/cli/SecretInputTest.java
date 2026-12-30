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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import picocli.CommandLine;

/**
 * Where {@link SecretInput} takes a secret from: standard input when its flag is given, else a
 * prompt in a terminal - which a test JVM does not have (#214) - and what it answers to the options
 * that took a secret as an argument until 14.0 (#455)
 */
class SecretInputTest
{

	private InputStream originalIn;

	private PrintStream originalErr;

	private final ByteArrayOutputStream err = new ByteArrayOutputStream();

	@BeforeEach
	void captureStandardError()
	{
		originalIn = System.in;
		originalErr = System.err;
		System.setErr(new PrintStream(err, true, StandardCharsets.UTF_8));
	}

	@AfterEach
	void restoreTheStreams()
	{
		System.setIn(originalIn);
		System.setErr(originalErr);
	}

	private String standardError()
	{
		return err.toString(StandardCharsets.UTF_8);
	}

	@Test
	@DisplayName("the standard input flag takes the first line of standard input")
	void standardInput_isTakenWithItsFlag()
	{
		System.setIn(new ByteArrayInputStream("from-stdin\n".getBytes(StandardCharsets.UTF_8)));

		assertEquals("from-stdin", SecretInput.PASSWORD.resolveText(true));
		assertEquals("", standardError());
	}

	@Test
	@DisplayName("a parse error that is not about an unknown argument keeps picocli's message")
	void anotherParseError_keepsItsMessage()
	{
		CommandLine.ParameterException missing = new CommandLine.ParameterException(
			new CommandLine(new HashCommand()), "missing");

		assertEquals(Optional.empty(), SecretInput.refusalOfARemovedOption(missing));
	}

	@Test
	@DisplayName("an option is only answered as removed on a command that reads that secret")
	void aCommandWithoutTheSecret_keepsPicoclisMessage()
	{
		CommandLine.UnmatchedArgumentException unknown = new CommandLine.UnmatchedArgumentException(
			new CommandLine(new HashCommand()), List.of("--secret", "value"));

		assertEquals(Optional.empty(), SecretInput.refusalOfARemovedOption(unknown));
	}

	@Test
	@DisplayName("an option whose name only starts like a removed one is another unknown option")
	void aLongerName_isNotTheRemovedOption()
	{
		CommandLine.UnmatchedArgumentException unknown = new CommandLine.UnmatchedArgumentException(
			new CommandLine(new HashCommand()), List.of("--passwords"));

		assertEquals(Optional.empty(), SecretInput.refusalOfARemovedOption(unknown));
	}

	@Test
	@DisplayName("nothing given and no terminal: refused, naming the standard input flag")
	void nothing_withoutATerminal_isRefused()
	{
		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> SecretInput.MAC_KEY.resolve(false));

		assertEquals(
			"a MAC key is required: pass --key-stdin, or run in a terminal to be asked for it",
			refused.getMessage());
	}

	@Test
	@DisplayName("nothing given and a terminal: it is asked with the name of the secret, and its answer is the secret")
	void aTerminal_isAskedWithTheNameOfTheSecret()
	{
		StringBuilder shownPrompt = new StringBuilder();

		char[] typed = SecretInput.PASSPHRASE.resolve(false, "terminal",
			(terminal, format, args) -> {
				shownPrompt.append(terminal).append(' ').append(String.format(format, args));
				return "typed".toCharArray();
			});

		assertArrayEquals("typed".toCharArray(), typed);
		assertEquals("terminal passphrase: ", shownPrompt.toString());
		assertEquals("", standardError());
	}

	@Test
	@DisplayName("a terminal that is closed instead of answered gives no secret, and is refused")
	void aClosedTerminal_isRefused()
	{
		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> SecretInput.PASSPHRASE.resolve(false, "terminal",
				(terminal, format, args) -> null));

		assertEquals("no passphrase was typed in the terminal", refused.getMessage());
	}

	@Test
	@DisplayName("a new secret is asked for twice, and the second answer is overwritten")
	void aNewSecret_isAskedForTwice()
	{
		List<String> prompts = new ArrayList<>();
		List<char[]> answers = List.of("typed".toCharArray(), "typed".toCharArray());

		char[] typed = SecretInput.PASSPHRASE.resolveNew(false, "terminal",
			(terminal, format, args) -> {
				prompts.add(String.format(format, args));
				return answers.get(prompts.size() - 1);
			});

		assertArrayEquals("typed".toCharArray(), typed);
		assertEquals(List.of("passphrase: ", "passphrase, again: "), prompts);
		assertArrayEquals(new char[5], answers.get(1));
	}

	@Test
	@DisplayName("two different answers for a new secret are refused, and both are overwritten")
	void aNewSecretTypedDifferently_isRefused()
	{
		Deque<char[]> toCome = new ArrayDeque<>(
			List.of("typed".toCharArray(), "typo".toCharArray()));
		List<char[]> given = new ArrayList<>();

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> SecretInput.PASSPHRASE.resolveNew(false, "terminal", (terminal, format, args) -> {
				given.add(toCome.remove());
				return given.getLast();
			}));

		assertEquals("the two answers for the passphrase differ", refused.getMessage());
		assertArrayEquals(new char[5], given.get(0));
		assertArrayEquals(new char[4], given.get(1));
	}

	@Test
	@DisplayName("a new secret without its flag and without a terminal is refused")
	void aNewSecret_withoutATerminal_isRefused()
	{
		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> SecretInput.PASSPHRASE.resolveNew(false));

		assertTrue(refused.getMessage().contains("pass --passphrase-stdin"), refused.getMessage());
	}

	@ParameterizedTest(name = "lines that end in {0}")
	@CsvSource({ "a line feed, \\n", "a carriage return and a line feed, \\r\\n" })
	@DisplayName("a new secret is the next line of standard input, whatever ends the lines")
	void aNewSecret_isTheNextLineOfStandardInput(final String what, final String written)
	{
		String lineEnd = written.translateEscapes();
		System.setIn(new ByteArrayInputStream(
			("old" + lineEnd + "new" + lineEnd).getBytes(StandardCharsets.UTF_8)));

		assertArrayEquals("old".toCharArray(), SecretInput.PASSPHRASE.resolve(true));
		assertArrayEquals("new".toCharArray(), SecretInput.PASSPHRASE.resolveNew(true));
	}

	@Test
	@DisplayName("no terminal: the prompt is never called, the refusal names the standard input flag")
	void noTerminal_isNeverAsked()
	{
		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> SecretInput.SHARED_SECRET.resolve(false, null, (terminal, format, args) -> {
				throw new AssertionError("asked without a terminal");
			}));

		assertEquals(
			"a secret is required: pass --secret-stdin, or run in a terminal to be asked for it",
			refused.getMessage());
	}

	@Test
	@DisplayName("the key store password without its flag is asked for, and refused without a terminal")
	void theKeyStorePassword_withoutItsFlag_asks()
	{
		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> SecretInput.KEY_STORE_PASSWORD.resolve(false));

		assertTrue(refused.getMessage().contains("terminal"), refused.getMessage());
		assertEquals("", standardError());
	}

	@Test
	@DisplayName("an empty standard input is refused rather than taken as an empty secret")
	void emptyStandardInput_isRefused()
	{
		System.setIn(new ByteArrayInputStream(new byte[0]));

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> SecretInput.SHARED_SECRET.resolve(true));

		assertEquals("no secret was provided on standard input", refused.getMessage());
	}

	@Test
	@DisplayName("standard input that cannot be read is refused with the reason")
	void unreadableStandardInput_isRefused()
	{
		System.setIn(CliSupportTest.failingStdin());

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> SecretInput.PASSWORD.resolve(true));

		assertTrue(refused.getMessage().contains("boom"), refused.getMessage());
	}
}
