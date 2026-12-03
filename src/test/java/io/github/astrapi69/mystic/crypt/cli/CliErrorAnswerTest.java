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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import picocli.CommandLine.Help.Ansi;

/**
 * The promise of #294: every failure a subcommand does not handle itself becomes one error: line
 * and exit code 2, never a stack trace and never exit code 1, which is the code of a domain answer
 * in this command line (verify-signature: 0 valid, 1 invalid, 2 error).
 */
class CliErrorAnswerTest extends AbstractCliTest
{

	/** A message with picocli's markup, the escape character and a line break in it */
	private static final String MESSAGE = "@|bold a.pem|@" + (char)0x1B + "\nb";

	/** The same message as the error line shows it */
	private static final String SHOWN = "@|bold a.pem|@??b";

	@Test
	@DisplayName("hash without a secret source answers one error line and exit 2")
	void hash_withoutASecretSource_answersOneErrorLineAndExitsTwo()
	{
		int exitCode = run("hash", "-a", "argon2id");

		assertEquals(2, exitCode);
		assertTrue(err.contains("error: "), "one error line names the reason: " + err);
		assertFalse(err.contains("\tat "), "no stack trace reaches the user: " + err);
	}

	@Test
	@DisplayName("keystore list without a password answers one error line and exit 2")
	void keystoreList_withoutAPassword_answersOneErrorLineAndExitsTwo()
	{
		String keystore = "src/test/resources/keystore.jks";

		int exitCode = run("keystore", "list", "--file", keystore);

		assertEquals(2, exitCode);
		assertTrue(err.contains("error: "), "one error line names the reason: " + err);
		assertFalse(err.contains("\tat "), "no stack trace reaches the user: " + err);
	}

	@Test
	@DisplayName("a failure without a message is answered with its exception class, never a blank")
	void aFailureWithoutAMessage_isAnsweredWithItsClass()
	{
		java.io.StringWriter errBuffer = new java.io.StringWriter();
		picocli.CommandLine commandLine = new picocli.CommandLine(new EncryptCommand());
		commandLine.setErr(new java.io.PrintWriter(errBuffer, true));

		int exitCode = MysticCryptCli.answerFailure(new IllegalStateException(), commandLine, null);

		assertEquals(2, exitCode);
		assertTrue(errBuffer.toString().contains("IllegalStateException"),
			"the class stands in for the missing message: " + errBuffer);
	}

	@Test
	@DisplayName("an error line is its prefix and the message as it is written, on one line")
	void error_isItsPrefixAndTheMessageAsWritten()
	{
		assertEquals(CliSupport.error("") + SHOWN, CliSupport.error(MESSAGE));
	}

	@Test
	@DisplayName("an error line shows ? for C1 controls, format characters and separators too")
	void error_showsAQuestionMarkForEveryCharacterATerminalActsOn()
	{
		String message = "a" + (char)0x9B + "31m" + (char)0x202E + "b" + (char)0x2028 + "c";

		assertEquals(CliSupport.error("") + "a?31m?b?c", CliSupport.error(message));
		assertEquals(CliSupport.error("") + "null", CliSupport.error(null));
	}

	@Test
	@DisplayName("with colours on, the prefix is coloured and the message is as it is written")
	void error_coloursItsPrefixOnly_whenColoursAreOn()
	{
		String before = System.getProperty("picocli.ansi");
		System.setProperty("picocli.ansi", "true");
		try
		{
			assertEquals(Ansi.ON.string("@|red error:|@ ") + SHOWN, CliSupport.error(MESSAGE));
		}
		finally
		{
			if (before == null)
			{
				System.clearProperty("picocli.ansi");
			}
			else
			{
				System.setProperty("picocli.ansi", before);
			}
		}
	}

	@Test
	@DisplayName("a failure no command handles is answered with its message as it is written")
	void answerFailure_answersWithTheMessageAsWritten()
	{
		java.io.StringWriter errBuffer = new java.io.StringWriter();
		picocli.CommandLine commandLine = new picocli.CommandLine(new EncryptCommand());
		commandLine.setErr(new java.io.PrintWriter(errBuffer, true));

		int exitCode = MysticCryptCli.answerFailure(new IllegalStateException(MESSAGE), commandLine,
			null);

		assertEquals(2, exitCode);
		assertEquals(CliSupport.error("") + SHOWN, errBuffer.toString().strip());
	}

	@Test
	@EnabledOnOs(value = OS.LINUX, disabledReason = "the file name holds characters Windows refuses")
	@DisplayName("a file name in an error line is shown as it is written")
	void convert_showsTheNameOfAMissingFileAsWritten(@TempDir java.nio.file.Path directory)
	{
		String missing = directory.resolve(MESSAGE).toString();

		int exitCode = run("convert", "--in", missing, "--describe");

		assertEquals(2, exitCode);
		assertTrue(err.contains(SHOWN), "the name as it is written: " + err);
		assertEquals(1, err.strip().lines().count(), "one line: " + err);
	}
}
