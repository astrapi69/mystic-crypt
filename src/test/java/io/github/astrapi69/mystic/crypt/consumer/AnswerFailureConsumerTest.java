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
package io.github.astrapi69.mystic.crypt.consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.PrintWriter;
import java.io.StringWriter;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import io.github.astrapi69.mystic.crypt.cli.MysticCryptCli;
import picocli.CommandLine;
import picocli.CommandLine.Command;

/**
 * Pins the public contract of {@link MysticCryptCli#answerFailure}: this class lives outside the
 * library's {@code cli} package on purpose, as a consumer's code does.
 */
class AnswerFailureConsumerTest
{

	@Test
	@DisplayName("a consumer in another package sets the handler by name and gets one error line and exit code 2")
	void answerFailure_asAConsumerHandler_answersOneErrorLineAndExitsTwo()
	{
		StringWriter errBuffer = new StringWriter();
		CommandLine commandLine = new CommandLine(new FailingCommand());
		commandLine.setErr(new PrintWriter(errBuffer, true));
		commandLine.setExecutionExceptionHandler(MysticCryptCli::answerFailure);

		int exitCode = commandLine.execute();

		assertEquals(2, exitCode);
		assertTrue(errBuffer.toString().contains("error: boom"),
			"one error line names the reason: " + errBuffer);
		assertFalse(errBuffer.toString().contains("\tat "),
			"no stack trace reaches the user: " + errBuffer);
	}

	@Command(name = "failing")
	private static final class FailingCommand implements Runnable
	{
		@Override
		public void run()
		{
			throw new IllegalStateException("boom");
		}
	}
}
