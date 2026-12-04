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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Unit tests for the {@code obfuscate} and {@code disentangle} subcommands.
 */
class ObfuscateDisentangleCommandTest extends AbstractCliTest
{

	@Test
	void obfuscateAppliesTheSubstitutionMap()
	{
		assertEquals(0, run("obfuscate", "--rule", "a=x", "--rule", "b=y", "--text", "abba"));
		assertEquals("xyyx", out.strip());
	}

	@Test
	void obfuscateAndDisentangleRoundTrip()
	{
		run("obfuscate", "--rule", "a=x", "--rule", "b=y", "--text", "abba");
		String obfuscated = out.strip();
		assertEquals(0, run("disentangle", "--rule", "a=x", "--rule", "b=y", "--text", obfuscated));
		assertEquals("abba", out.strip());
	}

	@Test
	void readsTextFromStdin()
	{
		assertEquals(0,
			runWithStdin("abba", "obfuscate", "--rule", "a=x", "--rule", "b=y", "--text-stdin"));
		assertEquals("xyyx", out.strip());
	}

	@ParameterizedTest
	@ValueSource(strings = { "obfuscate", "disentangle" })
	void aRuleWithAnUnbalancedQuoteGetsNoPicocliWarning(String command)
	{
		String rule = "a=\"x" + (char)0x1B + "]0;z" + (char)0x07 + (char)0x1B + "[2J";

		run(command, "--text", "hi", "--rule", rule);

		assertFalse(err.contains("picocli WARN"), "no picocli warning: '" + err + "'");
		assertFalse(err.indexOf(0x1B) >= 0 || err.indexOf(0x07) >= 0,
			"no control character of the rule reaches standard error: '" + err + "'");
	}

	@ParameterizedTest
	@ValueSource(strings = { "a", "", "ab=x", "=x" })
	void aRuleThatNamesNoSingleCharacterIsAParseError(String rule)
	{
		assertEquals(2, run("obfuscate", "--text", "hi", "--rule", rule),
			"exit code 2 for '" + rule + "', stderr was: '" + err + "'");
		assertTrue(err.contains("'--rule'"), "the answer names the option: '" + err + "'");
		assertFalse(err.contains("\tat "), "no stack trace: '" + err + "'");
	}

	@Test
	void aRuleMayReplaceACharacterWithTheEqualsSign()
	{
		assertEquals(0, run("obfuscate", "--rule", "a==", "--text", "abba"),
			"stderr was: '" + err + "'");
		assertEquals("=bb=", out.strip());
	}

	@Test
	void aLaterRuleForTheSameCharacterWins()
	{
		assertEquals(0, run("obfuscate", "--rule", "a=x", "--rule", "a=y", "--text", "abba"),
			"stderr was: '" + err + "'");
		assertEquals("ybby", out.strip());
	}
}
