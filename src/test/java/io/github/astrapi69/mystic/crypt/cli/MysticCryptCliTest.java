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

import org.junit.jupiter.api.Test;

/**
 * Tests for the root {@link MysticCryptCli} command wiring (usage, help, version, unknown
 * subcommands). The individual subcommands are covered by their own test classes.
 */
class MysticCryptCliTest extends AbstractCliTest
{

	@Test
	void withoutArgumentsPrintsUsage()
	{
		assertEquals(0, run());
		assertTrue(out.contains("Commands:"), "the usage help must list the subcommands");
	}

	@Test
	void helpListsEverySubcommand()
	{
		assertEquals(0, run("--help"));
		for (String subcommand : new String[] { "hash", "verify", "keygen", "kem", "checksum",
				"der2pem", "obfuscate", "disentangle", "cert", "keystore", "sign",
				"verify-signature", "verify-openpgp", "sign-openpgp" })
		{
			assertTrue(out.contains(subcommand),
				"help must mention the '" + subcommand + "' command");
		}
	}

	@Test
	void versionIsPrinted()
	{
		assertEquals(0, run("--version"));
		assertTrue(out.contains("mystic-crypt"), "the version line must be printed");
	}

	@Test
	void unknownSubcommandFails()
	{
		assertNotEquals(0, run("no-such-command"));
	}
}
