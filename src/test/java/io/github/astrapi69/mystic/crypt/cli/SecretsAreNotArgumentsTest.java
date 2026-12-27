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
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Every command that takes a secret reads it from standard input or asks for it in a terminal; the
 * options that took it as an argument are gone since 14.0 (#214, #455). The test JVM has no
 * terminal, so a command given neither refuses and names the way that works.
 */
class SecretsAreNotArgumentsTest extends AbstractCliTest
{

	private static final String SECRET = "secret-" + UUID.randomUUID();

	private static final AtomicInteger FRESH = new AtomicInteger();

	@TempDir
	static Path directory;

	private static String pbkdf2Hash;

	private static Path plain;

	private static Path encrypted;

	@BeforeAll
	static void writeWhatTheCommandsReadBack() throws IOException
	{
		plain = Files.writeString(directory.resolve("plain.txt"), "the text");
		encrypted = directory.resolve("plain.txt.mcrypt");
		AbstractCliTest setup = new AbstractCliTest()
		{
		};
		assertEquals(0, setup.runWithStdin(SECRET + "\n", "encrypt", "-i", plain.toString(), "-o",
			encrypted.toString(), "--passphrase-stdin"), setup.err);
		assertEquals(0,
			setup.runWithStdin(SECRET + "\n", "hash", "--algorithm", "pbkdf2", "--password-stdin"),
			setup.err);
		pbkdf2Hash = setup.out.strip();
	}

	/**
	 * One command that takes a secret: how it is called apart from the secret, the option that took
	 * it as an argument, and its standard input flag
	 */
	record SecretCommand(String name, Supplier<List<String>> call, String argument,
		String stdinFlag) {

		String[] with(final String... more)
		{
			List<String> arguments = new ArrayList<>(call.get());
			arguments.addAll(List.of(more));
			return arguments.toArray(String[]::new);
		}

		@Override
		public String toString()
		{
			return name + " " + argument;
		}
	}

	static Stream<Arguments> commandsThatTakeASecret()
	{
		return Stream.of(
			new SecretCommand("hash", () -> List.of("hash", "--algorithm", "pbkdf2"), "--password",
				"--password-stdin"),
			new SecretCommand("verify", () -> List.of("verify", "--hash", pbkdf2Hash), "--password",
				"--password-stdin"),
			new SecretCommand("checksum", () -> List.of("checksum", "--hmac", plain.toString()),
				"--key", "--key-stdin"),
			new SecretCommand("encrypt",
				() -> List.of("encrypt", "-i", plain.toString(), "-o", fresh("encrypted")),
				"--passphrase", "--passphrase-stdin"),
			new SecretCommand("decrypt",
				() -> List.of("decrypt", "-i", encrypted.toString(), "-o", fresh("decrypted")),
				"--passphrase", "--passphrase-stdin"),
			new SecretCommand("keystore",
				() -> List.of("keystore", "create", "--file", fresh("store") + ".p12"),
				"--password", "--password-stdin"),
			new SecretCommand("share", () -> List.of("share", "split", "-t", "2", "-n", "3"),
				"--secret", "--secret-stdin"))
			.map(Arguments::of);
	}

	private static String fresh(final String name)
	{
		return directory.resolve(name + "-" + FRESH.incrementAndGet()).toString();
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("commandsThatTakeASecret")
	@DisplayName("the option that took the secret as an argument is unknown, and its value is not printed")
	void theArgument_isRefused(final SecretCommand command)
	{
		assertRefused(command.argument(), command.with(command.argument(), SECRET));
	}

	static Stream<Arguments> otherSpellingsOfTheRemovedOptions()
	{
		return commandsThatTakeASecret().map(arguments -> (SecretCommand)arguments.get()[0])
			.flatMap(command -> {
				Stream<Arguments> attached = Stream.of(Arguments.of(command, command.argument(),
					new String[] { command.argument() + "=" + SECRET }));
				if (!List.of("encrypt", "decrypt", "keystore").contains(command.name()))
				{
					return attached;
				}
				return Stream.concat(attached,
					Stream.of(Arguments.of(command, "-p", new String[] { "-p", SECRET }),
						Arguments.of(command, "-p", new String[] { "-p" + SECRET }),
						Arguments.of(command, "-p", new String[] { "-p=" + SECRET }),
						Arguments.of(command, "-p", new String[] { "-p" })));
			});
	}

	@ParameterizedTest(name = "{0}: {1}")
	@MethodSource("otherSpellingsOfTheRemovedOptions")
	@DisplayName("every spelling of a removed option is unknown, and its value is not printed")
	void everySpelling_isRefused(final SecretCommand command, final String option,
		final String[] spelling)
	{
		assertRefused(option, command.with(spelling));
	}

	static Stream<Arguments> removedOptionsBeforeTheSubcommand()
	{
		return Stream.of(Arguments.of("--password", new String[] { "--password", SECRET }),
			Arguments.of("--password", new String[] { "--password=" + SECRET }),
			Arguments.of("-p", new String[] { "-p", SECRET }),
			Arguments.of("-p", new String[] { "-p" + SECRET }));
	}

	/**
	 * The key store password option belonged to the subcommands of {@code keystore}; given to
	 * {@code keystore} itself, before the subcommand, it is a parse error of {@code keystore},
	 * answered like the same option after the subcommand
	 */
	@ParameterizedTest(name = "keystore {0} before create")
	@MethodSource("removedOptionsBeforeTheSubcommand")
	@DisplayName("a removed option given to keystore before its subcommand is unknown, and its value is not printed")
	void aRemovedOptionBeforeTheSubcommand_isRefused(final String option, final String[] spelling)
	{
		List<String> arguments = new ArrayList<>(List.of("keystore"));
		arguments.addAll(List.of(spelling));
		arguments.addAll(List.of("create", "--file", fresh("store") + ".p12"));

		assertRefused(option, arguments.toArray(String[]::new));
	}

	/** No subcommand of {@code share} reads a MAC key, so nothing there can point to its flag */
	@Test
	@DisplayName("an option that no subcommand of the command ever had gets no hint to a flag that is not there")
	void anOptionTheSubcommandsNeverHad_isNotAnsweredAsARemovedOne()
	{
		assertEquals(2, run("share", "--key", "value", "split", "-t", "2", "-n", "3"), err);

		assertTrue(err.startsWith("Unknown options: '--key', 'value'"), err);
		assertFalse(err.contains("--key-stdin"), err);
	}

	/** A removed option is a usage error that names the option and never the value beside it */
	private void assertRefused(final String option, final String[] arguments)
	{
		assertEquals(2, run(arguments), err);

		assertTrue(err.startsWith("Unknown option: '" + option + "'"), err);
		assertFalse((out + err).contains(SECRET), "the value of a removed option was printed");
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("commandsThatTakeASecret")
	@DisplayName("the secret on standard input works without a warning")
	void standardInput_works_withoutAWarning(final SecretCommand command)
	{
		assertEquals(0, runWithStdin(SECRET + "\n", command.with(command.stdinFlag())), err);

		assertFalse(err.contains("warning"), err);
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("commandsThatTakeASecret")
	@DisplayName("without a terminal and without standard input the command refuses and names the way that works")
	void neither_withoutATerminal_refuses(final SecretCommand command)
	{
		assertNotEquals(0, run(command.with()));

		assertTrue(err.contains(command.stdinFlag()) && err.contains("terminal"), err);
		assertFalse(err.contains("pass " + command.argument() + " "), err);
	}

	@Test
	@DisplayName("an empty standard input is refused, it is not an empty secret")
	void emptyStandardInput_isRefused()
	{
		assertNotEquals(0, runWithStdin("", "hash", "--password-stdin"));

		assertTrue(err.contains("standard input"), err);
	}
}
