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

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import picocli.CommandLine;

/**
 * {@code --version} names the version of mystic-crypt that answers, for the root command and for
 * every command below it. It said "mystic-crypt CLI 1.0" in every release, and a command below the
 * root printed an empty line.
 */
class VersionOptionTest extends AbstractCliTest
{

	/** picocli's own help command, which takes no version option */
	private static final String PICOCLI_HELP = "help";

	@ParameterizedTest(name = "mystic-crypt {0} {1}")
	@MethodSource("everyCommandWithBothSpellings")
	void everyCommandNamesTheVersionThatAnswers(String command, String versionOption)
		throws IOException
	{
		String[] arguments = Stream.concat(words(command), Stream.of(versionOption))
			.toArray(String[]::new);

		int exitCode = run(arguments);

		assertEquals("", err);
		assertEquals("mystic-crypt " + versionOfThisBuild() + System.lineSeparator(), out);
		assertEquals(0, exitCode);
	}

	@Test
	void theCommandsAreTheOnesBelowTheRootAtEveryDepth()
	{
		List<String> commands = everyCommand();

		assertEquals(1, commands.stream().filter(String::isEmpty).count(), "the root itself");
		assertEquals(1, commands.stream().filter("release-key extend-subkey"::equals).count(),
			"a command below a command");
		assertEquals(commands.size(), commands.stream().distinct().count());
	}

	static Stream<Arguments> everyCommandWithBothSpellings()
	{
		return everyCommand().stream().flatMap(command -> Stream.of("--version", "-V")
			.map(spelling -> Arguments.of(command, spelling)));
	}

	private static List<String> everyCommand()
	{
		return andThoseBelow("", new CommandLine(MysticCryptCli.class)).toList();
	}

	private static Stream<String> andThoseBelow(String path, CommandLine command)
	{
		return Stream.concat(Stream.of(path),
			command.getSubcommands().entrySet().stream()
				.filter(below -> !PICOCLI_HELP.equals(below.getKey()))
				.flatMap(below -> below(path, below)));
	}

	private static Stream<String> below(String path, Map.Entry<String, CommandLine> below)
	{
		return andThoseBelow((path + " " + below.getKey()).strip(), below.getValue());
	}

	private static Stream<String> words(String command)
	{
		return Stream.of(command.split(" ")).filter(word -> !word.isEmpty());
	}

	private static String versionOfThisBuild() throws IOException
	{
		Properties properties = new Properties();
		try (InputStream input = Files.newInputStream(Path.of("gradle.properties")))
		{
			properties.load(input);
		}
		return properties.getProperty("projectVersion");
	}
}
