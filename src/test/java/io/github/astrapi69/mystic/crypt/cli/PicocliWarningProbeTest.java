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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.junit.jupiter.api.Test;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.ArgSpec;
import picocli.CommandLine.Model.OptionSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

/**
 * A probe of the whole command line for the warnings of picocli itself. Every option and every
 * parameter that takes a value is parsed with a value that holds an unbalanced quote, and nothing
 * the tracer of picocli prints may reach standard error. The guard
 * {@code noArgument_hasPicocliSplitItsValue} in {@link CliParseAnswerTest} checks the two ways
 * picocli splits a value and warns about such a quote; this probe checks the answer itself, so a
 * warning picocli prints for another reason, through the same tracer that no handler of the command
 * line reaches, is caught as well.
 * <p>
 * The arguments are parsed, not executed: the tracer prints while picocli parses, and a command run
 * with them could write a file named after a value into the working directory.
 */
class PicocliWarningProbeTest
{

	/** The values the probe gives: an unbalanced quote alone, and as the value of a key=value */
	private static final List<String> VALUES = List.of("\"x", "k=\"x");

	/** How the tracer begins a warning */
	private static final String WARNING = "[picocli WARN]";

	@Test
	void noArgumentOfTheCommandLine_getsAPicocliWarningForAnUnbalancedQuote()
	{
		assertTrue(CommandLine.tracer().isWarn(),
			"the probe needs the tracer at WARN or above, as a user has it; it is at "
				+ CommandLine.tracer().getLevel());

		List<String> warned = probe(MysticCryptCli.harden(new CommandLine(MysticCryptCli.class)));

		assertEquals(List.of(), warned, "picocli warned for these arguments");
	}

	/**
	 * The probe sees a warning where picocli prints one, so its empty answer above is a finding and
	 * not a probe that cannot see
	 */
	@Test
	void theProbe_seesTheWarningOfAnOptionAndAParameterThatPicocliSplits()
	{
		List<String> warned = probe(new CommandLine(new Splitting()));

		assertEquals(List.of("splitting --list \"x", "splitting --list k=\"x",
			"splitting <items> \"x", "splitting <items> k=\"x"), warned);
	}

	/** A command whose option and parameter picocli splits, and so warns about */
	@Command(name = "splitting")
	static class Splitting implements Runnable
	{
		@Option(names = "--list", split = ",")
		List<String> list = new ArrayList<>();

		@Parameters(paramLabel = "<items>", split = ",")
		List<String> items = new ArrayList<>();

		@Override
		public void run()
		{
		}
	}

	/**
	 * Parses every option and parameter that takes a value, of the command line and of each
	 * subcommand, with each of the values, and names those for which the tracer warned
	 *
	 * @param root
	 *            the root command line
	 * @return the command, the argument and the value of every parse that drew a warning
	 */
	private static List<String> probe(CommandLine root)
	{
		List<String> warned = new ArrayList<>();
		probe(root, root, new ArrayList<>(), warned);
		return warned;
	}

	private static void probe(CommandLine root, CommandLine command, List<String> path,
		List<String> warned)
	{
		for (ArgSpec argument : command.getCommandSpec().args())
		{
			if (argument.arity().max() < 1)
			{
				continue;
			}
			for (String value : VALUES)
			{
				List<String> arguments = new ArrayList<>(path);
				arguments.addAll(argumentsGiving(command, argument, value));
				if (warns(root, arguments))
				{
					warned.add(String.join(" ", command.getCommandName(), nameOf(argument), value));
				}
			}
		}
		command.getSubcommands().forEach((name, subcommand) -> {
			List<String> subcommandPath = new ArrayList<>(path);
			subcommandPath.add(name);
			probe(root, subcommand, subcommandPath, warned);
		});
	}

	/**
	 * The arguments that give the value to the option, or to the parameter: a parameter gets it in
	 * every position, so the parameters before it are filled as well
	 */
	private static List<String> argumentsGiving(CommandLine command, ArgSpec argument, String value)
	{
		if (argument.isOption())
		{
			return List.of(((OptionSpec)argument).longestName(), value);
		}
		return Collections.nCopies(command.getCommandSpec().positionalParameters().size(), value);
	}

	/** Whether parsing the arguments makes the tracer print a warning */
	private static boolean warns(CommandLine root, List<String> arguments)
	{
		PrintStream originalErr = System.err;
		ByteArrayOutputStream errBuffer = new ByteArrayOutputStream();
		System.setErr(new PrintStream(errBuffer, true, StandardCharsets.UTF_8));
		try
		{
			root.parseArgs(arguments.toArray(String[]::new));
		}
		catch (CommandLine.ParameterException notUsable)
		{
			// a value the command cannot use is answered by its handler when the command line
			// runs; the probe looks only at what the tracer printed on the way
		}
		finally
		{
			System.setErr(originalErr);
		}
		return errBuffer.toString(StandardCharsets.UTF_8).contains(WARNING);
	}

	private static String nameOf(ArgSpec argument)
	{
		return argument.isOption() ? ((OptionSpec)argument).longestName() : argument.paramLabel();
	}
}
