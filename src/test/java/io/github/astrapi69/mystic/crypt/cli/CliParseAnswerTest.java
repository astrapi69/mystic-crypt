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

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.ArgSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

/**
 * What the command line answers when it cannot use an argument: picocli's parse errors, their
 * suggestions, and the arguments that start with {@code @}
 */
class CliParseAnswerTest extends AbstractCliTest
{

	/** Stands for the path of a readable file in the arguments of a case */
	private static final String FILE = "{file}";

	/**
	 * An argument with two escape sequences, an operating system command ended by a bell, and
	 * picocli markup
	 */
	private static final String PAYLOAD = "x" + (char)0x1B + "[1A" + (char)0x1B + "[2Ky "
		+ (char)0x1B + "]0;z" + (char)0x07 + "@|bold,red MARK|@";

	/** The same argument as an answer shows it */
	private static final String SHOWN = "x?[1A?[2Ky ?]0;z?@|bold,red MARK|@";

	/**
	 * An argument with further control and format characters: delete, next line, the one-byte
	 * control sequence introducer, a right-to-left override, a first strong isolate, a paragraph
	 * separator and a language tag beyond the basic multilingual plane
	 */
	private static final String MORE = "y" + (char)0x7F + (char)0x85 + (char)0x9B + "2J"
		+ (char)0x202E + (char)0x2068 + (char)0x2029 + new String(Character.toChars(0xE0001)) + "z";

	/** The same argument as an answer shows it, one {@code ?} for each of those characters */
	private static final String MORE_SHOWN = "y???2J????z";

	/**
	 * The control, format, line and paragraph separator characters, apart from the ends of lines
	 */
	private static final Pattern NOT_PRINTABLE = Pattern
		.compile("[\\p{Cc}&&[^\\n\\r\\t]]|[\\p{Cf}\\p{Zl}\\p{Zp}]");

	@TempDir
	Path directory;

	/** A command of a consumer's own, which keeps what it was given */
	@Command(name = "record")
	static class Recorder implements Runnable
	{
		@Option(names = "--level")
		int level;

		@Parameters(arity = "0..*")
		List<String> values = new ArrayList<>();

		@Override
		public void run()
		{
		}
	}

	static Stream<Arguments> argumentsTheCommandLineCannotUse()
	{
		return Stream.of(
			Arguments.of("an unknown option", new String[] { "checksum", "--" + PAYLOAD, FILE },
				"Unknown option: '--" + SHOWN + "'"),
			Arguments.of("an unknown short option",
				new String[] { "checksum", "-" + PAYLOAD, FILE }, SHOWN),
			Arguments.of("an argument no parameter takes",
				new String[] { "checksum", FILE, PAYLOAD },
				"Unmatched argument at index 2: '" + SHOWN + "'"),
			Arguments.of("a value an int option cannot take",
				new String[] { "keygen", "--size", PAYLOAD }, "'" + SHOWN + "'"),
			Arguments.of("a value an enum option cannot take",
				new String[] { "hash", "--algorithm", PAYLOAD, "--password-stdin" },
				"'" + SHOWN + "'"),
			Arguments.of("an unknown subcommand near a real one, with its suggestions",
				new String[] { "checksun" + PAYLOAD, FILE }, "'checksun" + SHOWN + "'"),
			Arguments.of("an unknown option near a real one, with its suggestions",
				new String[] { "checksum", "--hmax" + PAYLOAD, FILE },
				"Unknown option: '--hmax" + SHOWN + "'"),
			Arguments.of("an unknown command to show the help of", new String[] { "help", PAYLOAD },
				"'" + SHOWN + "'"),
			Arguments.of("an argument with control and format characters beyond escape and bell",
				new String[] { "checksum", "--" + MORE, FILE },
				"Unknown option: '--" + MORE_SHOWN + "'"));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("argumentsTheCommandLineCannotUse")
	@DisplayName("a parse error shows the argument as it is written, on exit code 2")
	void parseError_showsTheArgumentAsWritten(String description, String[] arguments,
		String expected) throws IOException
	{
		int exitCode = run(withTheFile(arguments));

		assertEquals(2, exitCode, "a parse error keeps exit code 2: " + err);
		assertTrue(err.contains(expected), "the argument as it is written: " + err);
		assertNoControlCharacters(err);
		assertNoControlCharacters(out);
	}

	@Test
	@DisplayName("a parse error names the real subcommand or option close to the argument")
	void parseError_namesTheSuggestions() throws IOException
	{
		run(withTheFile(new String[] { "checksun" + PAYLOAD, FILE }));
		String subcommand = err;
		run(withTheFile(new String[] { "checksum", "--hmax" + PAYLOAD, FILE }));
		String option = err;

		assertTrue(subcommand.contains("Did you mean: mystic-crypt checksum"),
			"the subcommand suggestion: " + subcommand);
		assertTrue(option.contains("Possible solutions: --hmac"),
			"the option suggestion: " + option);
	}

	@Test
	@DisplayName("a parse error without a suggestion is followed by the usage help")
	void parseError_isFollowedByTheUsageHelp_whenThereIsNoSuggestion() throws IOException
	{
		run(withTheFile(new String[] { "checksum", FILE, PAYLOAD }));

		assertTrue(err.contains("Usage: mystic-crypt checksum"), "the usage help: " + err);
	}

	@Test
	@DisplayName("a consumer's command line, hardened, answers a parse error as mystic-crypt does")
	void harden_answersAParseErrorAsMysticCryptDoes_onAConsumersCommandLine() throws IOException
	{
		StringWriter errBuffer = new StringWriter();
		CommandLine commandLine = MysticCryptCli.harden(new CommandLine(MysticCryptCli.class));
		commandLine.setErr(new PrintWriter(errBuffer, true));

		int exitCode = commandLine
			.execute(withTheFile(new String[] { "checksum", "--" + PAYLOAD, FILE }));

		assertEquals(2, exitCode, "a parse error keeps exit code 2: " + errBuffer);
		assertTrue(errBuffer.toString().contains("Unknown option: '--" + SHOWN + "'"),
			"the argument as it is written: " + errBuffer);
		assertNoControlCharacters(errBuffer.toString());
	}

	@Test
	@DisplayName("a parse error answers with the exit code a consumer's mapper gives it")
	void answerParseError_answersWithTheMappedExitCode_whenAConsumerMapsIt()
	{
		CommandLine commandLine = MysticCryptCli.harden(new CommandLine(MysticCryptCli.class));
		commandLine.setErr(new PrintWriter(new StringWriter(), true));
		commandLine.setExitCodeExceptionMapper(exception -> 7);

		assertEquals(7, commandLine.execute("checksum", "--" + PAYLOAD));
	}

	@Test
	@DisplayName("with colours on, a parse error is coloured and the argument is as it is written")
	void parseError_showsTheArgumentAsWritten_whenColoursAreOn() throws IOException
	{
		String before = System.getProperty("picocli.ansi");
		System.setProperty("picocli.ansi", "true");
		try
		{
			int exitCode = run(withTheFile(new String[] { "checksum", "--" + PAYLOAD, FILE }));

			assertEquals(2, exitCode, "a parse error keeps exit code 2: " + err);
			String withoutColours = err.replaceAll((char)0x1B + "\\[[0-9;]*m", "");
			assertTrue(withoutColours.contains("Unknown option: '--" + SHOWN + "'"),
				"the argument as it is written: " + err);
			assertNoControlCharacters(withoutColours);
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
	@DisplayName("an argument file is not read, so its content reaches no answer")
	void argumentFile_isNotRead_soItsContentReachesNoAnswer() throws IOException
	{
		Path argumentFile = Files.writeString(directory.resolve("args"), "--" + PAYLOAD + "\n",
			StandardCharsets.UTF_8);

		int exitCode = run(withTheFile(new String[] { "checksum", "@" + argumentFile, FILE }));

		assertEquals(2, exitCode, "an argument the command cannot use is exit code 2: " + err);
		assertFalse(err.contains("\tat "), "no stack trace reaches the user: " + err);
		assertFalse(err.contains("Unknown option"),
			"the file's content did not arrive as an option: " + err);
		assertNoControlCharacters(err);
		assertNoControlCharacters(out);
	}

	@Test
	@EnabledOnOs(value = OS.LINUX, disabledReason = "the directory name holds characters Windows refuses")
	@DisplayName("an argument @NAME whose NAME is a directory is an argument as it is written")
	void argument_startingWithAt_isAnArgumentAsWritten_whenItNamesADirectory() throws IOException
	{
		Path unreadable = Files.createDirectory(directory.resolve(PAYLOAD));

		int exitCode = run(withTheFile(new String[] { "checksum", "@" + unreadable, FILE }));

		assertEquals(2, exitCode, "an argument the command cannot use is exit code 2: " + err);
		assertFalse(err.contains("Could not read argument file"), "no file was read: " + err);
		assertFalse(err.contains("\tat "), "no stack trace reaches the user: " + err);
		assertNoControlCharacters(err);
		assertNoControlCharacters(out);
	}

	@Test
	@DisplayName("an argument @NAME stays that argument and does not bring in the content of NAME")
	void argument_startingWithAt_doesNotBringInTheFilesContent() throws IOException
	{
		Path argumentFile = Files.writeString(directory.resolve("args"), "--algorithm=MD5\n",
			StandardCharsets.UTF_8);

		int exitCode = run(withTheFile(new String[] { "checksum", "@" + argumentFile, FILE }));

		assertEquals(2, exitCode, "two files where the command takes one: " + err);
		assertTrue(err.contains("Unmatched argument at index 2"),
			"the argument after @NAME is the one too many: " + err);
		assertFalse(out.contains("MD5 digest of"), "the file's content was not taken: " + out);
	}

	@Test
	@DisplayName("a consumer's command line, hardened, takes an argument @NAME as it is written")
	void harden_takesAnArgumentStartingWithAtAsWritten_onAConsumersCommandLine() throws IOException
	{
		Path argumentFile = Files.writeString(directory.resolve("args"), "--algorithm=MD5\n",
			StandardCharsets.UTF_8);
		StringWriter errBuffer = new StringWriter();
		CommandLine commandLine = MysticCryptCli.harden(new CommandLine(MysticCryptCli.class));
		commandLine.setErr(new PrintWriter(errBuffer, true));

		int exitCode = commandLine
			.execute(withTheFile(new String[] { "checksum", "@" + argumentFile, FILE }));

		assertEquals(2, exitCode, "two files where the command takes one: " + errBuffer);
		assertTrue(errBuffer.toString().contains("Unmatched argument at index 2"),
			"the argument after @NAME is the one too many, so the file's content was not taken: "
				+ errBuffer);
	}

	@Test
	@DisplayName("a consumer's own command, hardened, answers a parse error as mystic-crypt does")
	void harden_answersAParseErrorOfTheConsumersOwnCommand()
	{
		StringWriter errBuffer = new StringWriter();
		CommandLine commandLine = new CommandLine(MysticCryptCli.class);
		commandLine.addSubcommand(new Recorder());
		MysticCryptCli.harden(commandLine);
		commandLine.setErr(new PrintWriter(errBuffer, true));

		int exitCode = commandLine.execute("record", "--level", PAYLOAD);

		assertEquals(2, exitCode, "a parse error keeps exit code 2: " + errBuffer);
		assertTrue(errBuffer.toString().contains("'" + SHOWN + "'"),
			"the argument as it is written: " + errBuffer);
		assertNoControlCharacters(errBuffer.toString());
	}

	@Test
	@DisplayName("a consumer's own command, hardened, gets @NAME, @@NAME and -- @NAME as written")
	void harden_givesArgumentsStartingWithAtAsWritten_toTheConsumersOwnCommand() throws IOException
	{
		Path argumentFile = Files.writeString(directory.resolve("args"), "--level=3\n",
			StandardCharsets.UTF_8);
		Recorder recorder = new Recorder();
		CommandLine commandLine = new CommandLine(MysticCryptCli.class);
		commandLine.addSubcommand(recorder);
		MysticCryptCli.harden(commandLine);
		commandLine.setErr(new PrintWriter(new StringWriter(), true));

		int exitCode = commandLine.execute("record", "@" + argumentFile, "@@x", "--",
			"@" + argumentFile);

		assertEquals(0, exitCode, "every argument is a value of the command");
		assertEquals(List.of("@" + argumentFile, "@@x", "@" + argumentFile), recorder.values,
			"each argument as it was written, @@ not shortened to @");
		assertEquals(0, recorder.level, "the file's content did not arrive as an option");
	}

	@Test
	@DisplayName("a consumer's own command added after harden answers a parse error as "
		+ "mystic-crypt does")
	void harden_answersAParseErrorOfACommandAddedAfterwards()
	{
		StringWriter errBuffer = new StringWriter();
		CommandLine commandLine = hardenedWithACommandAddedAfterwards(new Recorder(), errBuffer);

		int exitCode = commandLine.execute("record", "--level", PAYLOAD);

		assertEquals(2, exitCode, "a parse error keeps exit code 2: " + errBuffer);
		assertTrue(errBuffer.toString().contains("'" + SHOWN + "'"),
			"the argument as it is written: " + errBuffer);
		assertNoControlCharacters(errBuffer.toString());
	}

	@Test
	@DisplayName("a consumer's own command added after harden gets @NAME as written")
	void harden_givesAnArgumentStartingWithAtAsWritten_toACommandAddedAfterwards()
		throws IOException
	{
		Path argumentFile = Files.writeString(directory.resolve("args"), "--level=3\n",
			StandardCharsets.UTF_8);
		Recorder recorder = new Recorder();
		CommandLine commandLine = hardenedWithACommandAddedAfterwards(recorder, new StringWriter());

		int exitCode = commandLine.execute("record", "@" + argumentFile);

		assertEquals(0, exitCode, "the argument is a value of the command");
		assertEquals(List.of("@" + argumentFile), recorder.values,
			"the argument as it was written");
		assertEquals(0, recorder.level, "the file's content did not arrive as an option");
	}

	private static CommandLine hardenedWithACommandAddedAfterwards(Recorder recorder,
		StringWriter errBuffer)
	{
		CommandLine commandLine = MysticCryptCli.harden(new CommandLine(MysticCryptCli.class));
		commandLine.addSubcommand(recorder);
		commandLine.setErr(new PrintWriter(errBuffer, true));
		return commandLine;
	}

	@Test
	@DisplayName("a parse error reaches a consumer's writer that does not flush on its own")
	void answerParseError_flushesItsAnswer_toAWriterThatDoesNotFlushOnItsOwn() throws IOException
	{
		StringWriter errBuffer = new StringWriter();
		CommandLine commandLine = MysticCryptCli.harden(new CommandLine(MysticCryptCli.class));
		commandLine.setErr(new PrintWriter(new BufferedWriter(errBuffer)));

		int exitCode = commandLine
			.execute(withTheFile(new String[] { "checksun" + PAYLOAD, FILE }));

		assertEquals(2, exitCode, "a parse error keeps exit code 2: " + errBuffer);
		assertTrue(errBuffer.toString().contains("Did you mean: mystic-crypt checksum"),
			"the answer with its suggestion reached the writer: " + errBuffer);
	}

	@Test
	@DisplayName("a parse error answers with exit code 2 and no stack trace when the mapper fails")
	void answerParseError_answersWithExitCode2_whenAConsumersMapperFails() throws IOException
	{
		StringWriter errBuffer = new StringWriter();
		CommandLine commandLine = MysticCryptCli.harden(new CommandLine(MysticCryptCli.class));
		commandLine.setErr(new PrintWriter(errBuffer, true));
		commandLine.setExitCodeExceptionMapper(exception -> {
			throw new IllegalStateException("the mapper failed");
		});

		int exitCode = commandLine
			.execute(withTheFile(new String[] { "checksum", "--" + PAYLOAD, FILE }));

		assertEquals(2, exitCode, "the exit code for invalid input: " + errBuffer);
		assertTrue(errBuffer.toString().contains("Unknown option: '--" + SHOWN + "'"),
			"the answer itself: " + errBuffer);
		assertTrue(
			errBuffer.toString()
				.contains("error: the exit code mapper failed, exit code 2: the mapper failed"),
			"one line says the mapper failed: " + errBuffer);
		assertFalse(errBuffer.toString().contains("\tat "),
			"no stack trace reaches the user: " + errBuffer);
	}

	@Test
	@DisplayName("a parse error answers with exit code 2 and no stack trace when the mapper "
		+ "throws a checked exception, as a mapper written in another JVM language can")
	void answerParseError_answersWithExitCode2_whenAConsumersMapperThrowsACheckedException()
		throws IOException
	{
		StringWriter errBuffer = new StringWriter();
		CommandLine commandLine = MysticCryptCli.harden(new CommandLine(MysticCryptCli.class));
		commandLine.setErr(new PrintWriter(errBuffer, true));
		commandLine.setExitCodeExceptionMapper(exception -> {
			throw CliParseAnswerTest.<RuntimeException> unchecked(
				new IOException("the mapper failed on " + exception.getMessage()));
		});

		int exitCode = commandLine
			.execute(withTheFile(new String[] { "checksum", "--" + PAYLOAD, FILE }));

		assertEquals(2, exitCode, "the exit code for invalid input: " + errBuffer);
		assertTrue(
			errBuffer.toString()
				.contains("error: the exit code mapper failed, exit code 2: the mapper failed on"),
			"one line says the mapper failed: " + errBuffer);
		assertFalse(errBuffer.toString().contains("\tat "),
			"no stack trace reaches the user: " + errBuffer);
		assertNoControlCharacters(errBuffer.toString());
	}

	/**
	 * Throws the given exception, checked or not, without declaring it, as code compiled from
	 * another JVM language can
	 */
	@SuppressWarnings("unchecked")
	private static <T extends Throwable> RuntimeException unchecked(Throwable throwable) throws T
	{
		throw (T)throwable;
	}

	@Test
	@DisplayName("no option or parameter of the command line has picocli split its value, by a "
		+ "split regex or into a map's key and value")
	void noArgument_hasPicocliSplitItsValue()
	{
		List<String> splitting = new ArrayList<>();
		collectSplitting(new CommandLine(MysticCryptCli.class), splitting);

		assertEquals(List.of(), splitting,
			"picocli prints a warning of its own for an unbalanced quote in a split value or a "
				+ "map's key=value");
	}

	private static void collectSplitting(CommandLine commandLine, List<String> splitting)
	{
		List<ArgSpec> arguments = commandLine.getCommandSpec().args();
		arguments.stream().filter(CliParseAnswerTest::picocliSplitsItsValue)
			.map(argument -> commandLine.getCommandName() + " " + nameOf(argument))
			.forEach(splitting::add);
		commandLine.getSubcommands().values()
			.forEach(subcommand -> collectSplitting(subcommand, splitting));
	}

	private static boolean picocliSplitsItsValue(ArgSpec argument)
	{
		boolean splitByRegex = !argument.splitRegex().isEmpty();
		boolean splitAsKeyAndValue = argument.typeInfo().isMap()
			&& argument.parameterConsumer() == null;
		return splitByRegex || splitAsKeyAndValue;
	}

	private static String nameOf(ArgSpec argument)
	{
		return argument.isOption()
			? ((CommandLine.Model.OptionSpec)argument).longestName()
			: argument.paramLabel();
	}

	private String[] withTheFile(String[] arguments) throws IOException
	{
		Path file = directory.resolve("ok.txt");
		if (!Files.exists(file))
		{
			Files.writeString(file, "content\n", StandardCharsets.UTF_8);
		}
		return Arrays.stream(arguments).map(argument -> argument.replace(FILE, file.toString()))
			.toArray(String[]::new);
	}

	private static void assertNoControlCharacters(String text)
	{
		assertFalse(NOT_PRINTABLE.matcher(text).find(),
			"no control, format, line or paragraph separator character: " + text);
	}
}
