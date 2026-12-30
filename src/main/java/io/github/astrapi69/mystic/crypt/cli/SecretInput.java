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

import java.io.Console;
import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import io.github.astrapi69.mystic.crypt.secret.SecretBuffers;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;
import picocli.CommandLine;
import picocli.CommandLine.Model.CommandSpec;

/**
 * Where a command gets a secret from (#214, rule in library-first.md): the first line of standard
 * input, or a prompt in a terminal that does not echo what is typed. No command takes a secret as
 * an argument: an argument is visible to every process on the machine and lands in shell history.
 * The options that did were removed in 14.0 (#455).
 *
 * @param stdinFlag
 *            the option that reads standard input, for example {@code --password-stdin}
 * @param what
 *            what the secret is, for example {@code password}
 */
record SecretInput(String stdinFlag, String what) {

	/** The password of {@code hash} and {@code verify} */
	static final SecretInput PASSWORD = new SecretInput("--password-stdin", "password");

	/** The passphrase of {@code encrypt} and {@code decrypt} */
	static final SecretInput PASSPHRASE = new SecretInput("--passphrase-stdin", "passphrase");

	/** The key store password of {@code keystore} */
	static final SecretInput KEY_STORE_PASSWORD = new SecretInput("--password-stdin",
		"key store password");

	/** The MAC key of {@code checksum --hmac} */
	static final SecretInput MAC_KEY = new SecretInput("--key-stdin", "MAC key");

	/** The secret of {@code share split} */
	static final SecretInput SHARED_SECRET = new SecretInput("--secret-stdin", "secret");

	/**
	 * The spellings of the options that took a secret as an argument until 14.0, by the standard
	 * input flag of the commands that had them. A list, not a map: {@code -p} was the short name of
	 * both the password and the passphrase, and the first entry that matches gives the answer, so
	 * the order has to be the same in every run
	 */
	private static final List<Map.Entry<String, List<String>>> REMOVED_OPTIONS = List.of(
		Map.entry(PASSWORD.stdinFlag(), List.of("--password", "-p")),
		Map.entry(PASSPHRASE.stdinFlag(), List.of("--passphrase", "-p")),
		Map.entry(MAC_KEY.stdinFlag(), List.of("--key")),
		Map.entry(SHARED_SECRET.stdinFlag(), List.of("--secret")));

	/**
	 * The answer to a parse error caused by an option that took a secret as an argument until 14.0.
	 * picocli's own message quotes every argument it could not use, so it would write the secret of
	 * a script made for 13.x into its log; this one names the option and nothing beside it. It
	 * answers the command that reads the secret and every command above it, since an option given
	 * before the subcommand, as in {@code keystore --password VALUE create}, is a parse error of
	 * the command above
	 *
	 * @param exception
	 *            what picocli could not parse
	 * @return the message, empty when the parse error has another cause
	 */
	static Optional<String> refusalOfARemovedOption(final CommandLine.ParameterException exception)
	{
		if (!(exception instanceof CommandLine.UnmatchedArgumentException unmatched))
		{
			return Optional.empty();
		}
		CommandSpec command = exception.getCommandLine().getCommandSpec();
		for (Map.Entry<String, List<String>> removed : REMOVED_OPTIONS)
		{
			if (!readsFromStandardInput(command, removed.getKey()))
			{
				continue;
			}
			for (String option : removed.getValue())
			{
				if (unmatched.getUnmatched().stream()
					.anyMatch(argument -> isSpellingOf(argument, option)))
				{
					return Optional.of("Unknown option: '" + option
						+ "'. No command takes a secret as an argument, so what was given with it "
						+ "is not shown: use " + removed.getKey()
						+ ", or run in a terminal to be asked.");
				}
			}
		}
		return Optional.empty();
	}

	/**
	 * Whether the command or one of its subcommands, at any depth, has the standard input flag
	 *
	 * @param command
	 *            the command picocli could not parse
	 * @param stdinFlag
	 *            the flag, for example {@code --password-stdin}
	 * @return true when the command or a subcommand has it
	 */
	private static boolean readsFromStandardInput(final CommandSpec command, final String stdinFlag)
	{
		return command.findOption(stdinFlag) != null || command.subcommands().values().stream()
			.anyMatch(subcommand -> readsFromStandardInput(subcommand.getCommandSpec(), stdinFlag));
	}

	/** A short option also takes its value attached to it, as in {@code -pVALUE} */
	private static boolean isSpellingOf(final String argument, final String option)
	{
		boolean isShortOption = !option.startsWith("--");
		return isShortOption
			? argument.startsWith(option)
			: argument.equals(option) || argument.startsWith(option + "=");
	}

	/**
	 * The secret, from standard input or from a prompt in a terminal
	 *
	 * @param fromStandardInput
	 *            whether the standard input flag was given
	 * @return the secret
	 * @throws IllegalArgumentException
	 *             when standard input is empty, or the flag was not given and there is no terminal
	 *             to ask in
	 */
	char[] resolve(final boolean fromStandardInput)
	{
		return resolve(fromStandardInput, terminal(), Console::readPassword);
	}

	/**
	 * The secret, from standard input or from a prompt in the given terminal. The terminal is a
	 * type parameter so that a test can hand in one of its own: the JVM that runs the tests has
	 * none
	 *
	 * @param <T>
	 *            the type of the terminal
	 * @param fromStandardInput
	 *            whether the standard input flag was given
	 * @param terminal
	 *            the terminal to ask in, null when there is none
	 * @param prompt
	 *            how the terminal is asked without echoing
	 * @return the secret
	 * @throws IllegalArgumentException
	 *             when standard input is empty, or the flag was not given and there is no terminal
	 *             to ask in
	 */
	<T> char[] resolve(final boolean fromStandardInput, final T terminal,
		final HiddenPrompt<T> prompt)
	{
		if (fromStandardInput)
		{
			return firstLineOfStandardInput();
		}
		if (terminal == null)
		{
			throw new IllegalArgumentException("a " + what + " is required: pass " + stdinFlag
				+ ", or run in a terminal to be asked for it");
		}
		return Optional.ofNullable(prompt.ask(terminal, "%s: ", what)).orElseThrow(
			() -> new IllegalArgumentException("no " + what + " was typed in the terminal"));
	}

	/**
	 * A secret that is new and that nothing can check, a passphrase something is protected with for
	 * one: a terminal asks for it twice, since a mistyped one would lock out whoever chose it.
	 * Standard input gives it on a line of its own, the next one after what was read before
	 *
	 * @param fromStandardInput
	 *            whether the standard input flag was given
	 * @return the secret
	 * @throws IllegalArgumentException
	 *             when standard input holds no further line, the flag was not given and there is no
	 *             terminal to ask in, or the two answers differ
	 */
	char[] resolveNew(final boolean fromStandardInput)
	{
		return resolveNew(fromStandardInput, terminal(), Console::readPassword);
	}

	/**
	 * A new secret as {@link #resolveNew(boolean)} takes it, from standard input or from the given
	 * terminal
	 *
	 * @param <T>
	 *            the type of the terminal
	 * @param fromStandardInput
	 *            whether the standard input flag was given
	 * @param terminal
	 *            the terminal to ask in, null when there is none
	 * @param prompt
	 *            how the terminal is asked without echoing
	 * @return the secret
	 */
	<T> char[] resolveNew(final boolean fromStandardInput, final T terminal,
		final HiddenPrompt<T> prompt)
	{
		char[] secret = resolve(fromStandardInput, terminal, prompt);
		if (fromStandardInput)
		{
			// the line before may have ended in a carriage return and a line feed, of which only
			// the first is read with it: what is left of it then reads as an empty line
			return secret.length == 0 ? firstLineOfStandardInput() : secret;
		}
		try (SecretCopies copies = SecretCopies.open())
		{
			char[] repeated = copies.hold(
				new SecretInput(stdinFlag, what + ", again").resolve(false, terminal, prompt));
			if (!Arrays.equals(secret, repeated))
			{
				throw new IllegalArgumentException("the two answers for the " + what + " differ");
			}
			return secret;
		}
		catch (IllegalArgumentException refused)
		{
			SecretBuffers.wipe(secret);
			throw refused;
		}
	}

	/**
	 * The secret as text, for the commands whose library call takes a string
	 *
	 * @param fromStandardInput
	 *            whether the standard input flag was given
	 * @return the secret
	 */
	String resolveText(final boolean fromStandardInput)
	{
		return new String(resolve(fromStandardInput));
	}

	private char[] firstLineOfStandardInput()
	{
		try
		{
			char[] line = InputLimit.ofThisJvm().firstLine(System.in, "standard input");
			if (line == null)
			{
				throw new IllegalArgumentException(
					"no " + what + " was provided on standard input");
			}
			return line;
		}
		catch (IOException exception)
		{
			throw new IllegalArgumentException(
				"could not read the " + what + " from standard input: " + exception.getMessage(),
				exception);
		}
	}

	/**
	 * The terminal of this JVM, null when it has none - a pipe, a test, a CI job. Since JDK 22
	 * {@link System#console()} alone is no longer a sign of one
	 */
	private static Console terminal()
	{
		return Optional.ofNullable(System.console()).filter(Console::isTerminal).orElse(null);
	}

	/**
	 * Asks a terminal for a line without echoing it, as
	 * {@link Console#readPassword(String, Object...)} does
	 *
	 * @param <T>
	 *            the type of the terminal
	 */
	@FunctionalInterface
	interface HiddenPrompt<T>
	{
		/**
		 * Shows the formatted prompt and reads what is typed, without echoing it
		 *
		 * @param terminal
		 *            the terminal to ask in
		 * @param format
		 *            the prompt's format string
		 * @param args
		 *            the prompt's arguments
		 * @return what was typed
		 */
		char[] ask(T terminal, String format, Object... args);
	}
}
