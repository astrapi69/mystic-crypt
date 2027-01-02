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


import java.io.PrintWriter;
import java.io.StringWriter;

import io.github.astrapi69.mystic.crypt.provider.SecurityProviderSupport;
import picocli.CommandLine;
import picocli.CommandLine.Command;

/**
 * Root command of the mystic-crypt command-line interface. It bundles the individual crypto
 * operations as subcommands (password hashing, key generation, key encapsulation, checksums,
 * DER/PEM conversion, obfuscation, X.509 certificate creation, key store management and Ed25519 /
 * ML-DSA / SLH-DSA signatures), each a thin wrapper over the corresponding mystic-crypt / crypt-*
 * library API.
 * <p>
 * Run without a subcommand it prints the usage help.
 */
@Command(name = "mystic-crypt", mixinStandardHelpOptions = true, //
	versionProvider = ReleaseVersion.class, //
	description = "Command-line access to mystic-crypt: password hashing, key generation, key "
		+ "encapsulation (KEM), checksums, DER/PEM conversion, obfuscation, certificates, "
		+ "key store management, signatures and the state of a release key.", //
	subcommands = { HashCommand.class, VerifyCommand.class, KeygenCommand.class, KemCommand.class,
			ChecksumCommand.class, DerToPemCommand.class, ObfuscateCommand.class,
			DisentangleCommand.class, CertificateCommand.class, KeystoreCommand.class,
			SignCommand.class, VerifySignatureCommand.class, VerifyOpenPgpCommand.class,
			SignOpenPgpCommand.class, EncryptCommand.class, DecryptCommand.class,
			ShareCommand.class, KeyExchangeCommand.class, ConvertCommand.class,
			ReleaseKeyCommand.class, CommandLine.HelpCommand.class })
public class MysticCryptCli implements Runnable
{

	static
	{
		// several algorithms used by the subcommands (post-quantum KEM/signatures, certificate
		// signing) resolve through Bouncy Castle; register it once for the whole CLI, including
		// when
		// subcommands are invoked programmatically through the root command in tests
		SecurityProviderSupport.ensureBouncyCastle();
	}

	/**
	 * Instantiates a new {@link MysticCryptCli}.
	 * <p>
	 * Private on purpose: this class is only the CLI entry point. The single instance the command
	 * line needs is created inside {@link #execute(String...)}; picocli never builds the root
	 * command reflectively, it only builds the subcommands listed in the {@code @Command}
	 * annotation. Clients drive the CLI through {@link #execute(String...)} or
	 * {@link #main(String[])}.
	 */
	private MysticCryptCli()
	{
	}

	@Override
	public void run()
	{
		CommandLine.usage(this, System.out);
	}

	/**
	 * Runs the CLI with the given arguments and returns the exit code, without terminating the JVM.
	 * This is the testable core of {@link #main(String[])}.
	 *
	 * @param args
	 *            the command-line arguments
	 * @return the exit code
	 */
	public static int execute(String... args)
	{
		return harden(new CommandLine(new MysticCryptCli())).execute(args);
	}

	/**
	 * Hardens a command line against arguments someone else chose, which a shell pattern such as
	 * {@code *} hands the command as file names: an argument the command line cannot use is shown
	 * without the control characters it holds, a failure no subcommand handles is one error line,
	 * and no argument is replaced by the content of a file (GHSA-frqm-98qr-67jw,
	 * GHSA-vm3w-xf28-mwg6).
	 * <p>
	 * It sets {@link #answerParseError} for an argument the command line cannot use, which prints
	 * the argument as {@link CliSupport#printable(String)} gives it instead of picocli's answer,
	 * which quotes it with its control characters; {@link #answerFailure} for a failure a
	 * subcommand does not handle itself, one error line instead of a stack trace; and turns
	 * picocli's argument files off, which it reads by default, so an argument that starts with
	 * {@code @} stays that argument instead of bringing in the content of the file it names as
	 * further arguments, options among them.
	 * <p>
	 * Public so that a consumer that builds its own {@link CommandLine} around
	 * {@link MysticCryptCli} is as hard as {@code mystic-crypt} itself. Call it on the root command
	 * line, once its subcommands are added.
	 * <p>
	 * picocli's own tracer writes to standard error past the handlers of a command line, and warns
	 * about an unbalanced quote whenever it splits a value, that is for an option or parameter with
	 * a {@code split} regex or a map type. The commands of {@code mystic-crypt} declare none. A
	 * consumer whose own command declares one and wants none of these warnings turns the tracer off
	 * in its {@code main}, with {@code CommandLine.tracer().setLevel(CommandLine.TraceLevel.OFF)}.
	 *
	 * @param commandLine
	 *            the root command line
	 * @return the same command line
	 */
	public static CommandLine harden(CommandLine commandLine)
	{
		return commandLine.setExecutionExceptionHandler(MysticCryptCli::answerFailure)
			.setParameterExceptionHandler(MysticCryptCli::answerParseError).setExpandAtFiles(false);
	}

	/**
	 * Answers an argument the command line cannot use as picocli does, with the argument shown as
	 * it is written: the reason on one line ({@link CliSupport#printable(String)}), then picocli's
	 * suggestions of a real subcommand or option close to it, or the usage help when there are
	 * none. For an option that took a secret as an argument until 14.0 the reason names the option
	 * only, never what was given with it (#455)
	 *
	 * @param exception
	 *            what picocli could not parse
	 * @param args
	 *            the arguments, unused
	 * @return the exit code the failing command's exit code mapper gives, or its exit code for
	 *         invalid input, 2 unless a consumer changed it, when it has no mapper or the mapper
	 *         fails
	 */
	public static int answerParseError(CommandLine.ParameterException exception, String[] args)
	{
		CommandLine commandLine = exception.getCommandLine();
		PrintWriter err = commandLine.getErr();
		String reason = SecretInput.refusalOfARemovedOption(exception)
			.orElseGet(() -> CliSupport.printable(exception.getMessage()));
		err.println(commandLine.getColorScheme().errorText(reason));
		StringWriter suggestions = new StringWriter();
		if (CommandLine.UnmatchedArgumentException.printSuggestions(exception,
			new PrintWriter(suggestions, true)))
		{
			suggestions.toString().lines().map(CliSupport::printable).forEach(err::println);
		}
		else
		{
			commandLine.usage(err, commandLine.getColorScheme());
		}
		int exitCode = exitCodeOf(exception, err);
		err.flush();
		return exitCode;
	}

	/**
	 * The exit code of a parse error: the failing command's exit code mapper decides when there is
	 * one, as in picocli's own answer. A mapper that fails leaves the exit code for invalid input
	 * and one error line, never its stack trace
	 *
	 * @param exception
	 *            what picocli could not parse
	 * @param err
	 *            where the error line of a failing mapper goes
	 * @return the exit code
	 */
	private static int exitCodeOf(CommandLine.ParameterException exception, PrintWriter err)
	{
		CommandLine commandLine = exception.getCommandLine();
		int onInvalidInput = commandLine.getCommandSpec().exitCodeOnInvalidInput();
		CommandLine.IExitCodeExceptionMapper mapper = commandLine.getExitCodeExceptionMapper();
		if (mapper == null)
		{
			return onInvalidInput;
		}
		try
		{
			return mapper.getExitCode(exception);
		}
		catch (Exception mapperFailure)
		{
			err.println(CliSupport.error("the exit code mapper failed, exit code " + onInvalidInput
				+ ": " + mapperFailure.getMessage()));
			return onInvalidInput;
		}
	}

	/**
	 * Every failure a subcommand does not handle itself becomes one error line and exit code 2, as
	 * the commands that catch their own failures answer already - never a stack trace, and never
	 * exit code 1, which is the code of a domain answer in this command line (verify-signature: 0
	 * valid, 1 invalid, 2 error). One place, so a new command cannot forget it (#294)
	 * <p>
	 * Public so that a consumer that builds its own {@link CommandLine} around
	 * {@link MysticCryptCli} answers failures the way {@code mystic-crypt} itself does (#341);
	 * {@link #harden(CommandLine)} sets it together with {@link #answerParseError}.
	 *
	 * @param exception
	 *            what the subcommand threw
	 * @param commandLine
	 *            the failing command
	 * @param parseResult
	 *            the parsed arguments, unused
	 * @return the exit code 2
	 */
	public static int answerFailure(Exception exception, CommandLine commandLine,
		CommandLine.ParseResult parseResult)
	{
		String reason = exception.getMessage() != null
			? exception.getMessage()
			: exception.getClass().getSimpleName();
		commandLine.getErr().println(CliSupport.error(reason));
		return 2;
	}

	/**
	 * Entry point of the command-line interface. Delegates to {@link #execute(String...)} and turns
	 * its return value into the process exit code, so that shells and scripts can branch on the
	 * result of a subcommand.
	 *
	 * @param args
	 *            the command-line arguments
	 */
	public static void main(String[] args)
	{
		System.exit(execute(args));
	}
}
