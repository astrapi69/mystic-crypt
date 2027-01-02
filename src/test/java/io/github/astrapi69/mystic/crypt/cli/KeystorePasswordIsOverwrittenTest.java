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

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.mystic.crypt.provider.SecurityProviderSupport;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * Every {@code keystore} subcommand overwrites the password it read, whether it did its work or
 * refused it
 */
class KeystorePasswordIsOverwrittenTest extends AbstractCliTest
{

	private static final String ALIAS = "alias";

	/**
	 * One call of a subcommand
	 *
	 * @param what
	 *            what the call is about
	 * @param expectedExitCode
	 *            the exit code it ends with
	 * @param ending
	 *            what is typed behind the right password
	 * @param arguments
	 *            the subcommand and its options; {@code DIRECTORY} stands for the directory with
	 *            the files of this test
	 */
	private record Call(String what, int expectedExitCode, String ending, String... arguments) {

		@Override
		public String toString()
		{
			return what;
		}
	}

	@TempDir
	File directory;

	private String password;

	@BeforeAll
	static void registerBouncyCastle()
	{
		SecurityProviderSupport.ensureBouncyCastle();
	}

	@BeforeEach
	void makeAKeyStoreWithOneEntry()
	{
		password = UUID.randomUUID().toString();
		assertEquals(0, keystore(password, "create", "--file", "DIRECTORY/store.p12"), err);
		assertEquals(0, keystore(password, "add-keypair", "--file", "DIRECTORY/store.p12",
			"--alias", ALIAS, "--algorithm", "EC"), err);
		assertEquals(0, keystore(password, "export-cert", "--file", "DIRECTORY/store.p12",
			"--alias", ALIAS, "--out", "DIRECTORY/certificate.pem"), err);
	}

	private static Stream<Call> calls()
	{
		String[] list = { "list", "--file", "DIRECTORY/store.p12" };
		return Stream.of(new Call("list", 0, "", list),
			new Call("list, wrong password", 2, "x", list),
			new Call("create", 0, "", "create", "--file", "DIRECTORY/new.p12"),
			new Call("add-keypair", 0, "", "add-keypair", "--file", "DIRECTORY/store.p12",
				"--alias", "second", "--algorithm", "EC"),
			new Call("add-keypair, the alias is taken", 2, "", "add-keypair", "--file",
				"DIRECTORY/store.p12", "--alias", ALIAS, "--algorithm", "EC"),
			new Call("import-cert", 0, "", "import-cert", "--file", "DIRECTORY/store.p12",
				"--alias", "imported", "--certificate", "DIRECTORY/certificate.pem"),
			new Call("export-cert", 0, "", "export-cert", "--file", "DIRECTORY/store.p12",
				"--alias", ALIAS, "--out", "DIRECTORY/exported.pem"),
			new Call("delete", 0, "", "delete", "--file", "DIRECTORY/store.p12", "--alias", ALIAS),
			new Call("delete, no such alias", 2, "", "delete", "--file", "DIRECTORY/store.p12",
				"--alias", "nobody"));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("calls")
	void thePasswordIsOverwritten(Call call)
	{
		List<Object> overwritten = new ArrayList<>();

		try (SecretCopies.Watch _ = SecretCopies.watch(overwritten::add))
		{
			assertEquals(call.expectedExitCode(),
				keystore(password + call.ending(), call.arguments()), err);
		}

		assertTheCommandOverwroteItsCharacters(overwritten, password + call.ending());
	}

	private int keystore(String typed, String... arguments)
	{
		Stream<String> inThisDirectory = Stream.of(arguments)
			.map(argument -> argument.replace("DIRECTORY", directory.getAbsolutePath()));
		return runWithStdin(typed + "\n",
			Stream.of(Stream.of("keystore"), inThisDirectory, Stream.of("--password-stdin"))
				.flatMap(part -> part).toArray(String[]::new));
	}
}
