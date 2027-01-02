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
package io.github.astrapi69.mystic.crypt.ssl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.mystic.crypt.secret.EmptiedCharacters;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * Unit tests for what {@link KeystoreVerifier} leaves of a password: the characters it makes of a
 * text are overwritten, and the ones it is given stay as they are
 */
class KeystoreVerifierCharactersTest
{

	private static final String TYPE = "PKCS12";

	private static final String[] TYPES = { "JKS", TYPE };

	/** Checks a file with a password, which is given as characters or as a text */
	private interface Check<P>
	{
		boolean of(File file, P password);
	}

	/**
	 * A method that takes characters and the one that takes a text
	 *
	 * @param name
	 *            what they take besides the password
	 * @param characters
	 *            checks with characters
	 * @param text
	 *            checks with a text
	 */
	private record Pair(String name, Check<char[]> characters, Check<String> text) {

		@Override
		public String toString()
		{
			return name;
		}
	}

	private final List<Object> shown = new ArrayList<>();

	private String password;

	private File keyStoreFile;

	@BeforeEach
	void aKeyStoreWithAPassword(@TempDir final Path directory) throws Exception
	{
		password = UUID.randomUUID().toString();
		keyStoreFile = directory.resolve("store.p12").toFile();
		KeyStore keyStore = KeyStore.getInstance(TYPE);
		keyStore.load(null, null);
		try (OutputStream out = Files.newOutputStream(keyStoreFile.toPath()))
		{
			keyStore.store(out, password.toCharArray());
		}
	}

	@SuppressWarnings("deprecation")
	private static Stream<Pair> pairs()
	{
		return Stream.of(
			new Pair("a path",
				(file, given) -> KeystoreVerifier.isKeystoreFile(file.getPath(), given),
				(file, given) -> KeystoreVerifier.isKeystoreFile(file.getPath(), given)),
			new Pair("a path and a type",
				(file, given) -> KeystoreVerifier.isKeystoreFile(file.getPath(), given, TYPE),
				(file, given) -> KeystoreVerifier.isKeystoreFile(file.getPath(), given, TYPE)),
			new Pair("a path and types",
				(file, given) -> KeystoreVerifier.isKeystoreFile(file.getPath(), given, TYPES),
				(file, given) -> KeystoreVerifier.isKeystoreFile(file.getPath(), given, TYPES)),
			new Pair("a file", KeystoreVerifier::isKeystoreFile, KeystoreVerifier::isKeystoreFile),
			new Pair("a file and a type",
				(file, given) -> KeystoreVerifier.isKeystoreFile(file, given, TYPE),
				(file, given) -> KeystoreVerifier.isKeystoreFile(file, given, TYPE)),
			new Pair("a file and types",
				(file, given) -> KeystoreVerifier.isKeystoreFile(file, given, TYPES),
				(file, given) -> KeystoreVerifier.isKeystoreFile(file, given, TYPES)));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("pairs")
	@DisplayName("characters and a text get the same answer, and the given characters are left as they are")
	void charactersAndAText_getTheSameAnswer(final Pair pair)
	{
		char[] given = password.toCharArray();

		assertTrue(pair.characters().of(keyStoreFile, given));
		assertTrue(pair.text().of(keyStoreFile, password));
		assertFalse(pair.characters().of(keyStoreFile, (password + "x").toCharArray()));
		assertFalse(pair.text().of(keyStoreFile, password + "x"));
		assertArrayEquals(password.toCharArray(), given);
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("pairs")
	@DisplayName("the characters made of a text are overwritten")
	void theCharactersMadeOfAText_areOverwritten(final Pair pair)
	{
		try (SecretCopies.Watch _ = SecretCopies.watch(shown::add))
		{
			pair.text().of(keyStoreFile, password);
		}

		assertEquals(1, EmptiedCharacters.count(shown, password.length()));
	}
}
