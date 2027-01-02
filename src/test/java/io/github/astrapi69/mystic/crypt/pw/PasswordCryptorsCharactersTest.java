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
package io.github.astrapi69.mystic.crypt.pw;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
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
 * Unit tests for the constructors of the password cryptors that take the password as characters: an
 * encryptor and its decryptor understand each other whichever way each one was given the password,
 * and nothing of it is left once they were reset
 */
class PasswordCryptorsCharactersTest
{

	private static final byte[] PLAIN = "what nobody else may read"
		.getBytes(StandardCharsets.UTF_8);

	/** What a cryptor does with bytes, in the directory of a test */
	private interface Operation
	{
		byte[] apply(byte[] input, Path directory) throws Exception;
	}

	/** A cryptor of one of the six classes, and how its password is reset */
	private record Made(Operation operation, Runnable reset) {
	}

	/** Makes a cryptor with a password, given as characters or as a text */
	private interface Maker<P>
	{
		Made with(P password);
	}

	/**
	 * An encryptor and its decryptor
	 *
	 * @param name
	 *            what they work on
	 * @param encryptor
	 *            makes the encryptor with characters
	 * @param decryptor
	 *            makes the decryptor with characters
	 * @param encryptorOfText
	 *            makes the encryptor with a text
	 * @param decryptorOfText
	 *            makes the decryptor with a text
	 */
	private record Pair(String name, Maker<char[]> encryptor, Maker<char[]> decryptor,
		Maker<String> encryptorOfText, Maker<String> decryptorOfText) {

		@Override
		public String toString()
		{
			return name;
		}
	}

	private final List<Object> shown = new ArrayList<>();

	private String password;

	@TempDir
	private Path directory;

	@BeforeEach
	void makeUpAPassword()
	{
		password = UUID.randomUUID().toString();
	}

	@SuppressWarnings("deprecation")
	private static Stream<Pair> pairs()
	{
		return Stream.of(
			new Pair("bytes", given -> made(new PasswordByteEncryptor(given)),
				given -> made(new PasswordByteDecryptor(given)),
				given -> made(new PasswordByteEncryptor(given)),
				given -> made(new PasswordByteDecryptor(given))),
			new Pair("text", given -> made(new PasswordStringEncryptor(given)),
				given -> made(new PasswordStringDecryptor(given)),
				given -> made(new PasswordStringEncryptor(given)),
				given -> made(new PasswordStringDecryptor(given))),
			new Pair("files", given -> made(new PasswordFileEncryptor(given)),
				given -> made(new PasswordFileDecryptor(given, null)),
				given -> made(new PasswordFileEncryptor(given)),
				given -> made(new PasswordFileDecryptor(given, null))));
	}

	private static Made made(final PasswordByteEncryptor encryptor)
	{
		return new Made((plain, _) -> encryptor.encrypt(plain), encryptor::resetPassword);
	}

	private static Made made(final PasswordByteDecryptor decryptor)
	{
		return new Made((encrypted, _) -> decryptor.decrypt(encrypted), decryptor::resetPassword);
	}

	private static Made made(final PasswordStringEncryptor encryptor)
	{
		return new Made((plain, _) -> encryptor.encrypt(new String(plain, StandardCharsets.UTF_8))
			.getBytes(StandardCharsets.UTF_8), encryptor::resetPassword);
	}

	private static Made made(final PasswordStringDecryptor decryptor)
	{
		return new Made(
			(encrypted, _) -> decryptor.decrypt(new String(encrypted, StandardCharsets.UTF_8))
				.getBytes(StandardCharsets.UTF_8),
			decryptor::resetPassword);
	}

	private static Made made(final PasswordFileEncryptor encryptor)
	{
		return new Made(
			(plain,
				directory) -> Files.readAllBytes(encryptor
					.encrypt(Files.write(directory.resolve("plain.txt"), plain).toFile()).toPath()),
			encryptor::resetPassword);
	}

	private static Made made(final PasswordFileDecryptor decryptor)
	{
		return new Made((encrypted, directory) -> Files.readAllBytes(decryptor
			.decrypt(Files.write(directory.resolve("secret.enc"), encrypted).toFile()).toPath()),
			decryptor::resetPassword);
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("pairs")
	@DisplayName("what is encrypted under characters is decrypted under the same characters and under the same text")
	void encryptedUnderCharacters_isDecryptedUnderCharactersAndUnderAText(final Pair pair)
		throws Exception
	{
		byte[] encrypted = pair.encryptor().with(password.toCharArray()).operation().apply(PLAIN,
			directory);

		assertArrayEquals(PLAIN,
			pair.decryptor().with(password.toCharArray()).operation().apply(encrypted, directory));
		assertArrayEquals(PLAIN,
			pair.decryptorOfText().with(password).operation().apply(encrypted, directory));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("pairs")
	@DisplayName("what was encrypted under a text before is decrypted under the same characters")
	void encryptedUnderAText_isDecryptedUnderCharacters(final Pair pair) throws Exception
	{
		byte[] encrypted = pair.encryptorOfText().with(password).operation().apply(PLAIN,
			directory);

		assertArrayEquals(PLAIN,
			pair.decryptor().with(password.toCharArray()).operation().apply(encrypted, directory));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("pairs")
	@DisplayName("the given characters are overwritten, and the cryptor can be used more than once all the same")
	void theGivenCharacters_areOverwrittenAndTheCryptorStaysUsable(final Pair pair) throws Exception
	{
		char[] ofTheEncryptor = password.toCharArray();
		char[] ofTheDecryptor = password.toCharArray();

		Operation encryption = pair.encryptor().with(ofTheEncryptor).operation();
		Operation decryption = pair.decryptor().with(ofTheDecryptor).operation();

		assertArrayEquals(new char[password.length()], ofTheEncryptor);
		assertArrayEquals(new char[password.length()], ofTheDecryptor);
		for (int call = 0; call < 2; call++)
		{
			assertArrayEquals(PLAIN,
				decryption.apply(encryption.apply(PLAIN, directory), directory));
		}
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("pairs")
	@DisplayName("a reset overwrites the password a cryptor keeps, whichever way it was given")
	void aReset_overwritesThePasswordThatIsKept(final Pair pair) throws Exception
	{
		byte[] encrypted = pair.encryptor().with(password.toCharArray()).operation().apply(PLAIN,
			directory);
		List<Made> encryptors = List.of(pair.encryptor().with(password.toCharArray()),
			pair.encryptorOfText().with(password));
		List<Made> decryptors = List.of(pair.decryptor().with(password.toCharArray()),
			pair.decryptorOfText().with(password));

		try (SecretCopies.Watch _ = SecretCopies.watch(shown::add))
		{
			Stream.of(encryptors, decryptors).flatMap(List::stream)
				.forEach(made -> made.reset().run());
		}

		assertEquals(4, EmptiedCharacters.count(shown, password.length()));
		encryptors.forEach(made -> assertThrows(NullPointerException.class,
			() -> made.operation().apply(PLAIN, directory)));
		decryptors.forEach(made -> assertThrows(NullPointerException.class,
			() -> made.operation().apply(encrypted, directory)));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("pairs")
	@DisplayName("no password at all is refused, as characters and as a text")
	void noPasswordAtAll_isRefused(final Pair pair)
	{
		assertThrows(NullPointerException.class, () -> pair.encryptor().with(null));
		assertThrows(NullPointerException.class, () -> pair.decryptor().with(null));
		assertThrows(NullPointerException.class, () -> pair.encryptorOfText().with(null));
		assertThrows(NullPointerException.class, () -> pair.decryptorOfText().with(null));
	}
}
