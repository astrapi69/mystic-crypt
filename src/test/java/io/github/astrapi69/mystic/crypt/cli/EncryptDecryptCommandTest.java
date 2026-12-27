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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Duration;
import java.util.Base64;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.mystic.crypt.pw.PassphraseCryptor;
import io.github.astrapi69.mystic.crypt.pw.PassphraseEnvelope;
import io.github.astrapi69.mystic.crypt.pw.WindowFixtures;

/**
 * Unit tests for the {@code encrypt} and {@code decrypt} subcommands, driven through the real
 * command line against real files.
 */
class EncryptDecryptCommandTest extends AbstractCliTest
{

	/**
	 * The marker {@code encrypt} writes since #160, through PassphraseFileFormat.seal since 14.0
	 */
	private static final byte[] MCFILE = "MCFILE".getBytes(StandardCharsets.US_ASCII);

	@Test
	void aFileSurvivesTheRoundTripByteForByte(@TempDir File tempDir) throws IOException
	{
		File plain = new File(tempDir, "plain.txt");
		File encrypted = new File(tempDir, "plain.enc");
		File back = new File(tempDir, "back.txt");
		byte[] original = "the contents of a file\nwith two lines\n"
			.getBytes(StandardCharsets.UTF_8);
		Files.write(plain.toPath(), original);

		assertEquals(0, runWithStdin(PASSPHRASE + "\n", "encrypt", "-i", plain.getPath(), "-o",
			encrypted.getPath(), "--passphrase-stdin"));
		assertTrue(PassphraseEnvelope.hasMagic(Files.readAllBytes(encrypted.toPath()), MCFILE),
			"the written file must carry the MCFILE marker (#160)");
		assertFalse(new String(Files.readAllBytes(encrypted.toPath()), StandardCharsets.UTF_8)
			.contains("with two lines"), "the plaintext must not survive in the output");

		assertEquals(0, runWithStdin(PASSPHRASE + "\n", "decrypt", "-i", encrypted.getPath(), "-o",
			back.getPath(), "--passphrase-stdin"));
		assertArrayEquals(original, Files.readAllBytes(back.toPath()));
	}

	/**
	 * Files in the released MCRYPT layout exist - written by this command since 13.2, and by
	 * lethenon 0.1.0 - so decrypt keeps reading them. And reading is all it does: a migration is an
	 * action of the user, not a side effect of reading (#160)
	 */
	@Test
	void aFileInTheReleasedLayoutStillOpensAndIsNotRewritten(@TempDir File tempDir) throws Exception
	{
		File old = new File(tempDir, "written-by-13.3.enc");
		File back = new File(tempDir, "back.txt");
		byte[] original = "encrypted before MCFILE existed".getBytes(StandardCharsets.UTF_8);
		Files.write(old.toPath(), PassphraseCryptor.encrypt(PASSPHRASE.toCharArray(), original));
		byte[] onDiskBefore = Files.readAllBytes(old.toPath());

		assertEquals(0, runWithStdin(PASSPHRASE + "\n", "decrypt", "-i", old.getPath(), "-o",
			back.getPath(), "--passphrase-stdin"));

		assertArrayEquals(original, Files.readAllBytes(back.toPath()));
		assertArrayEquals(onDiskBefore, Files.readAllBytes(old.toPath()),
			"opening an old file must leave it byte for byte as it was");
	}

	@Test
	void aWrongPassphraseOnAFileInTheReleasedLayoutIsStillTheNegativeAnswer(@TempDir File tempDir)
		throws Exception
	{
		File old = new File(tempDir, "written-by-13.3.enc");
		Files.write(old.toPath(), PassphraseCryptor.encrypt(PASSPHRASE.toCharArray(),
			"x".getBytes(StandardCharsets.UTF_8)));

		assertEquals(1, runWithStdin(PASSPHRASE + "-wrong\n", "decrypt", "-i", old.getPath(),
			"--passphrase-stdin"));
	}

	@Test
	void whatEncryptWritesIsNoLongerTheReleasedLayout()
	{
		assertEquals(0,
			runWithStdin(PASSPHRASE + "\n", "encrypt", "--text", "new", "--passphrase-stdin"));

		assertFalse(PassphraseCryptor.isEncrypted(Base64.getDecoder().decode(out.trim())),
			"encrypt writes only the general envelope from now on (#160)");
	}

	@Test
	void textIsPrintedAsBase64AndComesBackAsTheSameText()
	{
		assertEquals(0, runWithStdin(PASSPHRASE + "\n", "encrypt", "--text", "hello over the wire",
			"--passphrase-stdin"));
		String base64 = out.trim();
		assertTrue(PassphraseEnvelope.hasMagic(Base64.getDecoder().decode(base64), MCFILE),
			"the printed text must be the base64 of an MCFILE blob, but was: '" + base64 + "'");

		assertEquals(0,
			runWithStdin(PASSPHRASE + "\n", "decrypt", "--text", base64, "--passphrase-stdin"));
		assertEquals("hello over the wire", out.trim());
	}

	@Test
	void theTextAndThePassphraseEachComeThroughStandardInput(@TempDir File tempDir)
		throws IOException
	{
		File passphraseFile = new File(tempDir, "passphrase");
		Files.writeString(passphraseFile.toPath(), PASSPHRASE + "\n");

		assertEquals(0, runWithStdin("from stdin\n", "encrypt", "--text-stdin", "--passphrase-file",
			passphraseFile.getPath()), err);
		String base64 = out.trim();

		assertEquals(0,
			runWithStdin(PASSPHRASE + "\n", "decrypt", "--text", base64, "--passphrase-stdin"),
			err);
		assertEquals("from stdin", out.trim());
	}

	@Test
	void aWrongPassphraseIsTheNegativeAnswerAndExitsWithOne(@TempDir File tempDir)
		throws IOException
	{
		File plain = new File(tempDir, "plain.txt");
		File encrypted = new File(tempDir, "plain.enc");
		Files.writeString(plain.toPath(), "secret");
		assertEquals(0, runWithStdin(PASSPHRASE + "\n", "encrypt", "-i", plain.getPath(), "-o",
			encrypted.getPath(), "--passphrase-stdin"));

		int exitCode = runWithStdin(PASSPHRASE + "-wrong\n", "decrypt", "-i", encrypted.getPath(),
			"--passphrase-stdin");

		assertEquals(1, exitCode,
			"a wrong passphrase is the negative answer, not a tool error, but exit code was "
				+ exitCode + " and stderr was: '" + err + "'");
		assertFalse(out.contains("secret"), "nothing of the plaintext may be printed");
		// the reason itself, not only something on stderr (#227)
		assertTrue(err.contains("the passphrase is wrong or the data was altered"),
			"the failure must be explained on stderr, but stderr was: '" + err + "'");
	}

	@Test
	void alteredCiphertextIsRejectedRatherThanDecryptedIntoRubbish(@TempDir File tempDir)
		throws IOException
	{
		File plain = new File(tempDir, "plain.txt");
		File encrypted = new File(tempDir, "plain.enc");
		Files.writeString(plain.toPath(), "do not tamper");
		assertEquals(0, runWithStdin(PASSPHRASE + "\n", "encrypt", "-i", plain.getPath(), "-o",
			encrypted.getPath(), "--passphrase-stdin"));

		byte[] tampered = Files.readAllBytes(encrypted.toPath());
		tampered[tampered.length - 1] ^= 0x01;
		Files.write(encrypted.toPath(), tampered);

		assertEquals(1, runWithStdin(PASSPHRASE + "\n", "decrypt", "-i", encrypted.getPath(),
			"--passphrase-stdin"));
	}

	@Test
	void aTextWhoseHeaderRecordsMoreIterationsThanTheFormatAllows_isAToolErrorAtOnce()
	{
		byte[] salt = new byte[PassphraseEnvelope.SALT_LENGTH];
		java.util.Arrays.fill(salt, (byte)9);
		byte[] content = ByteBuffer.allocate(MCFILE.length + salt.length + Integer.BYTES + 32)
			.put(MCFILE).put(salt).putInt(Integer.MAX_VALUE).array();
		String base64 = Base64.getEncoder().encodeToString(content);

		int exitCode = assertTimeoutPreemptively(Duration.ofSeconds(10),
			() -> runWithStdin(PASSPHRASE + "\n", "decrypt", "--text", base64,
				"--passphrase-stdin"));

		assertEquals(2, exitCode,
			"an input of the wrong kind is an error, stderr was: '" + err + "'");
		assertTrue(err.contains(String.valueOf(PassphraseEnvelope.MAXIMUM_ITERATIONS)),
			"the message must name the bound, but was: '" + err + "'");
	}

	@Test
	void aFileThatIsNotEncryptedAtAllIsAToolErrorNotANegativeAnswer(@TempDir File tempDir)
		throws IOException
	{
		File plain = new File(tempDir, "not-encrypted.txt");
		Files.writeString(plain.toPath(), "just a text file");

		int exitCode = runWithStdin(PASSPHRASE + "\n", "decrypt", "-i", plain.getPath(),
			"--passphrase-stdin");

		assertEquals(2, exitCode,
			"an input of the wrong kind is an error, stderr was: '" + err + "'");
		assertTrue(err.contains("marker"),
			"the message must say what was expected, but was: '" + err + "'");
	}

	@Test
	void bothStandardInputOptionsTogetherAreRefusedWithAnExplanation()
	{
		int exitCode = runWithStdin("something\n", "encrypt", "--text-stdin", "--passphrase-stdin");

		assertEquals(2, exitCode);
		assertTrue(err.contains("--text-stdin") && err.contains("--passphrase-stdin"),
			"the message must name both options, but was: '" + err + "'");
		assertTrue(err.contains("--passphrase-file"),
			"the message must name the way out (#291), but was: '" + err + "'");
	}

	/** the data of {@code --in -} and the passphrase want the same standard input */
	@ParameterizedTest
	@ValueSource(strings = { "encrypt", "decrypt" })
	void aFileFromStandardInputAndThePassphraseFromItAreRefusedTogether(String command,
		@TempDir File tempDir)
	{
		File target = new File(tempDir, "never-written");

		int exitCode = runWithStdin(PASSPHRASE + "\nsomething\n", command, "--in", "-", "--out",
			target.getAbsolutePath(), "--passphrase-stdin");

		assertEquals(2, exitCode);
		assertTrue(
			err.contains("--in - and --passphrase-stdin both read standard input")
				&& err.contains("--passphrase-file"),
			"the message must name both options and the way out, but was: " + err);
		assertFalse(target.exists(), "nothing may be written");
	}

	@Test
	void pipedTextWithAPassphraseFileEncryptsAndDecryptsBack(@TempDir File tempDir)
		throws IOException
	{
		File passphraseFile = new File(tempDir, "passphrase");
		Files.writeString(passphraseFile.toPath(), "the file pass\nsecond line is not read\n");

		assertEquals(0, runWithStdin("from a pipe\n", "encrypt", "--text-stdin",
			"--passphrase-file", passphraseFile.getPath()), err);
		String base64 = out.trim();

		assertEquals(0,
			run("decrypt", "--text", base64, "--passphrase-file", passphraseFile.getPath()), err);
		assertEquals("from a pipe", out.trim());
	}

	/**
	 * The round trip above passes with any passphrase both sides agree on, the empty one included:
	 * a null from the file reader is taken as an empty passphrase by the key derivation. Opening
	 * with the same passphrase from another source proves the file's first line is what sealed it
	 */
	@Test
	void aTextSealedWithAPassphraseFileOpensWithThatPassphraseFromStandardInput(
		@TempDir File tempDir) throws IOException
	{
		File passphraseFile = new File(tempDir, "passphrase");
		Files.writeString(passphraseFile.toPath(), "the file pass\nsecond line is not read\n");

		assertEquals(0, run("encrypt", "--text", "sealed through a file", "--passphrase-file",
			passphraseFile.getPath()), err);
		String base64 = out.trim();

		assertEquals(0,
			runWithStdin("the file pass\n", "decrypt", "--text", base64, "--passphrase-stdin"),
			err);
		assertEquals("sealed through a file", out.trim());
	}

	@Test
	void anEmptyPassphraseFileIsRefusedWithItsPath(@TempDir File tempDir) throws IOException
	{
		File passphraseFile = new File(tempDir, "empty");
		Files.writeString(passphraseFile.toPath(), "");

		int exitCode = run("encrypt", "--text", "x", "--passphrase-file", passphraseFile.getPath());

		assertEquals(2, exitCode);
		assertTrue(err.contains(passphraseFile.getName()),
			"the message must name the empty file, but was: '" + err + "'");
	}

	@Test
	void anEmptyRemovedOptionBesideThePassphraseFileIsRefused(@TempDir File tempDir)
		throws IOException
	{
		File passphraseFile = new File(tempDir, "passphrase");
		Files.writeString(passphraseFile.toPath(), PASSPHRASE + "\n");

		int exitCode = run("encrypt", "--text", "x", "--passphrase-file", passphraseFile.getPath(),
			"-p", "");

		assertEquals(2, exitCode);
		assertTrue(err.startsWith("Unknown option: '-p'"), err);
		assertTrue(out.isEmpty(), "nothing is encrypted: " + out);
	}

	@Test
	void theRemovedOptionBesideAPassphraseFileIsRefused(@TempDir File tempDir) throws IOException
	{
		File passphraseFile = new File(tempDir, "passphrase");
		Files.writeString(passphraseFile.toPath(), PASSPHRASE + "\n");

		int exitCode = run("encrypt", "--text", "x", "--passphrase-file", passphraseFile.getPath(),
			"-p", PASSPHRASE);

		assertEquals(2, exitCode);
		assertTrue(err.startsWith("Unknown option: '-p'"), err);
		assertFalse(err.contains(PASSPHRASE), "the value of a removed option was printed");
	}

	@Test
	void aPassphraseFileWhoseFirstLineIsBlankIsRefused(@TempDir File tempDir) throws IOException
	{
		File passphraseFile = new File(tempDir, "blank-first-line");
		Files.writeString(passphraseFile.toPath(), "\nthe second line is not read\n");

		int exitCode = run("encrypt", "--text", "x", "--passphrase-file", passphraseFile.getPath());

		assertEquals(2, exitCode);
		assertTrue(err.contains(passphraseFile.getName()),
			"the message must name the file, but was: '" + err + "'");
	}

	@Test
	void anUnreadablePassphraseFileIsRefusedWithItsPath(@TempDir File tempDir)
	{
		File directoryAsFile = new File(tempDir, "a-directory");
		assertTrue(directoryAsFile.mkdir());

		int exitCode = run("encrypt", "--text", "x", "--passphrase-file",
			directoryAsFile.getPath());

		assertEquals(2, exitCode);
		assertTrue(err.contains(directoryAsFile.getName()),
			"the message must name the unreadable file, but was: '" + err + "'");
	}

	@Test
	void aPassphraseFileBesideAnotherPassphraseSourceIsRefused(@TempDir File tempDir)
		throws IOException
	{
		File passphraseFile = new File(tempDir, "passphrase");
		Files.writeString(passphraseFile.toPath(), "pass\n");

		int exitCode = runWithStdin("pass\n", "encrypt", "--text", "x", "--passphrase-file",
			passphraseFile.getPath(), "--passphrase-stdin");

		assertEquals(2, exitCode);
		assertTrue(err.contains("--passphrase-file") && err.contains("--passphrase-stdin"),
			"the message must name the colliding sources, but was: '" + err + "'");
	}

	@Test
	void encryptingTheSameFileTwiceProducesDifferentOutput(@TempDir File tempDir) throws IOException
	{
		File plain = new File(tempDir, "plain.txt");
		File first = new File(tempDir, "first.enc");
		File second = new File(tempDir, "second.enc");
		Files.writeString(plain.toPath(), "same input");

		assertEquals(0, runWithStdin(PASSPHRASE + "\n", "encrypt", "-i", plain.getPath(), "-o",
			first.getPath(), "--passphrase-stdin"));
		assertEquals(0, runWithStdin(PASSPHRASE + "\n", "encrypt", "-i", plain.getPath(), "-o",
			second.getPath(), "--passphrase-stdin"));

		assertNotEquals(Base64.getEncoder().encodeToString(Files.readAllBytes(first.toPath())),
			Base64.getEncoder().encodeToString(Files.readAllBytes(second.toPath())),
			"a fresh salt and nonce per run must make the two outputs differ");
	}

	@Test
	void aMissingPassphraseSaysWhichOptionsProvideIt()
	{
		assertEquals(2, run("encrypt", "--text", "no passphrase given"));
		assertTrue(err.contains("--passphrase"),
			"the message must name the option, but was: '" + err + "'");
	}

	@Test
	void textToDecryptThatIsNotBase64SaysSoRatherThanFailingOnTheFormatCheck()
	{
		int exitCode = runWithStdin(PASSPHRASE + "\n", "decrypt", "--text",
			"this is certainly not base64 ***", "--passphrase-stdin");

		assertEquals(2, exitCode);
		assertTrue(err.contains("base64"),
			"the message must name what the text was expected to be, but was: '" + err + "'");
	}

	@Test
	void decryptAlsoRefusesTwoReadersOfStandardInput()
	{
		int exitCode = runWithStdin("something\n", "decrypt", "--text-stdin", "--passphrase-stdin");

		assertEquals(2, exitCode);
		assertTrue(err.contains("--text-stdin"),
			"the message must name the options, but was: '" + err + "'");
	}

	/**
	 * Writing to a file prints a confirmation instead of the content, and it has to name both how
	 * much was written and where, otherwise a run that wrote nothing looks the same as one that
	 * worked.
	 */
	@Test
	void writingToAFileConfirmsHowMuchWentWhere(@TempDir File tempDir) throws IOException
	{
		File plain = new File(tempDir, "plain.txt");
		File encrypted = new File(tempDir, "plain.enc");
		File back = new File(tempDir, "back.txt");
		Files.writeString(plain.toPath(), "0123456789");

		assertEquals(0, runWithStdin(PASSPHRASE + "\n", "encrypt", "-i", plain.getPath(), "-o",
			encrypted.getPath(), "--passphrase-stdin"));
		assertTrue(err.contains("encrypted 10 bytes to " + encrypted.getPath()),
			"stderr was: '" + err + "'");

		assertEquals(0, runWithStdin(PASSPHRASE + "\n", "decrypt", "-i", encrypted.getPath(), "-o",
			back.getPath(), "--passphrase-stdin"));
		assertTrue(err.contains("decrypted 10 bytes to " + back.getPath()),
			"stderr was: '" + err + "'");
	}

	@Test
	void bothCommandsAnswerTheirOwnHelp()
	{
		assertEquals(0, run("encrypt", "--help"));
		assertTrue(out.contains("--passphrase-stdin"));
		assertEquals(0, run("decrypt", "--help"));
		assertTrue(out.contains("--passphrase-stdin"));
	}

	@Test
	void aFileTheFileEncryptionWindowWrote_opens(@TempDir File tempDir) throws Exception
	{
		// the window's own file (WindowFixtures); read as an MCFILE, as develop did, its
		// iteration count was 1 124 075 815 (#306, astrapi69/mystic-crypt-ui#877)
		File windowFile = new File(tempDir, "written-in-the-window.txt.mcenc");
		File back = new File(tempDir, "back.txt");
		Files.write(windowFile.toPath(), WindowFixtures.fileBytes());

		int exitCode = runWithStdin(WindowFixtures.PASSPHRASE + "\n", "decrypt", "-i",
			windowFile.getPath(), "-o", back.getPath(), "--passphrase-stdin");

		assertEquals(0, exitCode, "stderr was: '" + err + "'");
		assertArrayEquals(WindowFixtures.filePlaintext(), Files.readAllBytes(back.toPath()));
	}

	@Test
	void aTextTheFileEncryptionWindowWrote_opens()
	{
		// read as an MCFILE, as develop did, its iteration count was negative
		int exitCode = runWithStdin(WindowFixtures.PASSPHRASE + "\n", "decrypt", "--text",
			WindowFixtures.TEXT, "--passphrase-stdin");

		assertEquals(0, exitCode, "stderr was: '" + err + "'");
		assertEquals(WindowFixtures.TEXT_PLAINTEXT, out.strip());
	}

	@Test
	void aWrongPassphraseOnAFileTheWindowWrote_isTheNegativeAnswer(@TempDir File tempDir)
		throws Exception
	{
		File windowFile = new File(tempDir, "written-in-the-window.txt.mcenc");
		Files.write(windowFile.toPath(), WindowFixtures.fileBytes());

		int exitCode = runWithStdin("wrong\n", "decrypt", "-i", windowFile.getPath(),
			"--passphrase-stdin");

		assertEquals(1, exitCode, "stderr was: '" + err + "'");
		assertTrue(err.contains("the passphrase is wrong or the data was altered"),
			"stderr was: '" + err + "'");
	}

	@Test
	void anEmptyLineAsThePassphrase_isRefusedAsInvalidInput()
	{
		int exitCode = runWithStdin("\n", "encrypt", "--text", "sealed under nothing",
			"--passphrase-stdin");

		assertEquals(2, exitCode, "stderr was: '" + err + "'");
		assertTrue(out.isBlank(), "nothing may be written, but stdout was: '" + out + "'");
		assertTrue(err.contains("the passphrase is empty"), "stderr was: '" + err + "'");
	}

	@Test
	void whatAnEarlierReleaseSealedUnderTheEmptyPassphrase_stillOpensWithIt()
	{
		// PassphraseEnvelope.encrypt("MCFILE", "sealed under nothing", empty) of the released 13.10
		String sealedBy1310 = "TUNGSUxFO1SLUQJWc9Cd4IG5GmPUjQAJJ8AKSJX3p5H/QOmY+Ain5Jt19sObUSu2ALEyJ5FQ"
			+ "2a2gBpVlHXqBTOEdl/VHouahfrFtGcXuzufR06/iB653AEWCCFVM5OiyFEAlbubBqWxSwQ==";

		assertEquals(0, runWithStdin("\n", "decrypt", "--text", sealedBy1310, "--passphrase-stdin"),
			err);
		assertEquals("sealed under nothing", out.trim());
	}
}
