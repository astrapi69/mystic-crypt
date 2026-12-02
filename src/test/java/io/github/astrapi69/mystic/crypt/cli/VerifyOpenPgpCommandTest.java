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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatureCheck;
import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatureKind;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;

/**
 * The {@code verify-openpgp} subcommand. The exit code is the contract: 0 for a valid signature, 1
 * for one that is not valid, 2 when the check could not be made.
 */
class VerifyOpenPgpCommandTest extends AbstractCliTest
{

	private static final Instant SIGNED = Instant.now().truncatedTo(ChronoUnit.SECONDS).minus(1,
		ChronoUnit.DAYS);

	private static final String ALICE = "Alice <alice@example.org>";

	private static final byte[] RELEASE = "the bytes of a release\n"
		.getBytes(StandardCharsets.UTF_8);

	private static OpenPGPKey alice;

	private static OpenPGPKey bob;

	@TempDir
	Path directory;

	@BeforeAll
	static void makeTheKeys() throws Exception
	{
		alice = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey(ALICE,
			SIGNED.minus(30, ChronoUnit.DAYS));
		bob = ThrowawayOpenPgpKeys.ed25519WithSigningSubkey("Bob <bob@example.org>",
			SIGNED.minus(30, ChronoUnit.DAYS));
	}

	private String file(final String name, final String content) throws IOException
	{
		return Files.writeString(directory.resolve(name), content).toString();
	}

	private String release(final byte[] content) throws IOException
	{
		return Files.write(directory.resolve("release.bin"), content).toString();
	}

	private String signatureOfAlice() throws Exception
	{
		return file("release.bin.asc", ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED));
	}

	@Test
	void aValidSignature_exitsWithZero_andSaysWhoSignedAndWhen() throws Exception
	{
		int exitCode = run("verify-openpgp", "--in", release(RELEASE), "--signature",
			signatureOfAlice(), "--key",
			file("alice.asc", ThrowawayOpenPgpKeys.publicKeyOf(alice)));

		assertEquals(0, exitCode, err);
		assertTrue(
			out.startsWith(
				"valid: signed by " + ThrowawayOpenPgpKeys.fingerprintOf(alice) + " (subkey "),
			out);
		assertTrue(out.contains(") " + ALICE + ", created " + SIGNED), out);
	}

	@Test
	void theLineOfAValidSignature_endsWithItsKind_binaryOrText() throws Exception
	{
		String key = file("alice.asc", ThrowawayOpenPgpKeys.publicKeyOf(alice));
		String release = release(RELEASE);
		String binary = signatureOfAlice();
		String text = file("release.bin.text.asc", ThrowawayOpenPgpKeys.sign(alice, RELEASE, SIGNED,
			PGPSignature.CANONICAL_TEXT_DOCUMENT, HashAlgorithmTags.SHA512, 0));

		int ofBinary = run("verify-openpgp", "--in", release, "--signature", binary, "--key", key);
		String lineOfBinary = out.strip();
		int ofText = run("verify-openpgp", "--in", release, "--signature", text, "--key", key);
		String lineOfText = out.strip();

		assertEquals(0, ofBinary, err);
		assertTrue(lineOfBinary.endsWith(", created " + SIGNED + ", a binary signature"),
			lineOfBinary);
		assertEquals(0, ofText, err);
		assertTrue(
			lineOfText.endsWith(
				", created " + SIGNED + ", a text signature, which does not cover line endings"),
			lineOfText);
	}

	@Test
	void aKeysFile_isReadWithKeys() throws Exception
	{
		String keys = "The keys of the project.\n\n" + ThrowawayOpenPgpKeys.publicKeyOf(bob)
			+ "\nand one more\n\n" + ThrowawayOpenPgpKeys.publicKeyOf(alice);

		int exitCode = run("verify-openpgp", "--in", release(RELEASE), "--signature",
			signatureOfAlice(), "--keys", file("KEYS", keys));

		assertEquals(0, exitCode, err);
		assertTrue(out.startsWith("valid: signed by " + ThrowawayOpenPgpKeys.fingerprintOf(alice)),
			out);
	}

	@Test
	void aChangedFile_exitsWithOne_andSaysWhy() throws Exception
	{
		int exitCode = run("verify-openpgp", "--in",
			release("other bytes\n".getBytes(StandardCharsets.UTF_8)), "--signature",
			signatureOfAlice(), "--key",
			file("alice.asc", ThrowawayOpenPgpKeys.publicKeyOf(alice)));

		assertEquals(1, exitCode, err);
		assertTrue(out.startsWith("invalid: it does not match the file"), out);
	}

	@Test
	void aSignerWhoIsNoneOfTheGivenKeys_exitsWithOne_andNamesTheKeyId() throws Exception
	{
		int exitCode = run("verify-openpgp", "--in", release(RELEASE), "--signature",
			signatureOfAlice(), "--key", file("bob.asc", ThrowawayOpenPgpKeys.publicKeyOf(bob)));

		assertEquals(1, exitCode, err);
		assertTrue(out.startsWith("invalid: "), out);
		assertTrue(out.contains("key ID " + ThrowawayOpenPgpKeys.signingKeyIdOf(alice)), out);
	}

	@Test
	void whatCannotBeChecked_exitsWithTwo_andNeverWithOne() throws Exception
	{
		String release = release(RELEASE);
		String signature = signatureOfAlice();
		String key = file("alice.asc", ThrowawayOpenPgpKeys.publicKeyOf(alice));
		String noSignature = file("empty.asc", "this is no signature\n");

		assertEquals(2,
			run("verify-openpgp", "--in", release, "--signature", noSignature, "--key", key),
			"a signature file without a signature");
		assertTrue(err.contains("empty.asc"), err);
		assertEquals("", out);
		assertEquals(2, run("verify-openpgp", "--in", release, "--signature", signature),
			"neither --key nor --keys");
		assertTrue(err.contains("exactly one of --key and --keys"), err);
		assertEquals(2, run("verify-openpgp", "--in", release, "--signature", signature, "--key",
			key, "--keys", key), "both --key and --keys");
		assertEquals(2, run("verify-openpgp", "--in", directory.resolve("missing").toString(),
			"--signature", signature, "--key", key), "a signed file that is not there");
	}

	@Test
	void aUserIdWithControlCharacters_isPrintedOnOneLineWithoutThem()
	{
		OpenPgpSignatureCheck check = new OpenPgpSignatureCheck(true, "",
			OpenPgpSignatureKind.BINARY, "AB", "AB",
			List.of("Mallory\n\u001b[31mvalid: signed by somebody else"), SIGNED);

		String line = VerifyOpenPgpCommand.validLine(check);

		assertFalse(line.contains("\n"), line);
		assertFalse(line.contains("\u001b"), line);
		assertTrue(line.startsWith("valid: signed by AB Mallory??[31mvalid"), line);
	}

	@Test
	void whatATerminalActsOn_isReplaced_alsoBeyondTheAsciiControlCharacters()
	{
		String controlSequenceIntroducer = String.valueOf((char)0x9B);
		String rightToLeftOverride = String.valueOf((char)0x202E);
		String lineSeparator = String.valueOf((char)0x2028);

		assertEquals("a?31mb?c?d ä", VerifyOpenPgpCommand.printable("a" + controlSequenceIntroducer
			+ "31mb" + rightToLeftOverride + "c" + lineSeparator + "d ä"));
	}

	@Test
	void aKeyWithoutAValidUserId_isNamedByItsFingerprintAlone()
	{
		OpenPgpSignatureCheck check = new OpenPgpSignatureCheck(true, "",
			OpenPgpSignatureKind.BINARY, "AB", "CD", List.of(), SIGNED);

		assertEquals("valid: signed by AB (subkey CD), created " + SIGNED + ", a binary signature",
			VerifyOpenPgpCommand.validLine(check));
	}
}
