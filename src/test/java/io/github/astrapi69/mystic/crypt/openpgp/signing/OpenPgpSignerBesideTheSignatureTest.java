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
package io.github.astrapi69.mystic.crypt.openpgp.signing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.HexFormat;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.openpgp.api.OpenPGPApi;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import io.github.astrapi69.mystic.crypt.openpgp.OpenPgpSignatures;
import io.github.astrapi69.mystic.crypt.openpgp.ThrowawayOpenPgpKeys;

/**
 * What the signing does with the entries beside the signature: an entry at the fixed name
 * {@code <signature>.partial} that 13.16 wrote through, and an entry at the name the signing writes
 * under first. The regression tests of GHSA-9x9x-cg77-4wr9, fixed in 13.17
 */
class OpenPgpSignerBesideTheSignatureTest
{

	private static final OpenPGPApi API = new BcOpenPGPApi();

	private static final byte[] PLUGIN = "the bytes of a plugin zip\n"
		.getBytes(StandardCharsets.UTF_8);

	/** What a file of the user beside the signature holds before the signing */
	private static final String OTHER_CONTENT = "a file of the user\n";

	/** What an older signature holds before the signing */
	private static final String OLDER_SIGNATURE = "an older signature that no longer matches\n";

	/**
	 * What {@link OpenPgpSigner#write(Path, String, String, OpenPgpSigner.Move)} is given to write
	 */
	private static final String ARMORED = "-----BEGIN PGP SIGNATURE-----\n\n-----END PGP SIGNATURE-----\n";

	/** The random part of the name a test hands to the write */
	private static final String RANDOM_PART = "0123456789abcdef";

	private static final Instant NOW = Instant.now().truncatedTo(ChronoUnit.SECONDS);

	/**
	 * Handed on only as a copy: Bouncy Castle 1.87 zero-fills the array a key is built with
	 */
	private static final char[] PASSPHRASE = ("throwaway-" + UUID.randomUUID()).toCharArray();

	private static OpenPGPKey protectedKey;

	@TempDir
	Path directory;

	@BeforeAll
	static void makeTheKey() throws Exception
	{
		protectedKey = API
			.generateKey(PublicKeyPacket.VERSION_4, Date.from(NOW.minus(30, ChronoUnit.DAYS)))
			.withPrimaryKey(generator -> generator.generateLegacyEd25519KeyPair())
			.addSigningSubkey(generator -> generator.generateLegacyEd25519KeyPair())
			.addUserId("Plugin Signer <plugins@example.org>").build(PASSPHRASE.clone());
	}

	/** 13.16 wrote through a link at the fixed name; the signing leaves it and its target alone */
	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a symbolic link takes a privilege there")
	void signDetached_leavesALinkAtTheFixedPartialName_andTheFileItPointsTo_asTheyWere()
		throws Exception
	{
		Path plugin = plugin();
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
		Path other = Files.writeString(directory.resolve("another-file.txt"), OTHER_CONTENT);
		Path link = Files
			.createSymbolicLink(directory.resolve("checksum-plugin-1.0.0.zip.asc.partial"), other);

		signDetached(plugin, signature);

		assertEquals(OTHER_CONTENT, Files.readString(other));
		assertTrue(Files.isSymbolicLink(link));
		assertEquals(other, Files.readSymbolicLink(link));
		assertFalse(Files.isSymbolicLink(signature));
		assertTrue(verified(plugin, signature));
	}

	/** 13.16 wrote over a file at the fixed name and moved it away; the signing leaves it alone */
	@Test
	void signDetached_leavesAFileAtTheFixedPartialName_asItWas() throws Exception
	{
		Path plugin = plugin();
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");
		Path beside = Files.writeString(directory.resolve("checksum-plugin-1.0.0.zip.asc.partial"),
			OTHER_CONTENT);
		Path secretKeyFile = secretKeyFile();

		signDetached(plugin, signature, secretKeyFile);

		assertTrue(Files.isRegularFile(beside, LinkOption.NOFOLLOW_LINKS),
			"the file at the fixed name is still there");
		assertEquals(OTHER_CONTENT, Files.readString(beside));
		assertEquals(Set.of(plugin, secretKeyFile, signature, beside), entriesOf(directory));
		assertTrue(verified(plugin, signature));
	}

	/**
	 * A link at the very name the signing writes under first is refused, not followed: the link,
	 * the file it points to and the older signature stay as they were
	 */
	@Test
	@DisabledOnOs(value = OS.WINDOWS, disabledReason = "a symbolic link takes a privilege there")
	void write_refusesALinkAtTheNameItWritesUnder_andLeavesEverythingAsItWas() throws Exception
	{
		Path signature = Files.writeString(directory.resolve("checksum-plugin-1.0.0.zip.asc"),
			OLDER_SIGNATURE);
		Path other = Files.writeString(directory.resolve("another-file.txt"), OTHER_CONTENT);
		Path link = Files.createSymbolicLink(writtenUnder(signature), other);

		assertThrows(FileAlreadyExistsException.class, () -> OpenPgpSigner.write(signature, ARMORED,
			RANDOM_PART, (written, target) -> fail("nothing was written, so nothing is moved")));

		assertEquals(OTHER_CONTENT, Files.readString(other));
		assertEquals(other, Files.readSymbolicLink(link));
		assertEquals(OLDER_SIGNATURE, Files.readString(signature));
		assertEquals(Set.of(signature, other, link), entriesOf(directory));
	}

	/**
	 * A file at the very name the signing writes under first is refused, not truncated: it and the
	 * older signature stay as they were
	 */
	@Test
	void write_refusesAFileAtTheNameItWritesUnder_andLeavesEverythingAsItWas() throws Exception
	{
		Path signature = Files.writeString(directory.resolve("checksum-plugin-1.0.0.zip.asc"),
			OLDER_SIGNATURE);
		Path beside = Files.writeString(writtenUnder(signature), OTHER_CONTENT);

		assertThrows(FileAlreadyExistsException.class, () -> OpenPgpSigner.write(signature, ARMORED,
			RANDOM_PART, (written, target) -> fail("nothing was written, so nothing is moved")));

		assertEquals(OTHER_CONTENT, Files.readString(beside));
		assertEquals(OLDER_SIGNATURE, Files.readString(signature));
		assertEquals(Set.of(signature, beside), entriesOf(directory));
	}

	/**
	 * Once the move has happened, the name written under first is no longer the signing's: what
	 * appears there afterwards is left alone
	 */
	@Test
	void write_leavesWhatAppearsAtTheNameItWroteUnder_afterTheMove() throws Exception
	{
		Path signature = directory.resolve("checksum-plugin-1.0.0.zip.asc");

		OpenPgpSigner.write(signature, ARMORED, RANDOM_PART, (written, target) -> {
			Files.move(written, target, StandardCopyOption.ATOMIC_MOVE);
			Files.writeString(written, OTHER_CONTENT);
		});

		assertEquals(OTHER_CONTENT, Files.readString(writtenUnder(signature)));
		assertEquals(ARMORED, Files.readString(signature));
	}

	private static Path writtenUnder(final Path signature)
	{
		return signature.resolveSibling("." + RANDOM_PART + ".partial");
	}

	private Path plugin() throws IOException
	{
		return Files.write(directory.resolve("checksum-plugin-1.0.0.zip"), PLUGIN);
	}

	private Path secretKeyFile() throws IOException
	{
		return Files.writeString(directory.resolve("signer-secret.asc"),
			protectedKey.toAsciiArmoredString(), StandardCharsets.US_ASCII);
	}

	private void signDetached(final Path plugin, final Path signature) throws Exception
	{
		signDetached(plugin, signature, secretKeyFile());
	}

	private static void signDetached(final Path plugin, final Path signature,
		final Path secretKeyFile) throws Exception
	{
		String subkey = protectedKey.getKeys().stream()
			.filter(component -> !component.isPrimaryKey()).map(component -> HexFormat.of()
				.withUpperCase().formatHex(component.getPGPPublicKey().getFingerprint()))
			.findFirst().orElseThrow();
		OpenPgpSigner.signDetached(plugin, signature, secretKeyFile, subkey, PASSPHRASE.clone(),
			Clock.fixed(NOW, ZoneOffset.UTC));
	}

	private boolean verified(final Path plugin, final Path signature) throws IOException
	{
		Path publicKey = Files.writeString(directory.resolve("signer.asc"),
			ThrowawayOpenPgpKeys.publicKeyOf(protectedKey), StandardCharsets.US_ASCII);
		return OpenPgpSignatures.verifyDetached(plugin, signature, publicKey).valid();
	}

	private static Set<Path> entriesOf(final Path directory) throws IOException
	{
		try (Stream<Path> entries = Files.list(directory))
		{
			return entries.collect(Collectors.toSet());
		}
	}
}
