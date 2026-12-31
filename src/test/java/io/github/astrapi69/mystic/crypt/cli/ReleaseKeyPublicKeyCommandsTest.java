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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.astrapi69.mystic.crypt.gnupg.KeyDifference;
import io.github.astrapi69.mystic.crypt.gnupg.KeyDifferenceKind;
import io.github.astrapi69.mystic.crypt.gnupg.PublicKeyComparison;
import io.github.astrapi69.mystic.crypt.gnupg.ThrowawayGnuPgHome;
import io.github.astrapi69.mystic.crypt.gnupg.ThrowawayGnuPgHome.ListedKey;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyRevocations;

/**
 * {@code release-key export-public} and {@code release-key check-public} on a GnuPG home gpg wrote:
 * a signing subkey was extended, then another one took its place and it was revoked, and after each
 * step gpg exported what a key server would have got
 */
class ReleaseKeyPublicKeyCommandsTest extends AbstractCliTest
{

	private static final String OWNER = "Release Test <release@example.org>";

	@TempDir
	static Path directory;

	private static ThrowawayGnuPgHome home;

	private static String primary;

	private static String replaced;

	private static String inUse;

	/** What was published before the replaced subkey was extended */
	private static Path beforeTheExtension;

	private static Instant expiredBefore;

	/** What was published before the replaced subkey was revoked */
	private static Path beforeTheRevocation;

	private static Instant revoked;

	@BeforeAll
	static void aKeyWithAHistory() throws Exception
	{
		home = ThrowawayGnuPgHome.create(directory.resolve("home"));
		primary = home.generate(OWNER, "ed25519", "cert", "0");
		home.addSubkey(primary, "ed25519", "sign", "1y");
		replaced = subkeys().getFirst().fingerprint();
		expiredBefore = subkeys().getFirst().expires();
		beforeTheExtension = published("before-extension.asc");
		home.setExpiry(primary, replaced, "3y");
		home.addSubkey(primary, "ed25519", "sign", "5y");
		inUse = subkeys().getLast().fingerprint();
		beforeTheRevocation = published("before-revocation.asc");
		Path secretKeys = Files.write(directory.resolve("secret.asc"),
			home.exportArmoredSecretKeys(primary));
		Path withRevocation = directory.resolve("revoked.asc");
		revoked = OpenPgpSubkeyRevocations.revokeSuperseded(secretKeys, beforeTheRevocation,
			replaced, withRevocation, home.passphrase()).revoked();
		home.importKeys(Files.readAllBytes(withRevocation));
	}

	@AfterAll
	static void stopTheAgent() throws IOException
	{
		home.close();
	}

	private static List<ListedKey> subkeys() throws IOException
	{
		return home.listKeys().stream().filter(key -> !key.primary()).toList();
	}

	private static Path published(final String name) throws IOException
	{
		return Files.write(directory.resolve(name), home.exportArmoredPublicKey(primary));
	}

	private static String day(final Instant time)
	{
		return LocalDate.ofInstant(time, ZoneOffset.UTC).toString();
	}

	private int check(final String key, final String published)
	{
		return run("release-key", "check-public", "--home", home.directory().toString(), "--key",
			key, "--published", published);
	}

	private int export(final Path gnuPgHome, final String key, final Path out)
	{
		return run("release-key", "export-public", "--home", gnuPgHome.toString(), "--key", key,
			"--out", out.toString());
	}

	@Test
	@DisplayName("the exported public key is what gpg takes, with the revocation and the subkey in use")
	void exportPublic_writesWhatGpgTakes() throws Exception
	{
		Path exported = directory.resolve("exported.asc");

		assertEquals(0, export(home.directory(), primary, exported), err);

		assertEquals("written: " + exported + " holds the public key as " + home.directory()
			+ " has it" + System.lineSeparator(), out);
		assertTrue(Files.readString(exported, StandardCharsets.US_ASCII)
			.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
		try (ThrowawayGnuPgHome reader = ThrowawayGnuPgHome.create(directory.resolve("reader")))
		{
			reader.importKeys(Files.readAllBytes(exported));
			assertTrue(reader.isRevoked(replaced));
			assertFalse(reader.isRevoked(inUse));
		}
		assertEquals(0, check(primary, exported.toString()), out + err);
	}

	@Test
	@DisplayName("a file that is there is not overwritten")
	void exportPublic_neverOverwrites() throws Exception
	{
		byte[] before = Files.readAllBytes(beforeTheRevocation);

		assertEquals(2, export(home.directory(), primary, beforeTheRevocation));

		assertTrue(err.contains("not overwritten"), err);
		assertArrayEquals(before, Files.readAllBytes(beforeTheRevocation));
	}

	@Test
	@DisplayName("a key the home does not hold ends in 1, a home that is not there in 2, and nothing is written")
	void exportPublic_withoutTheKeyOrTheHome_writesNothing()
	{
		Path exported = directory.resolve("not-written.asc");
		String unknown = "0".repeat(40);

		assertEquals(1, export(home.directory(), unknown, exported));
		assertTrue(err.contains("the key " + unknown + " is not in " + home.directory()), err);
		assertEquals(2, export(directory.resolve("nowhere"), primary, exported));
		assertTrue(err.contains("nowhere"), err);
		assertFalse(Files.exists(exported));
	}

	@Test
	@DisplayName("a copy from before the extension lacks the revocation of one subkey and the other one")
	void checkPublic_namesWhatAnOldCopyLacks()
	{
		assertEquals(1, check(primary, beforeTheExtension.toString()), err);

		assertEquals(List.of("differs: the published copy of " + primary,
			"  does not say that the subkey " + replaced + " is revoked since " + day(revoked),
			"  does not hold the subkey " + inUse), out.lines().toList());
	}

	@Test
	@DisplayName("a copy from before the revocation lacks the revocation alone, whichever key is named")
	void checkPublic_namesAMissingRevocation()
	{
		assertEquals(1, check(inUse, beforeTheRevocation.toString()), err);

		assertEquals(
			List.of("differs: the published copy of " + primary,
				"  does not say that the subkey " + replaced + " is revoked since " + day(revoked)),
			out.lines().toList());
	}

	@Test
	@DisplayName("an extended subkey is named with both expiry dates")
	void checkPublic_namesAnotherExpiry() throws Exception
	{
		Path olderHome = directory.resolve("older");
		try (ThrowawayGnuPgHome older = ThrowawayGnuPgHome.create(olderHome))
		{
			older.importKeys(Files.readAllBytes(beforeTheRevocation));
			Instant extended = older.listKeys().stream()
				.filter(key -> key.fingerprint().equals(replaced)).findFirst()
				.map(ListedKey::expires).orElseThrow();

			assertEquals(1, run("release-key", "check-public", "--home", olderHome.toString(),
				"--key", primary, "--published", beforeTheExtension.toString()), err);

			assertTrue(extended.isAfter(expiredBefore));
			assertEquals(List.of("differs: the published copy of " + primary,
				"  says that the subkey " + replaced + " expires " + day(expiredBefore)
					+ ", the home says " + day(extended),
				"  does not hold the subkey " + inUse), out.lines().toList());
		}
	}

	@Test
	@DisplayName("the copy is read from standard input for -")
	void checkPublic_readsStandardInput() throws Exception
	{
		String current = new String(home.exportArmoredPublicKey(primary),
			StandardCharsets.US_ASCII);

		assertEquals(0, runWithStdin(current, "release-key", "check-public", "--home",
			home.directory().toString(), "--key", primary, "--published", "-"), err);

		assertEquals(List.of("up to date: the published copy of " + primary), out.lines().toList());
	}

	@Test
	@DisplayName("a key the home does not hold ends in 1")
	void checkPublic_withoutTheKey_endsInOne()
	{
		String unknown = "0".repeat(40);

		assertEquals(1, check(unknown, beforeTheRevocation.toString()));

		assertTrue(err.contains("the key " + unknown + " is not in " + home.directory()), err);
	}

	@Test
	@DisplayName("the copy of another key ends in 1, a page that is no key in 2")
	void checkPublic_refusesWhatIsNotTheKey() throws Exception
	{
		Path anotherKey;
		try (ThrowawayGnuPgHome another = ThrowawayGnuPgHome.create(directory.resolve("another")))
		{
			String fingerprint = another.generate("Other <other@example.org>", "ed25519", "cert",
				"0");
			anotherKey = Files.write(directory.resolve("another.asc"),
				another.exportArmoredPublicKey(fingerprint));
		}
		Path page = Files.writeString(directory.resolve("page.html"), "<html>not found</html>");

		assertEquals(1, check(primary, anotherKey.toString()));
		assertTrue(err.contains("holds no key with the fingerprint " + primary), err);
		assertEquals(2, check(primary, page.toString()));
		assertTrue(err.contains("the published copy "), err);
		assertEquals(2, check(primary, directory.resolve("not-there.asc").toString()));
		assertTrue(err.contains("not-there.asc"), err);
	}

	@Test
	@DisplayName("every difference has a line of its own, and a user ID is shown on one line")
	void readable_saysEveryDifference()
	{
		Instant june = Instant.parse("2027-06-01T12:00:00Z");
		Instant july = Instant.parse("2027-07-01T12:00:00Z");
		PublicKeyComparison comparison = new PublicKeyComparison("AA",
			List.of(new KeyDifference("AA", true, KeyDifferenceKind.ANOTHER_EXPIRY, null, june),
				new KeyDifference("BB", false, KeyDifferenceKind.ANOTHER_EXPIRY, july, null),
				new KeyDifference("CC", false, KeyDifferenceKind.REVOKED_ONLY_THERE, null, july),
				new KeyDifference("DD", false, KeyDifferenceKind.NOT_KNOWN_HERE, null, null),
				new KeyDifference("EE", false, KeyDifferenceKind.WIDER_REVOCATION_NOT_PUBLISHED,
					june, july),
				new KeyDifference("FF", false, KeyDifferenceKind.WIDER_REVOCATION_ONLY_THERE, june,
					july)),
			List.of(), List.of("Two\nLines"));

		assertEquals(List.of("differs: the published copy of AA",
			"  says that the primary key AA expires 2027-06-01, the home says never",
			"  says that the subkey BB expires never, the home says 2027-07-01",
			"  says that the subkey CC is revoked since 2027-07-01, the home does not",
			"  holds the subkey DD, which the home does not",
			"  says that the subkey EE is revoked since 2027-07-01, the home says that nothing it"
				+ " ever signed counts",
			"  says that nothing the subkey FF ever signed counts, the home only that it is"
				+ " revoked since 2027-06-01",
			"  does not hold the user ID Two?Lines"),
			ReleaseKeyCheckPublicCommand.readable(comparison).lines().toList());
	}

	@Test
	@DisplayName("without --home the commands read the home gpg uses")
	void home_withoutAName_isTheOneGpgUses()
	{
		assertEquals(Path.of("named"), ReleaseKeyHome.of(Path.of("named")));
		assertEquals(
			Optional.ofNullable(System.getenv("GNUPGHOME")).filter(name -> !name.isBlank())
				.map(Path::of).orElse(Path.of(System.getProperty("user.home"), ".gnupg")),
			ReleaseKeyHome.of(null));
	}
}
