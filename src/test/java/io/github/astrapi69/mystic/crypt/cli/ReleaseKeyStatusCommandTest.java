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
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.astrapi69.json.JsonStringToObjectExtensions;
import io.github.astrapi69.mystic.crypt.gnupg.GnuPgHome;
import io.github.astrapi69.mystic.crypt.gnupg.KeyRingState;
import io.github.astrapi69.mystic.crypt.gnupg.KeyState;
import io.github.astrapi69.mystic.crypt.gnupg.MediumKey;
import io.github.astrapi69.mystic.crypt.gnupg.MediumSecret;
import io.github.astrapi69.mystic.crypt.gnupg.MediumState;
import io.github.astrapi69.mystic.crypt.gnupg.RevocationCertificate;
import io.github.astrapi69.mystic.crypt.gnupg.SecretPart;
import io.github.astrapi69.mystic.crypt.gnupg.ThrowawayGnuPgHome;
import io.github.astrapi69.mystic.crypt.gnupg.WrittenOnce;

/**
 * The {@code release-key status} command against a GnuPG home gpg wrote: a release key with its
 * primary key offline and a signing subkey that expires, and a second certificate. gpg writes the
 * home once per JVM ({@link WrittenOnce}); this class works on a copy of its own
 */
class ReleaseKeyStatusCommandTest extends AbstractCliTest
{

	@TempDir
	static Path directory;

	private static WrittenOnce.Copy<String> copy;

	private static ThrowawayGnuPgHome home;

	private static String release;

	@BeforeAll
	static void copyTheHomeGpgWrote() throws IOException
	{
		copy = WrittenOnce.copy("ReleaseKeyStatusCommandTest", ReleaseKeyStatusCommandTest::write,
			directory.resolve("written"));
		home = copy.home();
		release = copy.facts();
	}

	@AfterAll
	static void stopTheAgentAndCheckTheTemplate() throws IOException
	{
		copy.close();
	}

	/** A release key with its primary key offline and a signing subkey, and a second key */
	private static String write(final ThrowawayGnuPgHome gpg, final Path beside) throws IOException
	{
		String key = gpg.generate("Release Test <release@example.org>", "ed25519", "sign,cert",
			"0");
		gpg.addSubkey(key, "ed25519", "sign", "2y");
		gpg.takePrimaryOffline(key);
		gpg.generate("Other Test <other@example.org>", "ed25519", "sign,cert", "0");
		return key;
	}

	@Test
	@DisplayName("the readable output names every key with its use, expiry and secret part")
	void status_printsEveryKey()
	{
		assertEquals(0, run("release-key", "status", "--home", home.directory().toString()), err);

		assertTrue(out.contains("2 certificate(s)"), out);
		assertTrue(out.contains("expires never"), "a primary key without expiry says so: " + out);
		assertTrue(out.contains("Release Test <release@example.org>"), out);
		assertTrue(out.contains("Other Test <other@example.org>"), out);
		List<String> releaseKeys = out.lines().filter(line -> line.contains("ed25519"))
			.filter(line -> line.contains("[S")).toList();
		assertTrue(releaseKeys.stream().anyMatch(line -> line.contains("primary")
			&& line.contains("[SC]") && line.contains("secret offline")), out);
		assertTrue(releaseKeys.stream().anyMatch(line -> line.contains("subkey")
			&& line.contains("[S]") && line.contains("secret here")), out);
		assertTrue(out.contains("revocation certificate: valid"), out);
	}

	@Test
	@DisplayName("with --key only the release key is printed")
	void status_withAKey_printsOnlyIt()
	{
		assertEquals(0, run("release-key", "status", "--home", home.directory().toString(), "--key",
			release.substring(release.length() - 16)), err);

		assertTrue(out.contains("Release Test <release@example.org>"), out);
		assertFalse(out.contains("Other Test"), out);
	}

	@Test
	@DisplayName("--json prints the same facts as JSON a parser reads")
	@SuppressWarnings("unchecked")
	void status_json_isParsableAndComplete() throws Exception
	{
		assertEquals(0, run("release-key", "status", "--home", home.directory().toString(), "--key",
			release, "--json"), err);

		Map<String, Object> status = JsonStringToObjectExtensions.toObject(out, Map.class);
		assertEquals(home.directory().toString(), status.get("home"));
		List<Map<String, Object>> certificates = (List<Map<String, Object>>)status
			.get("certificates");
		assertEquals(1, certificates.size());
		Map<String, Object> certificate = certificates.get(0);
		assertEquals(release, certificate.get("fingerprint"));
		assertEquals("Release Test <release@example.org>", certificate.get("userId"));
		assertEquals("VALID", certificate.get("revocationCertificate"));
		List<Map<String, Object>> keys = (List<Map<String, Object>>)certificate.get("keys");
		assertEquals(List.of("OFFLINE", "HERE"),
			keys.stream().map(key -> key.get("secret")).toList());
		assertEquals(List.of("SC", "S"), keys.stream().map(key -> key.get("usage")).toList());
		assertEquals(null, keys.get(0).get("expires"));
		assertTrue(String.valueOf(keys.get(1).get("expires")).matches("\\d{4}-\\d\\d-\\d\\dT.*Z"),
			keys.toString());
	}

	/**
	 * A medium the way lethenon's release-key steps fill it, from this class's home, whose primary
	 * key is offline: the secret copy holds a stub, the public copy and gpg's revocation
	 * certificate are there, the owner trust is not
	 */
	private static Path aMedium() throws IOException
	{
		Path medium = Files.createDirectories(directory.resolve("medium"));
		String keyId = release.substring(release.length() - 16);
		Files.write(medium.resolve(keyId + "-secret.asc"), home.exportArmoredSecretKeys(release));
		Files.write(medium.resolve(keyId + "-public.asc"), home.exportArmoredPublicKey(release));
		Files.copy(home.directory().resolve("openpgp-revocs.d").resolve(release + ".rev"),
			medium.resolve(keyId + "-revoke.asc"), StandardCopyOption.REPLACE_EXISTING);
		return medium;
	}

	@Test
	@DisplayName("a medium with owner trust and a key nothing could be read of says so")
	void readable_aMediumWithOwnerTrustAndAnUnreadableKey()
	{
		MediumState medium = new MediumState(Path.of("/media/offline"), true,
			List.of(new MediumKey("0123456789ABCDEF", "", MediumSecret.UNREADABLE, false,
				RevocationCertificate.ABSENT, null)));

		String report = ReleaseKeyStatusCommand.readable(medium, LocalDate.of(2026, 11, 28));

		assertTrue(report.contains("1 key(s), owner trust present"), report);
		assertTrue(report.contains("0123456789ABCDEF  (unreadable)  secret unreadable"), report);
		assertTrue(report.contains("public copy no "), report);
		assertTrue(report.contains("revocation certificate absent"), report);
		assertTrue(report.endsWith("expires unknown"), report);
	}

	@Test
	@DisplayName("--medium adds what an offline medium holds: a stub, the public copy, a valid revocation certificate, no owner trust")
	void status_withAMedium_printsWhatItHolds() throws IOException
	{
		Path medium = aMedium();

		assertEquals(0, run("release-key", "status", "--home", home.directory().toString(),
			"--medium", medium.toString()), err);

		assertTrue(out.contains("Offline medium " + medium + ": 1 key(s), owner trust missing"),
			out);
		String line = out.lines().filter(each -> each.contains(release))
			.filter(each -> each.contains("public copy")).findFirst().orElse("");
		assertTrue(line.contains("secret stub"), out);
		assertTrue(line.contains("public copy yes"), out);
		assertTrue(line.contains("revocation certificate valid"), out);
		assertTrue(line.contains("expires never"), out);
	}

	@Test
	@DisplayName("a medium whose copies of a key are no exported keys names no fingerprint, and says its expiry is unknown")
	void status_withAMediumOfUnreadableCopies_saysTheExpiryIsUnknown() throws IOException
	{
		Path medium = Files.createDirectories(directory.resolve("medium-of-unreadable-copies"));
		String keyId = release.substring(release.length() - 16);
		Files.writeString(medium.resolve(keyId + "-secret.asc"), "not an exported key");
		Files.writeString(medium.resolve(keyId + "-public.asc"), "not an exported key");

		assertEquals(0, run("release-key", "status", "--home", home.directory().toString(),
			"--medium", medium.toString()), err);

		String line = out.lines().filter(each -> each.contains("(unreadable)")).findFirst()
			.orElse("");
		assertEquals("  " + keyId + "  (unreadable)  secret unreadable  public copy yes  "
			+ "revocation certificate not valid  expires unknown", line, out);
	}

	@Test
	@DisplayName("--json carries the medium under media, and an empty array without one")
	@SuppressWarnings("unchecked")
	void status_json_carriesTheMedia() throws Exception
	{
		Path medium = aMedium();
		assertEquals(0,
			run("release-key", "status", "--home", home.directory().toString(), "--json"), err);
		Map<String, Object> without = JsonStringToObjectExtensions.toObject(out, Map.class);
		assertEquals(List.of(), without.get("media"));

		assertEquals(0, run("release-key", "status", "--home", home.directory().toString(),
			"--medium", medium.toString(), "--json"), err);
		Map<String, Object> with = JsonStringToObjectExtensions.toObject(out, Map.class);
		List<Map<String, Object>> media = (List<Map<String, Object>>)with.get("media");
		assertEquals(1, media.size());
		assertEquals(medium.toString(), media.get(0).get("folder"));
		assertEquals(false, media.get(0).get("ownerTrust"));
		Map<String, Object> key = ((List<Map<String, Object>>)media.get(0).get("keys")).get(0);
		assertEquals(release, key.get("fingerprint"));
		assertEquals("STUB", key.get("secret"));
		assertEquals(true, key.get("publicCopy"));
		assertEquals("VALID", key.get("revocationCertificate"));
	}

	@Test
	@DisplayName("a medium that is not there gives the reason, with exit code 2")
	void status_aMissingMedium_exitsWithTwo()
	{
		Path missing = directory.resolve("not-mounted");

		assertEquals(2, run("release-key", "status", "--home", home.directory().toString(),
			"--medium", missing.toString()));

		assertTrue(err.contains("cannot read the offline medium " + missing), err);
	}

	@Test
	@DisplayName("a key that is not in the home is named, with exit code 1")
	void status_aKeyThatIsNotThere_exitsWithOne()
	{
		assertEquals(1, run("release-key", "status", "--home", home.directory().toString(), "--key",
			"0000000000000000"));

		assertTrue(err.contains("0000000000000000"), err);
		assertTrue(err.contains(home.directory().toString()), err);
	}

	@Test
	@DisplayName("a home that cannot be read gives the reason, with exit code 2")
	void status_aMissingHome_exitsWithTwo()
	{
		Path missing = directory.resolve("no-such-home");

		assertEquals(2, run("release-key", "status", "--home", missing.toString()));

		assertTrue(err.contains(missing.toString()), err);
		assertEquals("", out);
	}

	@Test
	@DisplayName("a home whose keybox is damaged is named with the file, with exit code 2")
	void status_aDamagedKeybox_exitsWithTwoAndNamesTheFile() throws IOException
	{
		Path keybox = Files.createDirectory(directory.resolve("damaged-home"))
			.resolve("pubring.kbx");
		Files.write(keybox, new byte[2]);

		assertEquals(2, run("release-key", "status", "--home", keybox.getParent().toString()));

		assertTrue(err.startsWith("error: cannot read the GnuPG home " + keybox.getParent() + ": "
			+ keybox + " cannot be read as a keybox: "), err);
		assertEquals("", out);
	}

	@Test
	@DisplayName("without --home the home gpg itself uses is read: GNUPGHOME, else ~/.gnupg")
	void status_withoutAHome_readsTheDefaultHome()
	{
		String userHome = System.getProperty("user.home");
		System.setProperty("user.home", directory.resolve("a-user-without-gnupg").toString());
		try
		{
			Path expected = GnuPgHome.defaultHome(System.getenv(), System.getProperty("user.home"));

			run("release-key", "status");

			assertTrue((out + err).contains(expected.toString()), out + err);
		}
		finally
		{
			System.setProperty("user.home", userHome);
		}
	}

	@Test
	@DisplayName("a key that expired before today says so, one that expires today does not")
	void readable_saysWhenAKeyExpired()
	{
		KeyState expired = key(Instant.parse("2026-10-28T23:59:59Z"));
		KeyState expiresToday = key(Instant.parse("2026-10-29T00:00:00Z"));
		KeyRingState ring = new KeyRingState(expired.fingerprint(), "",
			List.of(expired, expiresToday), RevocationCertificate.ABSENT);

		String report = ReleaseKeyStatusCommand.readable(directory, List.of(ring),
			LocalDate.parse("2026-10-29"));

		assertTrue(report.contains("expires expired 2026-10-28"), report);
		assertTrue(report.contains("expires 2026-10-29"), report);
	}

	@Test
	@DisplayName("a user ID is printed on the line of its certificate")
	void readable_printsAUserIdOnTheLineOfItsCertificate()
	{
		KeyState key = key(Instant.parse("2030-01-01T00:00:00Z"));
		String held = "Release Signer" + (char)0x1B + "\nsecond line";
		KeyRingState ring = new KeyRingState(key.fingerprint(), held, List.of(key),
			RevocationCertificate.ABSENT);

		String report = ReleaseKeyStatusCommand.readable(directory, List.of(ring),
			LocalDate.parse("2026-10-29"));

		assertTrue(report.contains(key.fingerprint() + "  Release Signer??second line"), report);
		assertEquals(0, report.lines().filter(line -> line.strip().equals("second line")).count(),
			report);
	}

	private static KeyState key(final Instant expires)
	{
		return new KeyState("5B2FA6B11E298BC09287F423D8C403518C49CA75", true, "rsa2048", "SC",
			Instant.parse("2016-05-01T12:56:24Z"), expires, SecretPart.OFFLINE);
	}

	@Test
	@DisplayName("release-key without a subcommand shows its usage")
	void releaseKey_withoutASubcommand_showsItsUsage()
	{
		assertEquals(0, run("release-key"));

		assertTrue(out.contains("status"), out);
	}
}
