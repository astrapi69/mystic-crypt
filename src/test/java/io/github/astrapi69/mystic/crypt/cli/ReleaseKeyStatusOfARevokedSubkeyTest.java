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
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.astrapi69.json.JsonStringToObjectExtensions;
import io.github.astrapi69.mystic.crypt.gnupg.ThrowawayGnuPgHome;
import io.github.astrapi69.mystic.crypt.gnupg.ThrowawayGnuPgHome.ListedKey;
import io.github.astrapi69.mystic.crypt.openpgp.signing.OpenPgpSubkeyRevocations;
import io.github.astrapi69.mystic.crypt.openpgp.signing.SubkeyRevocationReason;

/**
 * What {@code release-key status} says of a signing subkey that was revoked because another one
 * took its place, and of one that was revoked because somebody else has it, in a home gpg wrote and
 * imported the revocations into: the primary key and the subkey in use count, the revoked ones do
 * not, and of the second one not even what it signed before
 */
class ReleaseKeyStatusOfARevokedSubkeyTest extends AbstractCliTest
{

	@TempDir
	static Path directory;

	private static ThrowawayGnuPgHome home;

	private static String primary;

	private static String replaced;

	private static String inUse;

	private static String leaked;

	private static Instant since;

	private static Instant leakedSince;

	@BeforeAll
	static void aHomeWithAReplacedSubkey() throws Exception
	{
		home = ThrowawayGnuPgHome.create(directory.resolve("home"));
		primary = home.generate("Release Test <release@example.org>", "ed25519", "cert", "0");
		home.addSubkey(primary, "ed25519", "sign", "2y");
		home.addSubkey(primary, "ed25519", "sign", "4y");
		home.addSubkey(primary, "ed25519", "sign", "4y");
		List<String> subkeys = home.listKeys().stream().filter(key -> !key.primary())
			.map(ListedKey::fingerprint).toList();
		replaced = subkeys.get(0);
		inUse = subkeys.get(1);
		leaked = subkeys.get(2);
		since = revoke(replaced, SubkeyRevocationReason.SUPERSEDED);
		leakedSince = revoke(leaked, SubkeyRevocationReason.COMPROMISED);
	}

	private static Instant revoke(final String subkey, final SubkeyRevocationReason reason)
		throws Exception
	{
		Path secretKeys = Files.write(directory.resolve("secret.asc"),
			home.exportArmoredSecretKeys(primary));
		Path certificate = Files.write(directory.resolve("public.asc"),
			home.exportArmoredPublicKey(primary));
		Path revoked = directory.resolve("revoked-as-" + reason.reasonName() + ".asc");
		Instant time = OpenPgpSubkeyRevocations
			.revoke(secretKeys, certificate, subkey, reason, revoked, home.passphrase()).revoked();
		home.importKeys(Files.readAllBytes(revoked));
		return time;
	}

	@AfterAll
	static void stopTheAgent() throws IOException
	{
		home.close();
	}

	private String lineOfSubkey(final String fingerprint)
	{
		return out.lines().filter(line -> line.startsWith("  subkey"))
			.filter(line -> line.contains(fingerprint)).findFirst()
			.orElse("no line for " + fingerprint + " in " + out);
	}

	@Test
	@DisplayName("gpg lists the replaced subkey and the one somebody else has as revoked, and the subkey in use and the primary key not")
	void gpgListsTheReplacedSubkeyAsRevoked() throws IOException
	{
		assertTrue(home.isRevoked(replaced));
		assertTrue(home.isRevoked(leaked));
		assertFalse(home.isRevoked(inUse));
		assertFalse(home.isRevoked(primary));
	}

	@Test
	@DisplayName("the line of a revoked subkey names the day it was revoked on, and whether nothing it signed counts, and no other line does")
	void status_saysOnWhichDayASubkeyWasRevoked()
	{
		assertEquals(0, run("release-key", "status", "--home", home.directory().toString()), err);

		assertTrue(lineOfSubkey(replaced).contains("[S]"), out);
		assertTrue(lineOfSubkey(replaced)
			.endsWith("  secret here  revoked " + LocalDate.ofInstant(since, ZoneOffset.UTC)), out);
		assertTrue(
			lineOfSubkey(leaked).endsWith("  secret here  revoked "
				+ LocalDate.ofInstant(leakedSince, ZoneOffset.UTC) + ", nothing it signed counts"),
			out);
		assertTrue(lineOfSubkey(inUse).contains("[S]"), out);
		assertTrue(lineOfSubkey(inUse).endsWith("  secret here"), out);
		assertEquals(2, out.lines().filter(line -> line.contains("revoked")).count(), out);
	}

	@Test
	@DisplayName("the JSON says of every key since when it is revoked, null when it is not, and whether nothing it signed counts")
	@SuppressWarnings("unchecked")
	void status_json_saysSinceWhenAKeyIsRevoked() throws Exception
	{
		assertEquals(0,
			run("release-key", "status", "--home", home.directory().toString(), "--json"), err);

		Map<String, Object> status = JsonStringToObjectExtensions.toObject(out, Map.class);
		List<Map<String, Object>> certificates = (List<Map<String, Object>>)status
			.get("certificates");
		List<Map<String, Object>> keys = (List<Map<String, Object>>)certificates.get(0).get("keys");
		assertEquals(List.of(primary, replaced, inUse, leaked),
			keys.stream().map(key -> key.get("fingerprint")).toList());
		assertTrue(keys.stream().allMatch(key -> key.containsKey("revoked")), out);
		assertEquals(Arrays.asList(null, since.toString(), null, leakedSince.toString()),
			keys.stream().map(key -> key.get("revoked")).toList());
		assertEquals(List.of(false, false, false, true),
			keys.stream().map(key -> key.get("revokedForEverythingSigned")).toList());
	}
}
