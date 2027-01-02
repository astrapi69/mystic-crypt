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
package io.github.astrapi69.mystic.crypt.gnupg;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * A GnuPG home in a temporary directory, written by gpg itself: the keys the reader is tested on
 * are exactly what gpg writes, not what a test believes gpg writes. Every call names the directory
 * with {@code --homedir}, so the real keyring of the machine is never touched, and {@link #close()}
 * stops the agent gpg started for it.
 * <p>
 * The passphrase is made up per run, so nothing here reads as a credential.
 */
public final class ThrowawayGnuPgHome implements AutoCloseable
{

	/** How long one gpg call may take; generating an RSA key is the slowest, a few seconds */
	private static final long TIMEOUT_SECONDS = 120;

	/** gpg's own default, which Ubuntu's gpg 2.4.8 asks for before it makes an Ed448 key */
	private static final String GPGS_OWN_COMPLIANCE = "--compliance=gnupg";

	/**
	 * What gpg answers when it cannot read the key file it has just written itself. GnuPG writes a
	 * key file through {@code nvc_set_private_key} ({@code common/name-value.c}, unchanged from
	 * 2.4.4 to 2.4.8 and in 2.5.25): it prints the key as an advanced S-expression, in which a salt
	 * or a nonce whose bytes are all printable becomes a quoted string, and then drops every space
	 * that follows another space or a parenthesis, inside such a string too. The value is then a
	 * byte short, and the agent refuses it ({@code agent/protect.c}: a salt that is not 8 bytes, a
	 * nonce that is not 12). Reckoned from libgcrypt's rule for a quoted string, about one
	 * protected key in 20,000 is written so; symfony/symfony#69799 found the same cause and about
	 * one in 18,000. Here it failed the backsig of a new subkey (run 51773923838, attempt 1)
	 */
	private static final String CORRUPTED_PROTECTION = "Corrupted protection";

	/**
	 * What gpg answers when it does not find the secret key it has just made. With gpg 2.4.4 it
	 * answered 31 of 3200 generations of an Ed448 key so and none of 1000 of an Ed25519 key. The
	 * public point of all 31 begins with the byte 02, 03 or 40, which also marks the form a point
	 * is written in
	 */
	private static final String SECRET_KEY_NOT_FOUND = "key generation failed: No secret key";

	private final Path directory;

	private final Path log;

	private final String passphrase;

	/** The gpg that is run, {@code gpg} from the path unless a test of this class names another */
	private final String gpg;

	private ThrowawayGnuPgHome(final Path directory, final String passphrase, final String gpg)
	{
		this.directory = directory;
		this.passphrase = passphrase;
		this.gpg = gpg;
		this.log = directory.resolveSibling(directory.getFileName() + "-gpg.log");
	}

	/**
	 * Creates an empty GnuPG home, readable by its owner only, as gpg requires
	 *
	 * @param directory
	 *            the directory, created when it does not exist
	 * @return the home
	 */
	public static ThrowawayGnuPgHome create(final Path directory) throws IOException
	{
		return create(directory, "gpg");
	}

	/**
	 * Waits for the second after the given one. gpg takes a further binding or revocation of a key
	 * only when it is dated later than the one before, and it is dated to the second
	 */
	static void waitUntilTheSecondIsOver(final Instant second) throws InterruptedException
	{
		Thread.sleep(Duration.between(Instant.now(), second.plusSeconds(1)));
	}

	/**
	 * Creates an empty GnuPG home that runs the given gpg
	 *
	 * @param directory
	 *            the directory, created when it does not exist
	 * @param gpg
	 *            the gpg to run
	 * @return the home
	 */
	static ThrowawayGnuPgHome create(final Path directory, final String gpg) throws IOException
	{
		Files.createDirectories(directory);
		Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"));
		return new ThrowawayGnuPgHome(directory, "throwaway-" + UUID.randomUUID(), gpg);
	}

	/**
	 * This home at another place: the caller has copied its files there, and the copy becomes a
	 * home of its own, with this home's passphrase, so that the copied secret keys open, and with
	 * an agent of its own, which its first gpg call starts
	 *
	 * @param copy
	 *            the directory that holds the copied files
	 * @return the home over the copy
	 */
	ThrowawayGnuPgHome at(final Path copy) throws IOException
	{
		Files.setPosixFilePermissions(copy, PosixFilePermissions.fromString("rwx------"));
		return new ThrowawayGnuPgHome(copy, passphrase, gpg);
	}

	public Path directory()
	{
		return directory;
	}

	/**
	 * Generates a primary key whose secret part is protected with this home's passphrase
	 *
	 * @return the fingerprint of the new primary key
	 */
	public String generate(final String userId, final String algorithm, final String usage,
		final String expiry) throws IOException
	{
		if ("ed448".equals(algorithm))
		{
			generating(passphrase, GPGS_OWN_COMPLIANCE, "--quick-gen-key", userId, algorithm, usage,
				expiry);
		}
		else
		{
			generating(passphrase, "--quick-gen-key", userId, algorithm, usage, expiry);
		}
		return primaryFingerprintOf(userId);
	}

	/**
	 * Generates a primary key whose secret part is not protected at all, which gpg writes as a
	 * {@code private-key} rather than a {@code protected-private-key}
	 *
	 * @return the fingerprint of the new primary key
	 */
	String generateUnprotected(final String userId, final String algorithm, final String usage)
		throws IOException
	{
		generating("", GPGS_OWN_COMPLIANCE, "--quick-gen-key", userId, algorithm, usage, "0");
		return primaryFingerprintOf(userId);
	}

	/**
	 * Generates a primary key that never expires and names another key of this home as its
	 * designated revoker, the one that may revoke it
	 *
	 * @return the fingerprint of the new primary key
	 */
	String generateNaming(final String revoker, final String userId, final String algorithm,
		final String usage) throws IOException
	{
		generating(passphrase, "--add-desig-revoker", revoker, "--quick-gen-key", userId, algorithm,
			usage, "0");
		return primaryFingerprintOf(userId);
	}

	/** Adds a subkey to the key with the given fingerprint */
	public void addSubkey(final String fingerprint, final String algorithm, final String usage,
		final String expiry) throws IOException
	{
		generating(passphrase, "--quick-add-key", fingerprint, algorithm, usage, expiry);
	}

	/**
	 * Generates a key as gpg does, and once more when gpg could not read the key file it had just
	 * written ({@link #CORRUPTED_PROTECTION}) or did not find the key in it
	 * ({@link #SECRET_KEY_NOT_FOUND}). gpg then saved nothing of the key but that file, which is
	 * removed first, so the home holds what one generation leaves
	 */
	private void generating(final String passphraseToUse, final String... command)
		throws IOException
	{
		Path privateKeys = directory.resolve(GnuPgHome.PRIVATE_KEYS);
		Set<Path> before = filesIn(privateKeys);
		try
		{
			gpg(passphraseToUse, command);
		}
		catch (IOException refused)
		{
			if (Stream.of(CORRUPTED_PROTECTION, SECRET_KEY_NOT_FOUND)
				.noneMatch(refused.getMessage()::contains))
			{
				throw refused;
			}
			for (Path leftBehind : filesIn(privateKeys))
			{
				if (!before.contains(leftBehind))
				{
					Files.delete(leftBehind);
				}
			}
			gpg(passphraseToUse, command);
		}
	}

	private static Set<Path> filesIn(final Path directory) throws IOException
	{
		if (!Files.isDirectory(directory))
		{
			return Set.of();
		}
		try (Stream<Path> files = Files.list(directory))
		{
			return files.collect(Collectors.toSet());
		}
	}

	/** Adds a user ID to the key with the given fingerprint */
	void addUserId(final String fingerprint, final String userId) throws IOException
	{
		gpg(passphrase, "--quick-add-uid", fingerprint, userId);
	}

	/** Gives a subkey another expiry, counted from now, {@code 3y} for one, {@code 0} for never */
	public void setExpiry(final String primaryFingerprint, final String subkeyFingerprint,
		final String expiry) throws IOException
	{
		gpg(passphrase, "--quick-set-expire", primaryFingerprint, expiry, subkeyFingerprint);
	}

	/** Has one key of this home sign another one, with a signature gpg never exports */
	void signLocally(final String signer, final String signed) throws IOException
	{
		gpg(passphrase, "--local-user", signer, "--quick-lsign-key", signed);
	}

	/** Revokes one user ID of the key with the given fingerprint, which keeps at least one more */
	void revokeUserId(final String fingerprint, final String userId) throws IOException
	{
		gpg(passphrase, "--quick-revoke-uid", fingerprint, userId);
	}

	/**
	 * Revokes the primary key with the given fingerprint with the revocation certificate gpg wrote
	 * for it, whose first armor line gpg comments out with a colon until somebody means it
	 */
	void revokeWithItsCertificate(final String fingerprint) throws IOException
	{
		Path certificate = directory.resolve(GnuPgHome.REVOCATIONS).resolve(fingerprint + ".rev");
		importKeys(Files.readString(certificate, StandardCharsets.UTF_8)
			.replace("\n:-----BEGIN", "\n-----BEGIN").getBytes(StandardCharsets.UTF_8));
	}

	/**
	 * Has the designated revoker of a key revoke it, whose secret key lies in this home without a
	 * passphrase. gpg asks whether that is wanted, for a reason and for words about it, and once
	 * more
	 *
	 * @param fingerprint
	 *            the fingerprint of the key that names the revoker
	 * @return the revoked key as gpg writes it, armored: the key without its subkeys, the
	 *         revocation behind its primary key
	 */
	byte[] revokeAsItsDesignatedRevoker(final String fingerprint) throws IOException
	{
		return run("y\n1\n\ny\n".getBytes(StandardCharsets.UTF_8), "--no-batch", "--command-fd",
			"0", "--desig-revoke", fingerprint);
	}

	/**
	 * Has the designated revoker of a key revoke it and takes the revocation into this home. gpg
	 * adds it, and then ends with an error all the same: it takes the file it wrote itself for an
	 * invalid revocation of the revoker as well. So the key listing says whether it arrived
	 */
	void revokeWithItsDesignatedRevoker(final String fingerprint) throws IOException
	{
		byte[] revoked = revokeAsItsDesignatedRevoker(fingerprint);
		try
		{
			importKeys(revoked);
		}
		catch (IOException exception)
		{
			if (!isRevoked(fingerprint))
			{
				throw exception;
			}
		}
	}

	/**
	 * Takes the primary key offline the way the release key is: its secret part leaves this home,
	 * the subkeys stay. The file gpg keeps it in is deleted, which is what is left once it was
	 * moved to an offline medium
	 */
	public void takePrimaryOffline(final String fingerprint) throws IOException
	{
		for (String[] fields : colons("--with-keygrip", "--list-secret-keys", fingerprint))
		{
			if ("grp".equals(fields[0]))
			{
				Files.delete(directory.resolve("private-keys-v1.d").resolve(fields[9] + ".key"));
				return;
			}
		}
		throw new IOException("gpg names no keygrip for " + fingerprint);
	}

	/** The public part of the key with the given fingerprint, as gpg exports it */
	byte[] exportPublicKey(final String fingerprint) throws IOException
	{
		return run(null, "--export", fingerprint);
	}

	/** The public part of the key with the given fingerprint, armored */
	public byte[] exportArmoredPublicKey(final String fingerprint) throws IOException
	{
		return run(null, "--armor", "--export", fingerprint);
	}

	/**
	 * The secret key ring of the key with the given fingerprint, armored, as {@code gpg --armor
	 * --export-secret-keys} writes it onto an offline medium: the primary key's secret part, or
	 * only its stub once the primary key was taken offline
	 */
	public byte[] exportArmoredSecretKeys(final String fingerprint) throws IOException
	{
		return run((passphrase + "\n").getBytes(StandardCharsets.UTF_8), "--pinentry-mode",
			"loopback", "--passphrase-fd", "0", "--armor", "--export-secret-keys", fingerprint);
	}

	/** An armored detached signature over the given bytes, made with the given key */
	public byte[] detachSign(final String fingerprint, final byte[] content) throws IOException
	{
		Path document = directory.resolveSibling(directory.getFileName() + "-signed.txt");
		Files.write(document, content);
		gpg(passphrase, "--local-user", fingerprint + "!", "--armor", "--detach-sign", "--output",
			document + ".asc", document.toString());
		return Files.readAllBytes(Path.of(document + ".asc"));
	}

	/**
	 * Has gpg verify a detached signature over a document against the keys of this home
	 *
	 * @return what gpg wrote to its status channel, one line per status, among them
	 *         {@code [GNUPG:] VALIDSIG} with the fingerprint of the key that signed first and that
	 *         of its primary key last
	 * @throws IOException
	 *             when gpg does not accept the signature, with gpg's reason
	 */
	public String verify(final Path document, final Path signature) throws IOException
	{
		return new String(
			run(null, "--status-fd", "1", "--verify", signature.toString(), document.toString()),
			StandardCharsets.UTF_8);
	}

	/**
	 * The passphrase that protects the secret keys of this home, for a test that opens them without
	 * gpg; it was made up for this home and protects nothing else
	 *
	 * @return a copy of the passphrase
	 */
	public char[] passphrase()
	{
		return passphrase.toCharArray();
	}

	/**
	 * Imports an X.509 certificate with gpgsm, which keeps it in the same {@code pubring.kbx} as
	 * gpg's OpenPGP certificates
	 */
	public void importX509(final Path certificate) throws IOException
	{
		execute(null, List.of("gpgsm", "--homedir", directory.toString(), "--batch", "--no-tty",
			"--disable-dirmngr", "--import", certificate.toString()));
	}

	/** Imports keys gpg exported, here without any secret part */
	public void importKeys(final byte[] exported) throws IOException
	{
		run(exported, "--import");
	}

	/**
	 * The keygrip gpg names each key of this home by, the name of the key's file in
	 * {@code private-keys-v1.d}
	 *
	 * @return the keygrip of every primary key and subkey gpg lists, by the key's fingerprint
	 */
	Map<String, String> keygrips() throws IOException
	{
		Map<String, String> keygrips = new LinkedHashMap<>();
		String fingerprint = null;
		for (String[] fields : colons("--with-keygrip", "--with-subkey-fingerprint", "--list-keys"))
		{
			if ("fpr".equals(fields[0]))
			{
				fingerprint = fields[9];
			}
			else if ("grp".equals(fields[0]) && fingerprint != null)
			{
				keygrips.put(fingerprint, fields[9]);
				fingerprint = null;
			}
		}
		return keygrips;
	}

	/**
	 * What gpg itself says about every key in this home, the answer the reader is measured against
	 *
	 * @return one entry per primary key and subkey that gpg lists
	 */
	public List<ListedKey> listKeys() throws IOException
	{
		List<String> withSecret = new ArrayList<>();
		for (ListedKey listed : listed("--list-secret-keys"))
		{
			if (listed.secretHere())
			{
				withSecret.add(listed.fingerprint());
			}
		}
		List<ListedKey> keys = new ArrayList<>();
		for (ListedKey listed : listed("--list-keys"))
		{
			keys.add(new ListedKey(listed.fingerprint(), listed.primary(), listed.algorithm(),
				listed.bits(), listed.curve(), listed.capabilities(), listed.created(),
				listed.expires(), withSecret.contains(listed.fingerprint())));
		}
		return keys;
	}

	/**
	 * Whether gpg lists the key or the subkey as revoked
	 *
	 * @param fingerprint
	 *            its fingerprint
	 * @return whether gpg takes it for revoked
	 */
	public boolean isRevoked(final String fingerprint) throws IOException
	{
		String validity = null;
		for (String[] fields : colons("--with-subkey-fingerprint", "--list-keys"))
		{
			if (List.of("pub", "sub").contains(fields[0]))
			{
				validity = fields[1];
			}
			else if ("fpr".equals(fields[0]) && fingerprint.equals(fields[9]))
			{
				return "r".equals(validity);
			}
		}
		throw new IOException("gpg does not list " + fingerprint);
	}

	private List<ListedKey> listed(final String command) throws IOException
	{
		List<ListedKey> keys = new ArrayList<>();
		String[] pending = null;
		for (String[] fields : colons("--with-subkey-fingerprint", command))
		{
			if (List.of("pub", "sub", "sec", "ssb").contains(fields[0]))
			{
				pending = fields;
			}
			else if ("fpr".equals(fields[0]) && pending != null)
			{
				keys.add(listedKey(pending, fields[9]));
				pending = null;
			}
		}
		return keys;
	}

	private static ListedKey listedKey(final String[] fields, final String fingerprint)
	{
		StringBuilder capabilities = new StringBuilder();
		fields[11].chars().filter(Character::isLowerCase).forEach(capabilities::appendCodePoint);
		return new ListedKey(fingerprint, "pub".equals(fields[0]) || "sec".equals(fields[0]),
			Integer.parseInt(fields[3]), Integer.parseInt(fields[2]),
			fields.length > 16 ? fields[16] : "", capabilities.toString(),
			Instant.ofEpochSecond(Long.parseLong(fields[5])),
			fields[6].isEmpty() ? null : Instant.ofEpochSecond(Long.parseLong(fields[6])),
			fields.length > 14 && "+".equals(fields[14]));
	}

	private String primaryFingerprintOf(final String userId) throws IOException
	{
		for (String[] fields : colons("--list-keys", "=" + userId))
		{
			if ("fpr".equals(fields[0]))
			{
				return fields[9];
			}
		}
		throw new IOException("gpg lists no key for " + userId);
	}

	private List<String[]> colons(final String... command) throws IOException
	{
		List<String> arguments = new ArrayList<>(List.of("--with-colons"));
		arguments.addAll(List.of(command));
		String output = new String(run(null, arguments.toArray(String[]::new)),
			StandardCharsets.UTF_8);
		List<String[]> lines = new ArrayList<>();
		for (String line : output.split("\n"))
		{
			lines.add(line.split(":", -1));
		}
		return lines;
	}

	private void gpg(final String passphraseToUse, final String... command) throws IOException
	{
		List<String> arguments = new ArrayList<>(
			List.of("--pinentry-mode", "loopback", "--passphrase-fd", "0"));
		arguments.addAll(List.of(command));
		run((passphraseToUse + "\n").getBytes(StandardCharsets.UTF_8),
			arguments.toArray(String[]::new));
	}

	private byte[] run(final byte[] input, final String... command) throws IOException
	{
		List<String> arguments = new ArrayList<>(
			List.of(gpg, "--homedir", directory.toString(), "--batch", "--no-tty", "--yes"));
		arguments.addAll(List.of(command));
		return execute(input, arguments);
	}

	private byte[] execute(final byte[] input, final List<String> arguments) throws IOException
	{
		long logBefore = Files.exists(log) ? Files.size(log) : 0;
		ProcessBuilder builder = new ProcessBuilder(arguments)
			.redirectError(ProcessBuilder.Redirect.appendTo(log.toFile()));
		builder.environment().put("LC_ALL", "C");
		builder.environment().remove("GNUPGHOME");
		Process process = builder.start();
		try (OutputStream in = process.getOutputStream())
		{
			if (input != null)
			{
				in.write(input);
			}
		}
		byte[] output = process.getInputStream().readAllBytes();
		awaitSuccess(process, arguments, logBefore);
		return output;
	}

	private void awaitSuccess(final Process process, final List<String> arguments,
		final long logBefore) throws IOException
	{
		try
		{
			if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS))
			{
				process.destroyForcibly();
				throw new IOException("did not finish within " + TIMEOUT_SECONDS + " seconds: "
					+ arguments + ", gpg answered: " + whatThisCallWrote(logBefore));
			}
		}
		catch (InterruptedException exception)
		{
			Thread.currentThread().interrupt();
			throw new IOException("interrupted while waiting for " + arguments, exception);
		}
		if (process.exitValue() != 0)
		{
			throw new IOException("exit code " + process.exitValue() + " from " + arguments
				+ ", gpg answered: " + whatThisCallWrote(logBefore));
		}
	}

	/**
	 * Everything gpg wrote to standard error for this home so far, for the report of a failed test
	 * (#309)
	 *
	 * @return the log, or a line saying gpg wrote nothing
	 */
	String gpgLog() throws IOException
	{
		String wholeLog = Files.exists(log) ? Files.readString(log, StandardCharsets.UTF_8) : "";
		return wholeLog.isBlank() ? "nothing on standard error" : wholeLog.strip();
	}

	/**
	 * What this call wrote to standard error, read back from the log, so that a failure carries
	 * gpg's reason into the test report itself: the log lies next to the home in the test's
	 * {@code @TempDir}, which JUnit deletes when the test ends, and a message that only pointed to
	 * it said nothing once the test was over (#309, as astrapi69/mystic-crypt-ui#940)
	 */
	private String whatThisCallWrote(final long logBefore) throws IOException
	{
		byte[] wholeLog = Files.exists(log) ? Files.readAllBytes(log) : new byte[0];
		int from = (int)Math.min(logBefore, wholeLog.length);
		String answer = new String(wholeLog, from, wholeLog.length - from, StandardCharsets.UTF_8)
			.strip();
		return answer.isEmpty() ? "nothing on standard error" : answer;
	}

	/** Stops the agent gpg started for this home, so no process outlives the test */
	@Override
	public void close() throws IOException
	{
		execute(null, List.of("gpgconf", "--homedir", directory.toString(), "--kill", "all"));
	}

	/**
	 * One key as gpg lists it with {@code --with-colons}
	 *
	 * @param fingerprint
	 *            the fingerprint
	 * @param primary
	 *            whether it is the primary key
	 * @param algorithm
	 *            the OpenPGP algorithm number
	 * @param bits
	 *            the size gpg names
	 * @param curve
	 *            the curve gpg names, empty for RSA
	 * @param capabilities
	 *            the key's own capabilities in gpg's letters and order, for example {@code sc}
	 * @param created
	 *            when it was created
	 * @param expires
	 *            when it expires, null for never
	 * @param secretHere
	 *            whether gpg has its secret part in this home
	 */
	public record ListedKey(String fingerprint, boolean primary, int algorithm, int bits,
		String curve, String capabilities, Instant created, Instant expires, boolean secretHere) {
	}
}
