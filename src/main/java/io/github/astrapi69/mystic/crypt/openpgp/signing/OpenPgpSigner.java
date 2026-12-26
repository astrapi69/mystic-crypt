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

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.DigestInputStream;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;
import java.time.Clock;
import java.util.Date;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Pattern;

import org.bouncycastle.bcpg.KeyIdentifier;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPDetachedSignatureGenerator;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPKey.OpenPGPSecretKey;
import org.bouncycastle.openpgp.api.OpenPGPKeyReader;
import org.bouncycastle.openpgp.api.OpenPGPPolicy;
import org.bouncycastle.openpgp.api.OpenPGPSignature.OpenPGPDocumentSignature;
import org.bouncycastle.openpgp.api.SignatureParameters;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;

import io.github.astrapi69.crypt.api.algorithm.HashAlgorithm;
import io.github.astrapi69.mystic.crypt.gnupg.GnuPgHome;
import io.github.astrapi69.mystic.crypt.secret.SecretRandom;

/**
 * Makes a detached OpenPGP signature over a file, armored, as {@code gpg --armor --detach-sign}
 * writes it ({@code <file>.asc}), with exactly the key the caller names.
 * <p>
 * The key is named by its full fingerprint and used as it is, as {@code gpg --local-user
 * '<fingerprint>!'} does: when it cannot sign, the answer is a refusal with the reason, never a
 * signature by another key of the same certificate. It cannot sign when it is expired, revoked, not
 * bound to its primary key, weaker than the policy accepts or not marked for signing at the time of
 * signing, when its primary key is expired or revoked, when its secret part lies elsewhere (the
 * secret key file holds only the stub gpg writes for it, or the GnuPG home has no file of it), or
 * when the passphrase does not open it. The signature itself is made by Bouncy Castle's OpenPGP
 * implementation with its default policy, which chooses the hash algorithm; this class names the
 * key and the time, and writes the result.
 * <p>
 * Every signature is checked with the key of the certificate before it is written: a secret part
 * that does not belong to the certificate signs all the same, and such a signature is refused with
 * the reason instead of being written. So is the signature of a file that changes while it is
 * signed.
 * <p>
 * The key comes from one of two places. A secret key file is what
 * {@code gpg --armor --export-secret-subkeys} or {@code --export-secret-keys} writes: one or more
 * secret keys, armored or binary. A GnuPG home is read where gpg keeps the key, its certificate in
 * {@code pubring.kbx} and its secret part in {@code private-keys-v1.d}, without exporting it first
 * and without gpg; only the named key's file is opened.
 * <p>
 * The passphrase is the caller's: it is read, never kept, and not cleared here, since the caller
 * may need it for the next file. Bouncy Castle turns it into the bytes the key's protection asks
 * for and does not clear that copy; the caller clears its array once it is done. The decrypted
 * secret key lives only for the one signature.
 */
public final class OpenPgpSigner
{

	/** A file of a few secret keys is some kilobytes, a large RSA key ring some tens */
	private static final long MAXIMUM_SECRET_KEY_FILE_SIZE = 1024L * 1024L;

	/** A version 4 fingerprint, the form gpg names keys by */
	private static final Pattern FULL_FINGERPRINT = Pattern.compile("[0-9A-F]{40}");

	private static final HexFormat UPPER_CASE_HEX = HexFormat.of().withUpperCase();

	/**
	 * How many random bytes the name the signature is written under first carries, as 16 hex
	 * digits: the name is a dot, those digits and {@code .partial}, 25 characters whatever the
	 * signature is called
	 */
	private static final int RANDOM_PART_BYTES = 8;

	/** How much of the signed file is read at a time when its signature is checked */
	private static final int VERIFY_BUFFER_SIZE = 8192;

	private OpenPgpSigner()
	{
	}

	/**
	 * Signs the file with the named key and writes the armored detached signature, replacing a file
	 * that is already there
	 *
	 * @param file
	 *            the file to sign
	 * @param signature
	 *            where the armored signature is written; nothing is written when signing fails
	 * @param secretKeys
	 *            the file with the secret key, armored or binary, as {@code gpg --armor
	 *            --export-secret-subkeys} writes it
	 * @param signingKeyFingerprint
	 *            the full fingerprint of the key that signs, a primary key or a subkey; upper or
	 *            lower case, with or without the spaces gpg prints between its groups
	 * @param passphrase
	 *            the passphrase of that key's secret part; ignored when the secret part is not
	 *            protected. Not cleared here
	 * @return which key signed and when
	 * @throws IOException
	 *             if a file cannot be read or written, the file changes while it is signed, or the
	 *             secret key file holds no secret key that can be read
	 * @throws InvalidKeyException
	 *             if the secret key file holds no key with that fingerprint, the key cannot sign,
	 *             or its secret part does not belong to its certificate, with the reason
	 * @throws UnrecoverableKeyException
	 *             if the passphrase does not open the key's secret part
	 * @throws GeneralSecurityException
	 *             of these two kinds only
	 * @throws IllegalArgumentException
	 *             if the key is not named by a full fingerprint of 40 hex digits
	 */
	public static OpenPgpSignatureMade signDetached(final Path file, final Path signature,
		final Path secretKeys, final String signingKeyFingerprint, final char[] passphrase)
		throws IOException, GeneralSecurityException
	{
		return signDetached(file, signature, secretKeys, signingKeyFingerprint, passphrase,
			Clock.systemUTC());
	}

	/**
	 * Signs as {@link #signDetached(Path, Path, Path, String, char[])} does, with the given clock
	 * for the time of signing
	 *
	 * @param file
	 *            the file to sign
	 * @param signature
	 *            where the armored signature is written
	 * @param secretKeys
	 *            the file with the secret key
	 * @param signingKeyFingerprint
	 *            the full fingerprint of the key that signs
	 * @param passphrase
	 *            the passphrase of that key's secret part
	 * @param clock
	 *            what tells the time the signature states, and at which the key has to be able to
	 *            sign
	 * @return which key signed and when
	 * @throws IOException
	 *             if a file cannot be read or written
	 * @throws GeneralSecurityException
	 *             if the named key cannot sign
	 */
	static OpenPgpSignatureMade signDetached(final Path file, final Path signature,
		final Path secretKeys, final String signingKeyFingerprint, final char[] passphrase,
		final Clock clock) throws IOException, GeneralSecurityException
	{
		return signDetached(file, signature, secretKeys, signingKeyFingerprint, passphrase, clock,
			new BcOpenPGPImplementation());
	}

	/**
	 * Signs as {@link #signDetached(Path, Path, Path, String, char[], Clock)} does, with the given
	 * implementation of OpenPGP reading the key, signing and checking the signature
	 *
	 * @param file
	 *            the file to sign
	 * @param signature
	 *            where the armored signature is written
	 * @param secretKeys
	 *            the file with the secret key
	 * @param signingKeyFingerprint
	 *            the full fingerprint of the key that signs
	 * @param passphrase
	 *            the passphrase of that key's secret part
	 * @param clock
	 *            what tells the time the signature states, and at which the key has to be able to
	 *            sign
	 * @param implementation
	 *            the implementation of OpenPGP, Bouncy Castle's own outside the tests
	 * @return which key signed and when
	 * @throws IOException
	 *             if a file cannot be read or written
	 * @throws GeneralSecurityException
	 *             if the named key cannot sign, or the implementation refuses to sign or to check
	 *             the signature
	 */
	static OpenPgpSignatureMade signDetached(final Path file, final Path signature,
		final Path secretKeys, final String signingKeyFingerprint, final char[] passphrase,
		final Clock clock, final OpenPGPImplementation implementation)
		throws IOException, GeneralSecurityException
	{
		String fingerprint = fullFingerprint(signingKeyFingerprint);
		requireFile(file);
		OpenPGPSecretKey secretKey = secretKeyNamed(fingerprint,
			readSecretKeys(secretKeys, implementation), secretKeys);
		Date now = Date.from(clock.instant());
		requireAbleToSign(secretKey.getPublicKey(), fingerprint, now, implementation.policy());
		requireSecretPartIn(secretKey, fingerprint);
		requireOpenedBy(passphrase, secretKey, fingerprint);
		return signAndWrite(file, signature, secretKey, passphrase, now, implementation,
			fingerprint);
	}

	/**
	 * Signs the file with the named key, its secret part read from a GnuPG home, and writes the
	 * armored detached signature, replacing a file that is already there
	 *
	 * @param file
	 *            the file to sign
	 * @param signature
	 *            where the armored signature is written; nothing is written when signing fails
	 * @param gnupgHome
	 *            the GnuPG home that holds the key, for example {@code ~/.gnupg}: its certificate
	 *            in {@code pubring.kbx}, its secret part in {@code private-keys-v1.d}
	 * @param signingKeyFingerprint
	 *            the full fingerprint of the key that signs, a primary key or a subkey; upper or
	 *            lower case, with or without the spaces gpg prints between its groups
	 * @param passphrase
	 *            the passphrase gpg protects that key's secret part with; ignored when the secret
	 *            part is not protected. Not cleared here
	 * @return which key signed and when
	 * @throws IOException
	 *             if a file cannot be read or written, the file changes while it is signed, or the
	 *             GnuPG home cannot be read
	 * @throws InvalidKeyException
	 *             if the GnuPG home holds no key with that fingerprint or not its secret part, the
	 *             key cannot sign, or the secret part does not belong to its certificate, with the
	 *             reason
	 * @throws UnrecoverableKeyException
	 *             if the passphrase does not open the key's secret part
	 * @throws GeneralSecurityException
	 *             of these two kinds only
	 * @throws IllegalArgumentException
	 *             if the key is not named by a full fingerprint of 40 hex digits
	 */
	public static OpenPgpSignatureMade signDetachedFromGnuPgHome(final Path file,
		final Path signature, final Path gnupgHome, final String signingKeyFingerprint,
		final char[] passphrase) throws IOException, GeneralSecurityException
	{
		return signDetachedFromGnuPgHome(file, signature, gnupgHome, signingKeyFingerprint,
			passphrase, Clock.systemUTC());
	}

	/**
	 * Signs as {@link #signDetachedFromGnuPgHome(Path, Path, Path, String, char[])} does, with the
	 * given clock for the time of signing
	 *
	 * @param file
	 *            the file to sign
	 * @param signature
	 *            where the armored signature is written
	 * @param gnupgHome
	 *            the GnuPG home that holds the key
	 * @param signingKeyFingerprint
	 *            the full fingerprint of the key that signs
	 * @param passphrase
	 *            the passphrase of that key's secret part
	 * @param clock
	 *            what tells the time the signature states, and at which the key has to be able to
	 *            sign
	 * @return which key signed and when
	 * @throws IOException
	 *             if a file cannot be read or written
	 * @throws GeneralSecurityException
	 *             if the named key cannot sign
	 */
	static OpenPgpSignatureMade signDetachedFromGnuPgHome(final Path file, final Path signature,
		final Path gnupgHome, final String signingKeyFingerprint, final char[] passphrase,
		final Clock clock) throws IOException, GeneralSecurityException
	{
		String fingerprint = fullFingerprint(signingKeyFingerprint);
		requireFile(file);
		OpenPGPImplementation implementation = new BcOpenPGPImplementation();
		PGPPublicKeyRing certificate = new PGPPublicKeyRing(
			GnuPgHome.certificateOf(gnupgHome, fingerprint)
				.orElseThrow(() -> new InvalidKeyException(
					gnupgHome + " holds no key with the fingerprint " + fingerprint)),
			new BcKeyFingerprintCalculator());
		OpenPGPComponentKey signingKey = new OpenPGPCertificate(certificate, implementation)
			.getKey(new KeyIdentifier(UPPER_CASE_HEX.parseHex(fingerprint)));
		Date now = Date.from(clock.instant());
		requireAbleToSign(signingKey, fingerprint, now, implementation.policy());
		Path keyFile = GnuPgHome.secretKeyFileOf(gnupgHome, fingerprint)
			.orElseThrow(() -> new InvalidKeyException(gnupgHome
				+ " holds no secret part of the key " + fingerprint + ": it lies elsewhere"));
		OpenPGPSecretKey secretKey = GnuPgKeyFile.opened(certificate, signingKey.getPGPPublicKey(),
			keyFile, passphrase, fingerprint, implementation);
		return signAndWrite(file, signature, secretKey, passphrase, now, implementation,
			fingerprint);
	}

	/** Signs, checks the signature, writes it and says which key signed */
	private static OpenPgpSignatureMade signAndWrite(final Path file, final Path signature,
		final OpenPGPSecretKey secretKey, final char[] passphrase, final Date now,
		final OpenPGPImplementation implementation, final String fingerprint)
		throws IOException, GeneralSecurityException
	{
		MessageDigest signedContent = contentDigest();
		OpenPGPDocumentSignature made = sign(file, secretKey, passphrase, now, implementation,
			fingerprint, signedContent);
		requireVerifiedByTheCertificate(made.getSignature(), file, secretKey.getPublicKey(),
			implementation, fingerprint, signedContent.digest());
		write(signature, made.toAsciiArmoredString());
		return new OpenPgpSignatureMade(
			fingerprintOf(secretKey.getPublicKey().getCertificate().getPrimaryKey()), fingerprint,
			made.getCreationTime().toInstant());
	}

	/**
	 * The fingerprint as gpg compares it: 40 hex digits in upper case, the spaces gpg prints
	 * between the groups removed
	 */
	private static String fullFingerprint(final String named)
	{
		String fingerprint = Objects.requireNonNull(named, "signingKeyFingerprint").replace(" ", "")
			.toUpperCase(Locale.ROOT);
		if (!FULL_FINGERPRINT.matcher(fingerprint).matches())
		{
			throw new IllegalArgumentException(
				"name the key that signs by its full fingerprint of 40 hex digits, not '" + named
					+ "': a key ID can name more than one key");
		}
		return fingerprint;
	}

	private static List<OpenPGPKey> readSecretKeys(final Path secretKeys,
		final OpenPGPImplementation implementation) throws IOException
	{
		requireFile(secretKeys);
		long size = Files.size(secretKeys);
		if (size > MAXIMUM_SECRET_KEY_FILE_SIZE)
		{
			throw new IOException(
				secretKeys + " has " + size + " bytes, more than a secret key file is read with ("
					+ MAXIMUM_SECRET_KEY_FILE_SIZE + ")");
		}
		List<OpenPGPKey> keys;
		try
		{
			// read as keys or certificates, so that a file of public keys alone is told apart
			// from one that cannot be read at all
			keys = new OpenPGPKeyReader(implementation, implementation.policy())
				.parseKeysOrCertificates(Files.readAllBytes(secretKeys)).stream()
				.filter(OpenPGPKey.class::isInstance).map(OpenPGPKey.class::cast).toList();
		}
		catch (IOException | RuntimeException unreadable)
		{
			// the parser meets bytes somebody else wrote: whatever it throws on them, the answer
			// is that no key could be read, never a stack trace
			throw new IOException(
				secretKeys + " holds no OpenPGP secret key that can be read: " + Objects
					.toString(unreadable.getMessage(), unreadable.getClass().getSimpleName()),
				unreadable);
		}
		if (keys.isEmpty())
		{
			throw new IOException(secretKeys + " holds no OpenPGP secret key, only public keys");
		}
		return keys;
	}

	private static OpenPGPSecretKey secretKeyNamed(final String fingerprint,
		final List<OpenPGPKey> keys, final Path secretKeys) throws InvalidKeyException
	{
		for (OpenPGPKey key : keys)
		{
			for (OpenPGPSecretKey secretKey : key.getSecretKeys().values())
			{
				if (fingerprint.equals(fingerprintOf(secretKey.getPublicKey())))
				{
					return secretKey;
				}
			}
		}
		throw new InvalidKeyException(
			secretKeys + " holds no key with the fingerprint " + fingerprint);
	}

	/**
	 * Refuses a key that cannot sign now, with the reason. The primary key is asked first: when it
	 * does not count, no subkey of it does
	 */
	private static void requireAbleToSign(final OpenPGPComponentKey signingKey,
		final String fingerprint, final Date now, final OpenPGPPolicy policy)
		throws InvalidKeyException
	{
		Set<OpenPGPComponentKey> keys = new LinkedHashSet<>(
			List.of(signingKey.getCertificate().getPrimaryKey(), signingKey));
		for (OpenPGPComponentKey key : keys)
		{
			if (!key.isBoundAt(now))
			{
				throw new InvalidKeyException(whyNotBound(key, now, policy));
			}
		}
		if (!signingKey.isSigningKey(now))
		{
			throw new InvalidKeyException("the key " + fingerprint + " is not marked for signing");
		}
	}

	/** Refuses a secret key file that holds only the stub gpg writes for a key kept elsewhere */
	private static void requireSecretPartIn(final OpenPGPSecretKey secretKey,
		final String fingerprint) throws InvalidKeyException
	{
		if (secretKey.getPGPSecretKey().isPrivateKeyEmpty())
		{
			throw new InvalidKeyException("the secret key file holds only a stub of the key "
				+ fingerprint + ": its secret part lies elsewhere");
		}
	}

	/**
	 * Why a key does not count now. A key weaker than the policy accepts comes first: Bouncy Castle
	 * then rejects its self-signature as well, and the self-signature is not what the user has to
	 * change
	 */
	private static String whyNotBound(final OpenPGPComponentKey key, final Date now,
		final OpenPGPPolicy policy)
	{
		String name = (key.isPrimaryKey() ? "the primary key " : "the subkey ")
			+ fingerprintOf(key);
		if (!policy.isAcceptablePublicKey(key.getPGPPublicKey()))
		{
			return name + " is too weak for the OpenPGP policy to accept: "
				+ key.getPGPPublicKey().getBitStrength() + " bits";
		}
		if (key.getRevocation(now) != null)
		{
			return name + " is revoked";
		}
		return Optional.ofNullable(key.getKeyExpirationDateAt(now))
			.filter(Predicate.not(now::before))
			.map(expiration -> name + " has expired on " + expiration.toInstant())
			.orElse(name + " is not validly bound now");
	}

	private static void requireOpenedBy(final char[] passphrase, final OpenPGPSecretKey secretKey,
		final String fingerprint) throws UnrecoverableKeyException
	{
		if (secretKey.isLocked() && !secretKey.isPassphraseCorrect(passphrase))
		{
			throw new UnrecoverableKeyException(
				"the passphrase does not open the secret key of " + fingerprint);
		}
	}

	/** What tells two readings of the file apart */
	private static MessageDigest contentDigest() throws NoSuchAlgorithmException
	{
		return MessageDigest.getInstance(HashAlgorithm.SHA_256.getAlgorithm());
	}

	/** Signs the file; the digest is fed with what was signed */
	private static OpenPGPDocumentSignature sign(final Path file, final OpenPGPSecretKey secretKey,
		final char[] passphrase, final Date now, final OpenPGPImplementation implementation,
		final String fingerprint, final MessageDigest signedContent)
		throws IOException, InvalidKeyException
	{
		OpenPGPDetachedSignatureGenerator generator = new OpenPGPDetachedSignatureGenerator(
			implementation, implementation.policy());
		try (InputStream in = new DigestInputStream(Files.newInputStream(file), signedContent))
		{
			generator.addSigningKey(secretKey, secretKey.isLocked() ? passphrase : null,
				new SignatureParameters.Callback()
				{
					@Override
					public SignatureParameters apply(final SignatureParameters parameters)
					{
						return parameters.setSignatureCreationTime(now);
					}
				});
			return generator.sign(in).getFirst();
		}
		catch (PGPException refused)
		{
			// the checks above name every reason known here; whatever the implementation still
			// refuses is passed on with its own words
			throw new InvalidKeyException(
				"the key " + fingerprint + " cannot sign: " + refused.getMessage(), refused);
		}
	}

	/**
	 * Refuses a signature that the key of the certificate does not verify, before anything is
	 * written. Nothing else ties the secret part to the certificate: a GnuPG home's key file is
	 * found by the public part it carries and read without Bouncy Castle's own comparison
	 * ({@link GnuPgKeyFile}), and the secret part in an exported key file is taken as its key
	 * packet says. A secret part of another key signs all the same, and only a check of the
	 * signature tells. It costs a second pass over the file, and a file that changed between the
	 * two fails the check as well: then the file is the reason, not the key.
	 */
	private static void requireVerifiedByTheCertificate(final PGPSignature made, final Path file,
		final OpenPGPComponentKey signingKey, final OpenPGPImplementation implementation,
		final String fingerprint, final byte[] signedContent)
		throws IOException, GeneralSecurityException
	{
		MessageDigest checkedContent = contentDigest();
		boolean verified;
		try (InputStream in = new DigestInputStream(Files.newInputStream(file), checkedContent))
		{
			made.init(implementation.pgpContentVerifierBuilderProvider(),
				signingKey.getPGPPublicKey());
			byte[] buffer = new byte[VERIFY_BUFFER_SIZE];
			for (int read = in.read(buffer); read != -1; read = in.read(buffer))
			{
				made.update(buffer, 0, read);
			}
			verified = made.verify();
		}
		catch (PGPException unverifiable)
		{
			throw new InvalidKeyException(
				"the signature of the key " + fingerprint
					+ " cannot be checked with its certificate: " + unverifiable.getMessage(),
				unverifiable);
		}
		if (!verified)
		{
			requireUnchanged(file, signedContent, checkedContent.digest());
			throw new InvalidKeyException("the secret part of the key " + fingerprint
				+ " does not belong to its certificate: the signature it made does not verify"
				+ " with the certificate's key, so it was not written");
		}
	}

	private static void requireUnchanged(final Path file, final byte[] signedContent,
		final byte[] checkedContent) throws IOException
	{
		if (!MessageDigest.isEqual(signedContent, checkedContent))
		{
			throw new IOException(
				file + " changed while it was signed, so its signature was not written: sign it"
					+ " again once nothing writes to it any more");
		}
	}

	/**
	 * Writes the signature into a new file beside its place first and moves it there, so that a
	 * failed write leaves neither a half signature nor an older one gone
	 */
	private static void write(final Path signature, final String armored) throws IOException
	{
		write(signature, armored, HexFormat.of().formatHex(SecretRandom.bytes(RANDOM_PART_BYTES)),
			OpenPgpSigner::moveIntoPlace);
	}

	/**
	 * Writes the signature into a new file in the directory of its place, named a dot, the given
	 * random part and {@code .partial}, and moves it there with the given move. The file written
	 * first is removed again only when the write or the move failed, and the failure is what is
	 * thrown. A signature is public, so the file gets the permissions any other new file of the
	 * user gets there: the mode the umask leaves, or the access the directory hands on
	 *
	 * @param signature
	 *            where the signature goes
	 * @param armored
	 *            the signature, ASCII armored
	 * @param randomPart
	 *            the random part of the name it is written under first
	 * @param move
	 *            how the written file is moved into place
	 * @throws IOException
	 *             when the armored text is not ASCII, before any file is created, or when the file
	 *             cannot be created, written or moved
	 */
	static void write(final Path signature, final String armored, final String randomPart,
		final Move move) throws IOException
	{
		byte[] bytes = asciiOf(armored);
		Path written = signature.resolveSibling("." + randomPart + ".partial");
		OutputStream out = Files.newOutputStream(written, StandardOpenOption.CREATE_NEW,
			StandardOpenOption.WRITE);
		try
		{
			try (out)
			{
				out.write(bytes);
			}
			move.move(written, signature);
		}
		catch (IOException | RuntimeException | Error notMoved)
		{
			removeAfterAFailure(written, notMoved);
			throw notMoved;
		}
	}

	/**
	 * How a written signature is moved into its place: a parameter of
	 * {@link #write(Path, String, String, Move)} so that a test can watch the step
	 */
	@FunctionalInterface
	interface Move
	{

		/**
		 * Moves the written file into its place
		 *
		 * @param written
		 *            the file the signature was written into
		 * @param signature
		 *            where the signature goes
		 * @throws IOException
		 *             when it cannot be moved; the file is then not moved
		 */
		void move(Path written, Path signature) throws IOException;
	}

	/**
	 * Moves the written file into its place in one step: what is there is replaced at once or not
	 * at all
	 */
	private static void moveIntoPlace(final Path written, final Path signature) throws IOException
	{
		Files.move(written, signature, StandardCopyOption.REPLACE_EXISTING,
			StandardCopyOption.ATOMIC_MOVE);
	}

	/**
	 * Removes the file written first after the write or the move failed; a removal that fails too
	 * is added to that failure rather than taking its place
	 */
	private static void removeAfterAFailure(final Path written, final Throwable failure)
	{
		try
		{
			Files.deleteIfExists(written);
		}
		catch (IOException notRemoved)
		{
			failure.addSuppressed(notRemoved);
		}
	}

	/**
	 * The armored text as ASCII, refused when a character of it is not ASCII rather than written
	 * with a replacement
	 */
	private static byte[] asciiOf(final String armored) throws CharacterCodingException
	{
		ByteBuffer encoded = StandardCharsets.US_ASCII.newEncoder()
			.encode(CharBuffer.wrap(armored));
		byte[] bytes = new byte[encoded.remaining()];
		encoded.get(bytes);
		return bytes;
	}

	private static void requireFile(final Path file) throws IOException
	{
		if (!Files.isRegularFile(file))
		{
			throw new IOException(file + " is not a file");
		}
	}

	private static String fingerprintOf(final OpenPGPComponentKey key)
	{
		return UPPER_CASE_HEX.formatHex(key.getPGPPublicKey().getFingerprint());
	}
}
