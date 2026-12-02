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
package io.github.astrapi69.mystic.crypt.openpgp;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Date;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Predicate;
import java.util.stream.StreamSupport;

import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPObjectFactory;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureException;
import org.bouncycastle.openpgp.PGPSignatureList;
import org.bouncycastle.openpgp.PGPUtil;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPSignatureChain;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPUserId;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKeyReader;
import org.bouncycastle.openpgp.api.OpenPGPSignature.OpenPGPDocumentSignature;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;

import io.github.astrapi69.throwable.RuntimeExceptionDecorator;

/**
 * Verifies a detached OpenPGP signature over a file ({@code <file>.asc}, as Apache projects, JDK
 * builds and this family's releases publish it) against public keys the caller names.
 * <p>
 * What makes a signature valid is judged by Bouncy Castle's OpenPGP implementation and its default
 * policy, not by this class, which only asks it and puts its answer into words. A signature is
 * valid when all of this holds:
 * <ul>
 * <li>the key that made it is a primary key of the given set, or a subkey validly bound to
 * one;</li>
 * <li>when the signature was made, that key and its primary key were not expired, not revoked and
 * marked for signing. A key revoked as compromised, or without a stated reason, is revoked for
 * every signature it ever made;</li>
 * <li>it is a signature over a document, binary or text, its digest matches the file, and the
 * policy accepts its hash algorithm and its key: SHA-1, MD5 and RIPEMD-160 are not accepted for a
 * signature over a file, nor is a DSA key or an RSA key of less than 2000 bits;</li>
 * <li>it carries no critical subpacket the implementation does not know, is not dated in the
 * future, and has not expired itself.</li>
 * </ul>
 * <p>
 * The key file is read as an import into a key ring reads it: copies of one key are merged before
 * anything is judged, so a revocation or a later expiry that only one copy carries counts, and a
 * revocation certificate that stands in the file as a block of its own counts for the key it
 * verifies against.
 * <p>
 * What it does not say:
 * <ul>
 * <li>Valid is not trusted: no web of trust and no certification by others is looked at. Which key
 * to believe is the caller's choice of the key file.</li>
 * <li>The time a signature was made is what the signature states. Whoever holds the secret key of
 * an expired or retired key can date a signature into the time that key counted; only a key revoked
 * as compromised counts for nothing whatever time a signature states.</li>
 * <li>A text signature covers the text and not its line endings: a file that differs from the
 * signed one only in its line endings matches it, as it does for gpg. The answer names the
 * {@link OpenPgpSignatureCheck#kind() kind} of the signature, so that "valid" is not read as "byte
 * for byte" where the signature does not say that.</li>
 * <li>A revocation made by another key, a designated revoker, is not taken into account.</li>
 * </ul>
 */
public final class OpenPgpSignatures
{

	/** A detached signature is a few hundred bytes; several of them in one file stay far below */
	private static final long MAXIMUM_SIGNATURE_FILE_SIZE = 1024L * 1024L;

	/** The KEYS file of a large project is a few megabytes */
	private static final long MAXIMUM_KEY_FILE_SIZE = 32L * 1024L * 1024L;

	/**
	 * A file of several signers holds a handful of signatures. Each one by a given key is a pass
	 * over the signed file, so a file with more than this many is not checked at all
	 */
	private static final int MAXIMUM_SIGNATURES = 32;

	/** The armor of a public key, and of a revocation certificate as gpg writes it */
	private static final String PUBLIC_KEY_BLOCK = "PGP PUBLIC KEY BLOCK";

	/** The armor of a signature; a file can hold several blocks, one after the other */
	private static final String SIGNATURE_BLOCK = "PGP SIGNATURE";

	private static final HexFormat UPPER_CASE_HEX = HexFormat.of().withUpperCase();

	private OpenPgpSignatures()
	{
	}

	/**
	 * Verifies the detached signature over the given file against the given public keys
	 *
	 * @param file
	 *            the file that was signed
	 * @param signature
	 *            the detached signature, armored ({@code .asc}) or binary ({@code .sig}); of
	 *            several signatures in it the first valid one answers
	 * @param keys
	 *            the public keys to check against: one armored key, or a file of several armored
	 *            keys with text between them, as the {@code KEYS} file of an Apache project is
	 * @return whether the signature is valid for one of the keys, and which key made it
	 * @throws IOException
	 *             if the check could not be made: one of the three is no file, cannot be read or is
	 *             too large, the signature file holds no OpenPGP signature or more of them than are
	 *             checked, or the key file holds no public key that can be read. This is never the
	 *             answer to a signature that is not valid
	 */
	public static OpenPgpSignatureCheck verifyDetached(final Path file, final Path signature,
		final Path keys) throws IOException
	{
		return verifyDetached(file, signature, keys, Clock.systemUTC());
	}

	/**
	 * Verifies as {@link #verifyDetached(Path, Path, Path)} does, with the given clock for "now"
	 *
	 * @param file
	 *            the file that was signed
	 * @param signature
	 *            the detached signature
	 * @param keys
	 *            the public keys to check against
	 * @param clock
	 *            what tells the current time, against which a signature from the future and an
	 *            expired signature are judged
	 * @return whether the signature is valid for one of the keys, and which key made it
	 * @throws IOException
	 *             if the check could not be made
	 */
	static OpenPgpSignatureCheck verifyDetached(final Path file, final Path signature,
		final Path keys, final Clock clock) throws IOException
	{
		// asked first: a signature by none of the given keys is answered without reading the
		// file, and a file that is not there must not come back as a signature that is not valid
		requireFile(file);
		OpenPGPImplementation implementation = new BcOpenPGPImplementation();
		GivenKeys givenKeys = readKeys(keys, implementation);
		OpenPgpSignatureCheck answer = null;
		for (PGPSignature candidate : readSignatures(signature, implementation))
		{
			OpenPgpSignatureCheck check = check(candidate, file, givenKeys, implementation,
				clock.instant());
			if (check.valid())
			{
				return check;
			}
			if (answer == null || answer.primaryKeyFingerprint().isEmpty())
			{
				// of signatures that are not valid, the first by a given key answers
				answer = check;
			}
		}
		return answer;
	}

	private static OpenPgpSignatureCheck check(final PGPSignature signature, final Path file,
		final GivenKeys givenKeys, final OpenPGPImplementation implementation, final Instant now)
		throws IOException
	{
		Instant created = signature.getCreationTime().toInstant();
		OpenPgpSignatureKind kind = kindOf(signature);
		if (kind == OpenPgpSignatureKind.NOT_OVER_A_FILE)
		{
			// asked before its maker is looked for: a signature over a key names no maker of a file
			return new OpenPgpSignatureCheck(false,
				String.format(
					"it is not a signature over a file but an OpenPGP signature of type 0x%02X",
					signature.getSignatureType()),
				kind, "", "", List.of(), created);
		}
		OpenPGPComponentKey signingKey = givenKeys.signingKeyOf(signature);
		if (signingKey == null)
		{
			return new OpenPgpSignatureCheck(false, givenKeys.whyNoneSigned(signature), kind, "",
				"", List.of(), created);
		}
		Signer signer = Signer.of(signingKey, created, kind);
		OpenPGPDocumentSignature document = new OpenPGPDocumentSignature(signature, signingKey);
		List<String> userIdsThen;
		try
		{
			signature.init(implementation.pgpContentVerifierBuilderProvider(),
				signingKey.getPGPPublicKey());
			update(signature, file);
			if (!document.verify())
			{
				return signer.notValid("it does not match the file: the file is not the one that "
					+ "was signed, or the signature belongs to another file");
			}
			if (!document.isValidAt(signature.getCreationTime(), implementation.policy()))
			{
				return signer
					.notValid(whyTheKeyDidNotCount(signingKey, signature.getCreationTime()));
			}
			userIdsThen = namesOf(
				signingKey.getCertificate().getValidUserIds(signature.getCreationTime()));
		}
		catch (PGPSignatureException refused)
		{
			return signer.notValid("the signature is refused: " + refused.getMessage());
		}
		catch (PGPException | RuntimeException unverifiable)
		{
			// a signature that claims another algorithm than its key has, or values no key of
			// that kind can check, is written by whoever made the file: whatever the
			// implementation throws on it, the answer is a signature that is not valid
			return signer.notValid("it cannot be checked with the key it names: " + Objects
				.toString(unverifiable.getMessage(), unverifiable.getClass().getSimpleName()));
		}
		return signer.judgedNow(document, now, userIdsThen);
	}

	private static OpenPgpSignatureKind kindOf(final PGPSignature signature)
	{
		return switch (signature.getSignatureType())
		{
			case PGPSignature.BINARY_DOCUMENT -> OpenPgpSignatureKind.BINARY;
			case PGPSignature.CANONICAL_TEXT_DOCUMENT -> OpenPgpSignatureKind.TEXT;
			default -> OpenPgpSignatureKind.NOT_OVER_A_FILE;
		};
	}

	private static void update(final PGPSignature signature, final Path file) throws IOException
	{
		try (InputStream in = Files.newInputStream(file))
		{
			byte[] buffer = new byte[8192];
			for (int read = in.read(buffer); read != -1; read = in.read(buffer))
			{
				signature.update(buffer, 0, read);
			}
		}
	}

	/**
	 * Puts into words why the implementation did not count the signing key at the given time; the
	 * verdict itself is the implementation's. The primary key is asked first: when it does not
	 * count, no subkey of it does
	 */
	private static String whyTheKeyDidNotCount(final OpenPGPComponentKey signingKey, final Date at)
	{
		OpenPGPComponentKey primaryKey = signingKey.getCertificate().getPrimaryKey();
		for (OpenPGPComponentKey key : List.of(primaryKey, signingKey))
		{
			if (key.isBoundAt(at))
			{
				continue;
			}
			String name = key.isPrimaryKey()
				? "the signer's primary key"
				: "the subkey that signed";
			if (key.getRevocation(at) != null)
			{
				return name + " is revoked";
			}
			return expirationBefore(key, at)
				.map(expiration -> name + " had expired on " + expiration.toInstant()
					+ ", before the signature was made")
				.orElse(name + " was not validly bound when the signature was made");
		}
		// both keys are bound, so what the implementation missed is the use the key is marked for
		return "the key that signed is not marked for signing";
	}

	/**
	 * The latest expiration at or before the given time that a self-signature in effect then gives
	 * the key. It only words an answer the implementation has given: a key that is not bound at
	 * that time, is not revoked and has such an expiration has expired
	 */
	private static Optional<Date> expirationBefore(final OpenPGPComponentKey key, final Date at)
	{
		OpenPGPComponentKey primaryKey = key.getCertificate().getPrimaryKey();
		Iterable<OpenPGPSignatureChain> selfSignatures = key.getSignatureChains()
			.fromOrigin(primaryKey).getChainsAt(at).getCertifications();
		return StreamSupport.stream(selfSignatures.spliterator(), false)
			.map(selfSignature -> selfSignature.getSignature().getKeyExpirationTime())
			.filter(Objects::nonNull).filter(Predicate.not(at::before))
			.max(Comparator.naturalOrder());
	}

	private static List<PGPSignature> readSignatures(final Path signature,
		final OpenPGPImplementation implementation) throws IOException
	{
		byte[] content = readBounded(signature, MAXIMUM_SIGNATURE_FILE_SIZE, "a signature file");
		List<byte[]> blocks = armored(SIGNATURE_BLOCK, content);
		if (blocks.isEmpty())
		{
			// no armor: a binary signature, read as a whole
			blocks = List.of(content);
		}
		List<PGPSignature> signatures = new ArrayList<>();
		try
		{
			for (byte[] block : blocks)
			{
				signatures.addAll(signaturesIn(block, implementation));
			}
		}
		catch (IOException | RuntimeException unreadable)
		{
			// the parser meets bytes somebody else wrote: whatever it throws on them, the answer
			// is that the check could not be made, never a stack trace
			throw new IOException(
				signature + " is not a readable OpenPGP signature: " + unreadable.getMessage(),
				unreadable);
		}
		if (signatures.isEmpty())
		{
			throw new IOException(signature + " holds no OpenPGP signature");
		}
		if (signatures.size() > MAXIMUM_SIGNATURES)
		{
			throw new IOException(signature + " holds " + signatures.size()
				+ " signatures, more than are checked (" + MAXIMUM_SIGNATURES + ")");
		}
		return signatures;
	}

	private static List<PGPSignature> signaturesIn(final byte[] block,
		final OpenPGPImplementation implementation) throws IOException
	{
		List<PGPSignature> signatures = new ArrayList<>();
		try (InputStream decoded = PGPUtil.getDecoderStream(new ByteArrayInputStream(block)))
		{
			PGPObjectFactory objects = implementation.pgpObjectFactory(decoded);
			for (Object object = objects.nextObject(); object != null; object = objects
				.nextObject())
			{
				// the factory hands out the signature packets of a block as one list; anything
				// else in the block, a key for example, is no signature
				if (object instanceof PGPSignatureList list)
				{
					list.forEach(signatures::add);
				}
			}
		}
		return signatures;
	}

	private static GivenKeys readKeys(final Path keys, final OpenPGPImplementation implementation)
		throws IOException
	{
		byte[] content = readBounded(keys, MAXIMUM_KEY_FILE_SIZE, "a key file");
		List<byte[]> blocks = armored(PUBLIC_KEY_BLOCK, content);
		if (blocks.isEmpty())
		{
			// no armor: a binary key ring, read as a whole
			blocks = List.of(content);
		}
		OpenPGPKeyReader reader = new OpenPGPKeyReader(implementation, implementation.policy());
		Map<String, OpenPGPCertificate> byFingerprint = new LinkedHashMap<>();
		List<PGPSignature> looseSignatures = new ArrayList<>();
		int unreadable = 0;
		for (byte[] block : blocks)
		{
			List<OpenPGPCertificate> read = certificatesIn(block, reader);
			// a block without a key can be a revocation certificate, which gpg writes as a
			// public key block of its own
			List<PGPSignature> loose = read.isEmpty()
				? looseSignaturesIn(block, implementation)
				: List.of();
			read.forEach(
				certificate -> byFingerprint.merge(fingerprintOf(certificate.getPrimaryKey()),
					certificate, OpenPgpSignatures::joined));
			looseSignatures.addAll(loose);
			unreadable += read.isEmpty() && loose.isEmpty() ? 1 : 0;
		}
		if (byFingerprint.isEmpty())
		{
			throw new IOException(keys + " holds no OpenPGP public key that can be read");
		}
		List<OpenPGPCertificate> certificates = List.copyOf(byFingerprint.values());
		return new GivenKeys(looseSignatures.isEmpty()
			? certificates
			: certificates.stream()
				.map(certificate -> with(looseSignatures, certificate, implementation)).toList(),
			unreadable);
	}

	/**
	 * The public keys of one block, none when it cannot be read: a KEYS file collects keys of two
	 * decades, and one the implementation cannot read must not hide the others. The caller counts
	 * such a block, and the answer names the count
	 */
	private static List<OpenPGPCertificate> certificatesIn(final byte[] block,
		final OpenPGPKeyReader reader)
	{
		try
		{
			return reader.parseCertificates(block);
		}
		catch (IOException | RuntimeException notReadable)
		{
			// not lost: the caller counts the block, and the answer says how many could not be read
			return List.of();
		}
	}

	/** The signatures of a block of the key file that holds no key, none when it cannot be read */
	private static List<PGPSignature> looseSignaturesIn(final byte[] block,
		final OpenPGPImplementation implementation)
	{
		try
		{
			return signaturesIn(block, implementation);
		}
		catch (IOException | RuntimeException notReadable)
		{
			// not lost: the caller counts a block that gave neither a key nor a signature
			return List.of();
		}
	}

	/**
	 * Two copies of one key as one, with the signatures of both: what an import into a key ring
	 * does with a key it already holds. A copy that cannot be merged ends the check, since leaving
	 * it out could leave out its revocation
	 */
	private static OpenPGPCertificate joined(final OpenPGPCertificate known,
		final OpenPGPCertificate copy)
	{
		return RuntimeExceptionDecorator.decorate(() -> OpenPGPCertificate.join(known, copy));
	}

	/**
	 * The key with the loose signatures of the key file on its primary key. The implementation
	 * counts such a signature only where it verifies as the key's own, so a revocation certificate
	 * revokes the key it was made for and says nothing about the others
	 */
	private static OpenPGPCertificate with(final List<PGPSignature> looseSignatures,
		final OpenPGPCertificate certificate, final OpenPGPImplementation implementation)
	{
		PGPPublicKeyRing keyRing = certificate.getPGPPublicKeyRing();
		PGPPublicKey primaryKey = keyRing.getPublicKey();
		for (PGPSignature signature : looseSignatures)
		{
			primaryKey = PGPPublicKey.addCertification(primaryKey, signature);
		}
		return new OpenPGPCertificate(PGPPublicKeyRing.insertPublicKey(keyRing, primaryKey),
			implementation, implementation.policy());
	}

	/**
	 * Every armored block of the given kind in the content, each to be read on its own. Found by
	 * its first and last line and not by a pattern, so that a file of many first lines without a
	 * last one costs one pass and not one pass per line
	 */
	private static List<byte[]> armored(final String kind, final byte[] content)
	{
		// ISO-8859-1 maps every byte to one character and back unchanged, whatever the text
		// between the blocks is written in
		String text = new String(content, StandardCharsets.ISO_8859_1);
		String firstLine = "-----BEGIN " + kind + "-----";
		String lastLine = "-----END " + kind + "-----";
		List<byte[]> found = new ArrayList<>();
		int begin = text.indexOf(firstLine);
		int end = text.indexOf(lastLine, Math.max(begin, 0));
		while (begin >= 0 && end >= 0)
		{
			found.add(text.substring(begin, end + lastLine.length())
				.getBytes(StandardCharsets.ISO_8859_1));
			begin = text.indexOf(firstLine, end);
			end = text.indexOf(lastLine, Math.max(begin, 0));
		}
		return found;
	}

	private static void requireFile(final Path file) throws IOException
	{
		if (!Files.isRegularFile(file))
		{
			throw new IOException(file + " is not a file");
		}
	}

	private static byte[] readBounded(final Path file, final long maximumSize, final String what)
		throws IOException
	{
		requireFile(file);
		long size = Files.size(file);
		if (size > maximumSize)
		{
			throw new IOException(file + " has " + size + " bytes, more than " + what
				+ " is read with (" + maximumSize + ")");
		}
		return Files.readAllBytes(file);
	}

	private static String fingerprintOf(final OpenPGPComponentKey key)
	{
		return UPPER_CASE_HEX.formatHex(key.getPGPPublicKey().getFingerprint());
	}

	private static List<String> namesOf(final List<OpenPGPUserId> userIds)
	{
		return userIds.stream().map(OpenPGPUserId::getUserId).toList();
	}

	/** The public keys the caller named, and how many blocks of the file could not be read */
	private record GivenKeys(List<OpenPGPCertificate> certificates, int unreadableBlocks) {

		/**
		 * The key of the given set that the signature names as its maker, or null: also for a
		 * signature that names no key at all, which matches none
		 */
		OpenPGPComponentKey signingKeyOf(final PGPSignature signature)
		{
			for (OpenPGPCertificate certificate : certificates)
			{
				OpenPGPComponentKey signingKey = certificate.getSigningKeyFor(signature);
				if (signingKey != null)
				{
					return signingKey;
				}
			}
			return null;
		}

		String whyNoneSigned(final PGPSignature signature)
		{
			if (signature.getKeyIdentifiers().isEmpty())
			{
				return "the signature does not name the key that made it";
			}
			String reason = String.format(
				"it was made by a key that is none of the given ones, key ID %016X",
				signature.getKeyID());
			return unreadableBlocks == 0
				? reason
				: reason + "; " + unreadableBlocks
					+ " of the public key blocks in the key file could not be read";
		}
	}

	/** The key that made a signature, as the answer names it */
	private record Signer(String primaryKeyFingerprint, String signingKeyFingerprint,
		List<String> userIds, Instant created, OpenPgpSignatureKind kind) {

		static Signer of(final OpenPGPComponentKey signingKey, final Instant created,
			final OpenPgpSignatureKind kind)
		{
			OpenPGPCertificate certificate = signingKey.getCertificate();
			return new Signer(fingerprintOf(certificate.getPrimaryKey()), fingerprintOf(signingKey),
				namesOf(certificate.getAllUserIds()), created, kind);
		}

		OpenPgpSignatureCheck notValid(final String reason)
		{
			return new OpenPgpSignatureCheck(false, reason, kind, primaryKeyFingerprint,
				signingKeyFingerprint, userIds, created);
		}

		/**
		 * The answer for a signature whose key counted when it was made: is it of use now
		 *
		 * @param document
		 *            the verified signature
		 * @param now
		 *            the time of the check
		 * @param userIdsThen
		 *            the user IDs the key validly carried when the signature was made
		 */
		OpenPgpSignatureCheck judgedNow(final OpenPGPDocumentSignature document, final Instant now,
			final List<String> userIdsThen)
		{
			if (created.isAfter(now))
			{
				return notValid("it is dated in the future, " + created);
			}
			Date expiration = document.getExpirationTime();
			if (expiration != null && !now.isBefore(expiration.toInstant()))
			{
				return notValid("the signature itself expired on " + expiration.toInstant());
			}
			return new OpenPgpSignatureCheck(true, "", kind, primaryKeyFingerprint,
				signingKeyFingerprint, userIdsThen, created);
		}
	}
}
