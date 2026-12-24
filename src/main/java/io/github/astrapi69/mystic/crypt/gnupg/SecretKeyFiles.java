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
import java.lang.System.Logger.Level;
import java.math.BigInteger;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import org.bouncycastle.bcpg.BCPGKey;
import org.bouncycastle.bcpg.ECPublicBCPGKey;
import org.bouncycastle.bcpg.RSAPublicBCPGKey;
import org.bouncycastle.gpg.SExpression;

/**
 * Which keys have their secret part in a GnuPG home's {@code private-keys-v1.d}, told without
 * decrypting anything.
 * <p>
 * gpg names each file there by the key's keygrip. Bouncy Castle's {@code KeyGripCalculator}
 * computes it for RSA keys only and refuses elliptic curve keys, so the file names are not used.
 * Every file also carries the key's public part in the clear - the modulus {@code n} of an RSA key,
 * the point {@code q} of an elliptic curve key - and that is matched against the public keys of the
 * keyring instead. {@code GnuPgHomeTest} measures both halves of the calculator against gpg, and
 * its test of the elliptic curve keys turns red the day a release computes their keygrips, which is
 * when matching by name becomes possible.
 * <p>
 * Each file is read in the canonical notation {@link KeyFileExpression} puts it in, since gpg
 * writes a point whose bytes are printable as a quoted string, which Bouncy Castle keeps as text
 * (bcgit/bc-java#2628).
 */
final class SecretKeyFiles
{

	private static final System.Logger LOGGER = System.getLogger(SecretKeyFiles.class.getName());

	/** How deep Bouncy Castle may nest while parsing one file; gpg's files are a few levels deep */
	private static final int MAXIMUM_DEPTH = 10;

	/** A key file is a few kilobytes; anything far beyond is not one, and is not parsed */
	private static final long MAXIMUM_FILE_SIZE = 64 * 1024;

	/** The two kinds of file that hold a secret part in this home, protected or not */
	private static final String[] SECRET_KEY_LABELS = { "protected-private-key", "private-key" };

	/** Each key file by the public part it carries */
	private final Map<BigInteger, Path> files;

	private final boolean complete;

	private SecretKeyFiles(final Map<BigInteger, Path> files, final boolean complete)
	{
		this.files = files;
		this.complete = complete;
	}

	/**
	 * Reads the public part of every key file in the directory
	 *
	 * @param directory
	 *            the home's {@code private-keys-v1.d}, which need not exist
	 * @return what the directory holds
	 */
	static SecretKeyFiles in(final Path directory) throws IOException
	{
		Map<BigInteger, Path> files = new HashMap<>();
		boolean complete = true;
		if (!Files.isDirectory(directory))
		{
			return new SecretKeyFiles(files, complete);
		}
		try (DirectoryStream<Path> keyFiles = Files.newDirectoryStream(directory, "*.key"))
		{
			for (Path file : keyFiles)
			{
				BigInteger publicPart = publicPartOf(file);
				if (publicPart == null)
				{
					complete = false;
				}
				else
				{
					files.put(publicPart, file);
				}
			}
		}
		return new SecretKeyFiles(files, complete);
	}

	/**
	 * Where the secret part of the key with the given public key is
	 *
	 * @param publicKey
	 *            the key's public part as the keyring holds it
	 * @return here, offline, or unknown when the algorithm is not matched or a file was unreadable
	 */
	SecretPart of(final BCPGKey publicKey)
	{
		if (fileOf(publicKey).isPresent())
		{
			return SecretPart.HERE;
		}
		return publicPartOf(publicKey) != null && complete
			? SecretPart.OFFLINE
			: SecretPart.UNKNOWN;
	}

	/**
	 * The file that holds the secret part of the key with the given public key, as gpg keeps it
	 *
	 * @param publicKey
	 *            the key's public part as the keyring holds it
	 * @return the file, empty when no file of the directory carries that public part
	 */
	Optional<Path> fileOf(final BCPGKey publicKey)
	{
		return Optional.ofNullable(publicPartOf(publicKey)).map(files::get);
	}

	private static BigInteger publicPartOf(final BCPGKey publicKey)
	{
		if (publicKey instanceof RSAPublicBCPGKey rsa)
		{
			return rsa.getModulus();
		}
		if (publicKey instanceof ECPublicBCPGKey ellipticCurve)
		{
			return ellipticCurve.getEncodedPoint();
		}
		return null;
	}

	/**
	 * The public part one key file carries, null when the file cannot be read, is of a kind that
	 * holds no secret part here (a key on a smartcard), or of an algorithm not matched
	 */
	private static BigInteger publicPartOf(final Path file)
	{
		try
		{
			if (Files.size(file) > MAXIMUM_FILE_SIZE)
			{
				LOGGER.log(Level.WARNING, () -> "not read, larger than a key file: " + file);
				return null;
			}
			SExpression key = parse(file);
			if (!isSecretKey(key))
			{
				LOGGER.log(Level.INFO, () -> "holds no secret part of its own: " + file);
				return null;
			}
			byte[] publicPart = valueOf(key, "n");
			return new BigInteger(1, publicPart != null ? publicPart : requiredValueOf(key, "q"));
		}
		catch (IOException | IllegalArgumentException | IllegalStateException exception)
		{
			LOGGER.log(Level.WARNING, "could not read the key file " + file, exception);
			return null;
		}
	}

	private static SExpression parse(final Path file) throws IOException
	{
		return SExpression.parse(KeyFileExpression.canonicalOf(Files.readAllBytes(file)),
			MAXIMUM_DEPTH);
	}

	private static boolean isSecretKey(final SExpression key)
	{
		for (String label : SECRET_KEY_LABELS)
		{
			if (key.hasLabel(label))
			{
				return true;
			}
		}
		return false;
	}

	private static byte[] requiredValueOf(final SExpression key, final String label)
	{
		byte[] value = valueOf(key, label);
		if (value == null)
		{
			throw new IllegalArgumentException("no public part n or q in the key");
		}
		return value;
	}

	/** The bytes of the first expression with the given label, searched depth first */
	private static byte[] valueOf(final SExpression expression, final String label)
	{
		if (expression.hasLabel(label) && expression.getValues().size() > 1
			&& expression.getValue(1)instanceof byte[] bytes)
		{
			return bytes;
		}
		for (Object value : expression.getValues())
		{
			if (value instanceof SExpression child)
			{
				byte[] found = valueOf(child, label);
				if (found != null)
				{
					return found;
				}
			}
		}
		return null;
	}
}
