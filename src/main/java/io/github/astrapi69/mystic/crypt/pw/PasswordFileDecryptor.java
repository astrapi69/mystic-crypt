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
package io.github.astrapi69.mystic.crypt.pw;

import java.io.File;
import java.io.FileInputStream;
import java.util.Objects;

import javax.crypto.Cipher;

import org.apache.commons.io.FilenameUtils;

import io.github.astrapi69.crypt.api.ByteArrayDecryptor;
import io.github.astrapi69.crypt.api.Cryptor;
import io.github.astrapi69.crypt.api.FileDecryptor;
import io.github.astrapi69.mystic.crypt.io.DecryptedFiles;

/**
 * The class {@link PasswordFileDecryptor} is a simple {@link ByteArrayDecryptor} implementation.
 * <p>
 * A file is never decrypted into itself: where the target is the file to decrypt, as the default
 * target of a file that already ends with {@code .decrypted} is, it is refused with an
 * {@link IllegalArgumentException} and stays as it is.
 *
 * @author Asterios Raptis
 * @version 1.0
 */
public class PasswordFileDecryptor implements FileDecryptor, Cryptor
{

	/** The target this decryptor was made with, or null to name one after each encrypted file */
	private final File decryptedFile;

	/** The password, kept until it is reset */
	private final HeldPassword heldPassword;

	/**
	 * Instantiates a new {@link PasswordFileDecryptor} with the given password
	 *
	 * @param password
	 *            The password
	 * @param decryptedFile
	 *            is the target of the result from the decryption, if null the default file will be
	 *            created. If null the name convention is given name of the encrypted file with the
	 *            extension '.decrypted'.
	 * @deprecated a {@link String} cannot be overwritten once it is not needed any more; use
	 *             {@link #PasswordFileDecryptor(char[], File)}, which takes the password as
	 *             characters
	 */
	@Deprecated(since = "14.3")
	public PasswordFileDecryptor(final String password, final File decryptedFile)
	{
		this(Objects.requireNonNull(password).toCharArray(), decryptedFile);
	}

	/**
	 * Instantiates a new {@link PasswordFileDecryptor} with the given password
	 *
	 * @param password
	 *            the password, zeroed before this constructor returns; what this object keeps of it
	 *            is overwritten by {@link #resetPassword()}
	 * @param decryptedFile
	 *            is the target of the result from the decryption, if null the default file will be
	 *            created. If null the name convention is given name of the encrypted file with the
	 *            extension '.decrypted'.
	 */
	public PasswordFileDecryptor(final char[] password, final File decryptedFile)
	{
		this.decryptedFile = decryptedFile;
		this.heldPassword = new HeldPassword(password);
	}

	/**
	 * {@inheritDoc}
	 *
	 * <p>
	 * The salt is read from the first bytes of the encrypted file, matching what
	 * {@link PasswordFileEncryptor#encrypt(File)} writes. The decrypted file is a new one that
	 * replaces a file of its name. A decryption the cipher refuses, because the password is wrong
	 * or the file is damaged, fails with an {@link java.io.IOException} whose cause is the
	 * cipher's, writes no decrypted file and leaves one that was there before as it was
	 * ({@link DecryptedFiles#write}).
	 */
	@Override
	public File decrypt(final File encrypted) throws Exception
	{
		Objects.requireNonNull(encrypted);
		File target = decryptedFile != null
			? decryptedFile
			: newDecryptedFile(encrypted.getParent(),
				FilenameUtils.getBaseName(encrypted.getName()) + ".decrypted");
		try (FileInputStream fis = new FileInputStream(encrypted))
		{
			byte[] salt = fis.readNBytes(PbeCipherSupport.SALT_LENGTH);
			if (salt.length < PbeCipherSupport.SALT_LENGTH)
			{
				throw new IllegalArgumentException(
					"encrypted file too short to contain a salt prefix");
			}
			Cipher cipher = heldPassword.newCipher(newOperationMode(), salt);
			DecryptedFiles.write(fis, cipher, target, encrypted);
		}
		return target;
	}

	/**
	 * Resets the password, wiping it from memory. Since the password is now needed on every
	 * {@link #decrypt(File)} call rather than only once at construction, calling this makes any
	 * subsequent {@code decrypt} call fail.
	 */
	public synchronized void resetPassword()
	{
		heldPassword.reset();
	}

	/**
	 * {@inheritDoc}
	 */
	@Override
	public int newOperationMode()
	{
		return Cipher.DECRYPT_MODE;
	}

	/**
	 * Names the decrypted file of a file that is decrypted without a given target file. This method
	 * is invoked for every such file and can be overridden to name it otherwise
	 *
	 * @param parent
	 *            the parent directory
	 * @param child
	 *            the file name
	 * @return the new {@link File} object
	 */
	protected File newDecryptedFile(final String parent, final String child)
	{
		return new File(parent, child);
	}
}
