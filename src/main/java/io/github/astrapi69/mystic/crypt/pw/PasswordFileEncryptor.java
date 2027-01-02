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

import io.github.astrapi69.crypt.api.Cryptor;
import io.github.astrapi69.crypt.api.FileEncryptor;
import io.github.astrapi69.mystic.crypt.io.CryptoCipherInputStream;
import io.github.astrapi69.mystic.crypt.io.EncryptedFiles;
import io.github.astrapi69.mystic.crypt.io.SourceFiles;

/**
 * The class {@link PasswordFileEncryptor} is a simple {@link FileEncryptor} implementation.
 * <p>
 * A file is never encrypted into itself: where the target is the file to encrypt, as the default
 * target of a file that already ends with {@code .enc} is, it is refused with an
 * {@link IllegalArgumentException} and stays as it is. How the encrypted file is written, and what
 * happens to one that is there, says {@link EncryptedFiles#write}.
 *
 * @author Asterios Raptis
 * @version 1.0
 */
public class PasswordFileEncryptor implements FileEncryptor, Cryptor
{

	/** The target this encryptor was made with, or null to name one after each file */
	private final File encryptedFile;

	/** The password, kept until it is reset */
	private final HeldPassword heldPassword;

	/**
	 * Instantiates a new {@link PasswordFileEncryptor} with the given password
	 *
	 * @param password
	 *            The password
	 * @deprecated a {@link String} cannot be overwritten once it is not needed any more; use
	 *             {@link #PasswordFileEncryptor(char[])}, which takes the password as characters
	 */
	@Deprecated(since = "14.3")
	public PasswordFileEncryptor(final String password)
	{
		this(password, null);
	}

	/**
	 * Instantiates a new {@link PasswordFileEncryptor} with the given password
	 *
	 * @param password
	 *            the password, zeroed before this constructor returns; what this object keeps of it
	 *            is overwritten by {@link #resetPassword()}
	 */
	public PasswordFileEncryptor(final char[] password)
	{
		this(password, null);
	}

	/**
	 * Instantiates a new {@link PasswordFileEncryptor} with the given password
	 *
	 * @param password
	 *            The password
	 * @param encryptedFile
	 *            The file that is the target of the result from the encryption, if null the default
	 *            file will be created. If null the name convention is given name of the file that
	 *            has to be encrypted with the extension '.enc'.
	 * @deprecated a {@link String} cannot be overwritten once it is not needed any more; use
	 *             {@link #PasswordFileEncryptor(char[], File)}, which takes the password as
	 *             characters
	 */
	@Deprecated(since = "14.3")
	public PasswordFileEncryptor(final String password, final File encryptedFile)
	{
		this(Objects.requireNonNull(password).toCharArray(), encryptedFile);
	}

	/**
	 * Instantiates a new {@link PasswordFileEncryptor} with the given password
	 *
	 * @param password
	 *            the password, zeroed before this constructor returns; what this object keeps of it
	 *            is overwritten by {@link #resetPassword()}
	 * @param encryptedFile
	 *            The file that is the target of the result from the encryption, if null the default
	 *            file will be created. If null the name convention is given name of the file that
	 *            has to be encrypted with the extension '.enc'.
	 */
	public PasswordFileEncryptor(final char[] password, final File encryptedFile)
	{
		this.encryptedFile = encryptedFile;
		this.heldPassword = new HeldPassword(password);
	}

	/**
	 * {@inheritDoc}
	 *
	 * <p>
	 * A fresh, random salt is generated and written as the first bytes of the encrypted file on
	 * every call.
	 */
	public File encrypt(final File toEncrypt) throws Exception
	{
		Objects.requireNonNull(toEncrypt);
		File target = targetOf(toEncrypt);
		SourceFiles.refuseAsTarget(toEncrypt, target);
		byte[] salt = PbeCipherSupport.newSalt();
		Cipher cipher = heldPassword.newCipher(newOperationMode(), salt);
		try (CryptoCipherInputStream ciphertext = new CryptoCipherInputStream(
			new FileInputStream(toEncrypt), cipher))
		{
			EncryptedFiles.write(target, encryptedOut -> {
				encryptedOut.write(salt);
				ciphertext.transferTo(encryptedOut);
			});
		}
		return target;
	}

	/** The target this encryptor was made with, or the one named after the file to encrypt */
	private File targetOf(final File toEncrypt)
	{
		return encryptedFile != null
			? encryptedFile
			: newEncryptedFile(toEncrypt.getParent(),
				FilenameUtils.getBaseName(toEncrypt.getName()) + ".enc");
	}

	/**
	 * Resets the password, wiping it from memory. Since the password is now needed on every
	 * {@link #encrypt(File)} call rather than only once at construction, calling this makes any
	 * subsequent {@code encrypt} call fail.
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
		return Cipher.ENCRYPT_MODE;
	}

	/**
	 * Names the encrypted file of a file that is encrypted without a given target file. This method
	 * is invoked for every such file and can be overridden to name it otherwise
	 *
	 * @param parent
	 *            the parent directory
	 * @param child
	 *            the file name
	 * @return the new {@link File} object
	 */
	protected File newEncryptedFile(final String parent, final String child)
	{
		return new File(parent, child);
	}
}
