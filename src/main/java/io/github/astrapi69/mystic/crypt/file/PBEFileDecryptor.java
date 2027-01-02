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
package io.github.astrapi69.mystic.crypt.file;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UnsupportedEncodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.text.Normalizer;
import java.util.List;
import java.util.Objects;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;

import org.apache.commons.io.FilenameUtils;

import io.github.astrapi69.crypt.data.factory.CipherFactory;
import io.github.astrapi69.crypt.data.model.CryptModel;
import io.github.astrapi69.crypt.data.model.CryptObjectDecorator;
import io.github.astrapi69.file.delete.DeleteFileExtensions;
import io.github.astrapi69.mystic.crypt.core.AbstractFileDecryptor;
import io.github.astrapi69.mystic.crypt.decorator.CryptObjectDecoratorExtensions;
import io.github.astrapi69.mystic.crypt.io.DecryptedFiles;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * The class {@link PBEFileDecryptor} can decrypt files from the given crypt model bean.
 * <p>
 * A file is never decrypted into itself: where the target is the file to decrypt, as the default
 * target of a file that already ends with the extension of the decrypted file is, it is refused
 * with an {@link IllegalArgumentException} and stays as it is.
 */
public class PBEFileDecryptor extends AbstractFileDecryptor
{

	/** The constant for the default decrypted file extension */
	public static final String DEFAULT_DECRYPTED_FILE_EXTENSION = ".decrypted";
	/** The Constant serialVersionUID. */
	private static final long serialVersionUID = 1L;
	/**
	 * If this flag is true the given encrypted file that will be given for decryption will be
	 * deleted and only the decrypted file will be the result, otherwise both files will not be
	 * deleted. A decryption that fails, one the cipher refuses among them, deletes nothing
	 */
	private final boolean deleteEncryptedFileAfterDecryption;
	/** The target this decryptor was made with, or null to name one after each encrypted file */
	private final File givenTarget;
	/** The decrypted file of the decryption that runs or ran last */
	private File decryptedFile;
	/** The decrypted file extension */
	private String decryptedFileExtension = DEFAULT_DECRYPTED_FILE_EXTENSION;

	/**
	 * Instantiates a new {@link PBEFileDecryptor} object
	 *
	 * @param model
	 *            the model
	 * @throws InvalidKeyException
	 *             the invalid key exception
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails.
	 * @throws NoSuchPaddingException
	 *             the no such padding exception
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails.
	 * @throws UnsupportedEncodingException
	 *             is thrown if the named charset is not supported.
	 */
	public PBEFileDecryptor(final CryptModel<Cipher, String, String> model)
		throws InvalidKeyException, NoSuchAlgorithmException, InvalidKeySpecException,
		NoSuchPaddingException, InvalidAlgorithmParameterException, UnsupportedEncodingException
	{
		this(model, null);
	}

	/**
	 * Instantiates a new file decryptor.
	 *
	 * @param model
	 *            the model
	 * @param decryptedFile
	 *            is the target of the result from the decryption, if null the default file will be
	 *            created. If null the name convention is given name of the encrypted file with the
	 *            extension '.decrypted'.
	 * @throws InvalidKeyException
	 *             the invalid key exception
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails.
	 * @throws NoSuchPaddingException
	 *             the no such padding exception
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails.
	 * @throws UnsupportedEncodingException
	 *             is thrown if the named charset is not supported.
	 */
	public PBEFileDecryptor(final CryptModel<Cipher, String, String> model,
		final File decryptedFile)
		throws InvalidKeyException, NoSuchAlgorithmException, InvalidKeySpecException,
		NoSuchPaddingException, InvalidAlgorithmParameterException, UnsupportedEncodingException
	{
		this(model, decryptedFile, DEFAULT_DECRYPTED_FILE_EXTENSION);
	}

	/**
	 * Instantiates a new file decryptor.
	 *
	 * @param model
	 *            the model
	 * @param decryptedFile
	 *            is the target of the result from the decryption, if null the default file will be
	 *            created. If null the name convention is given name of the encrypted file with the
	 *            given decrypted file extension.
	 * @param decryptedFileExtension
	 *            the decrypted file extension, used when no decrypted file is given
	 * @throws InvalidKeyException
	 *             the invalid key exception
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails.
	 * @throws NoSuchPaddingException
	 *             the no such padding exception
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails.
	 * @throws UnsupportedEncodingException
	 *             is thrown if the named charset is not supported.
	 */
	public PBEFileDecryptor(final CryptModel<Cipher, String, String> model,
		final File decryptedFile, String decryptedFileExtension)
		throws InvalidKeyException, NoSuchAlgorithmException, InvalidKeySpecException,
		NoSuchPaddingException, InvalidAlgorithmParameterException, UnsupportedEncodingException
	{
		this(model, decryptedFile, decryptedFileExtension, false);
	}

	/**
	 * Instantiates a new file decryptor.
	 *
	 * @param model
	 *            the model
	 * @param decryptedFile
	 *            is the target of the result from the decryption, if null the default file will be
	 *            created. If null the name convention is given name of the encrypted file with the
	 *            given decrypted file extension.
	 * @param decryptedFileExtension
	 *            the decrypted file extension, used when no decrypted file is given
	 * @param deleteEncryptedFileAfterDecryption
	 *            if this flag is true the given encrypted file that will be given for decryption
	 *            will be deleted and only the decrypted file will be the result, otherwise both
	 *            files will not be deleted
	 * @throws InvalidKeyException
	 *             the invalid key exception
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails.
	 * @throws NoSuchPaddingException
	 *             the no such padding exception
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails.
	 * @throws UnsupportedEncodingException
	 *             is thrown if the named charset is not supported.
	 */
	public PBEFileDecryptor(final CryptModel<Cipher, String, String> model,
		final File decryptedFile, final String decryptedFileExtension,
		final boolean deleteEncryptedFileAfterDecryption)
		throws InvalidKeyException, NoSuchAlgorithmException, InvalidKeySpecException,
		NoSuchPaddingException, InvalidAlgorithmParameterException, UnsupportedEncodingException
	{
		super(model);
		this.givenTarget = decryptedFile;
		this.decryptedFile = decryptedFile;
		this.decryptedFileExtension = decryptedFileExtension;
		this.deleteEncryptedFileAfterDecryption = deleteEncryptedFileAfterDecryption;
	}

	/**
	 * {@inheritDoc}
	 */
	@Override
	public File decrypt(final File encrypted) throws Exception
	{
		Objects.requireNonNull(encrypted);
		onBeforeDecrypt(encrypted);
		onDecrypt(encrypted);
		onAfterDecrypt(encrypted);
		return decryptedFile;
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

	/**
	 * Method to be called after decryption. It handles any post-decryption processing
	 *
	 * @param encrypted
	 *            the encrypted file
	 * @throws IOException
	 *             if the decrypted file cannot be read or written again; the encrypted file is then
	 *             not deleted
	 */
	protected void onAfterDecrypt(final File encrypted) throws IOException
	{
		Objects.requireNonNull(encrypted);
		List<CryptObjectDecorator<String>> decorators = getModel().getDecorators();
		if (decorators != null && !decorators.isEmpty())
		{
			// Strip the decorators outermost-first, chaining on the string. (Previously each
			// iteration re-read the file via undecorateFile, so with more than one decorator only
			// the innermost one was ever removed and the outer markers survived.)
			String decryptedFileString = new String(Files.readAllBytes(decryptedFile.toPath()),
				StandardCharsets.UTF_8);
			for (int i = decorators.size() - 1; 0 <= i; i--)
			{
				decryptedFileString = CryptObjectDecoratorExtensions
					.undecorateWithStringDecorator(decryptedFileString, decorators.get(i));
			}
			// The write throws when it fails, before the encrypted original is deleted below.
			// StoreFileExtensions.toFile from file-worker wrote through a PrintWriter, which
			// swallows the IOException of a failed write: on a full disk both copies were lost
			// (#272).
			DecryptedFiles.replace(decryptedFile,
				decryptedFileString.getBytes(StandardCharsets.UTF_8));
		}
		if (this.deleteEncryptedFileAfterDecryption)
		{
			DeleteFileExtensions.delete(encrypted);
		}
	}

	/**
	 * Method to be called before decryption. It handles any pre-decryption processing.
	 *
	 * @param encrypted
	 *            the encrypted file
	 */
	protected void onBeforeDecrypt(final File encrypted)
	{
		Objects.requireNonNull(encrypted);
		if (givenTarget == null)
		{
			final String filename = FilenameUtils.getBaseName(encrypted.getName());
			decryptedFile = newDecryptedFile(encrypted.getParent(),
				filename + decryptedFileExtension);
		}
	}

	/**
	 * Performs the actual decryption process, through {@link DecryptedFiles#write}: the decrypted
	 * file is a new one that replaces a file of its name, and a decryption the cipher refuses fails
	 * before the encrypted file could be deleted, writes no decrypted file and leaves one that was
	 * there before as it was
	 *
	 * @param encrypted
	 *            the encrypted file
	 * @throws Exception
	 *             if an error occurs during decryption, an {@link IOException} whose cause is the
	 *             cipher's when the cipher refuses the file, because the key is wrong or the file
	 *             is damaged
	 */
	protected void onDecrypt(final File encrypted) throws Exception
	{
		Objects.requireNonNull(encrypted);
		try (InputStream ciphertext = new FileInputStream(encrypted))
		{
			DecryptedFiles.write(ciphertext, getModel().getCipher(), decryptedFile, encrypted);
		}
	}

	/**
	 * {@inheritDoc}
	 */
	@Override
	protected Cipher newCipher(final String privateKey, final String algorithm, final byte[] salt,
		final int iterationCount, final int operationMode)
		throws NoSuchAlgorithmException, InvalidKeySpecException, NoSuchPaddingException,
		InvalidKeyException, InvalidAlgorithmParameterException, UnsupportedEncodingException
	{
		String normalizedPassword = Normalizer.normalize(privateKey, Normalizer.Form.NFC);
		try (SecretCopies copies = SecretCopies.open())
		{
			return CipherFactory.newPBECipher(copies.hold(normalizedPassword.toCharArray()),
				operationMode, algorithm, salt, iterationCount);
		}
	}
}
