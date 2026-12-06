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
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;

/**
 * A GnuPG home that gpg writes once per JVM, and of which every test class gets a copy in a
 * directory of its own.
 * <p>
 * pitest-junit5-plugin 1.2.3 makes every test method a test unit of its own, so PIT runs the
 * {@code @BeforeAll} of a class once for every covering method of every mutant. Generating the keys
 * there took 4 to 9 seconds each time, which PIT's timeout leaves out, and the mutants ended as
 * {@code TIMED_OUT}, counted as killed without a test having judged them. Written once per JVM, a
 * home costs a PIT minion that once.
 * <p>
 * Only test code, gpg and crypt-data write a template, none of them a class PIT mutates, so a
 * mutant cannot change what the mutants after it are tested on. No test works on the template:
 * {@link #copy} gives each class its own files and its own agent, and {@link Copy#close()} fails
 * when the template is no longer what was written.
 */
public final class WrittenOnce
{

	/** The directory of the home inside a template and inside each copy */
	private static final String HOME = "home";

	private static final Map<String, Template<?>> TEMPLATES = new HashMap<>();

	private WrittenOnce()
	{
	}

	/**
	 * Writes a template
	 *
	 * @param <T>
	 *            what the tests need to know about the home
	 */
	@FunctionalInterface
	public interface Writer<T>
	{

		/**
		 * Writes the home
		 *
		 * @param home
		 *            the empty home
		 * @param beside
		 *            the directory that holds the home, for further files, which are copied with it
		 * @return what the tests need to know about the home, such as the fingerprints
		 */
		T write(ThrowawayGnuPgHome home, Path beside) throws IOException;
	}

	/**
	 * One test class's copy of a template
	 *
	 * @param <T>
	 *            what the tests know about the home
	 */
	public static final class Copy<T> implements AutoCloseable
	{

		private final Path root;

		private final ThrowawayGnuPgHome home;

		private final T facts;

		private final Template<T> template;

		private Copy(final Path root, final ThrowawayGnuPgHome home, final T facts,
			final Template<T> template)
		{
			this.root = root;
			this.home = home;
			this.facts = facts;
			this.template = template;
		}

		/** The copied directory: the home and the files the writer put beside it */
		public Path root()
		{
			return root;
		}

		/** The copied home, with the template's passphrase and an agent of its own */
		public ThrowawayGnuPgHome home()
		{
			return home;
		}

		/** What the writer returned */
		public T facts()
		{
			return facts;
		}

		/** The template's directory, for the test that changes it */
		Path templateRoot()
		{
			return template.root();
		}

		/**
		 * Stops the copy's agent, then fails when a test changed the template
		 *
		 * @throws IllegalStateException
		 *             naming the files that differ from what was written
		 */
		@Override
		public void close() throws IOException
		{
			try
			{
				home.close();
			}
			finally
			{
				template.checkUnchanged();
			}
		}
	}

	/**
	 * A written template
	 *
	 * @param name
	 *            the name it was written under
	 * @param root
	 *            the directory with the home and the files beside it
	 * @param home
	 *            the home, its agent stopped
	 * @param facts
	 *            what the writer returned
	 * @param content
	 *            every file with the SHA-256 of its content, as written
	 */
	private record Template<T> (String name, Path root, ThrowawayGnuPgHome home, T facts,
		Map<String, String> content) {

		void checkUnchanged() throws IOException
		{
			Map<String, String> now = contentOf(root);
			if (!now.equals(content))
			{
				TreeSet<String> differ = new TreeSet<>(content.keySet());
				differ.addAll(now.keySet());
				differ.removeIf(file -> String.valueOf(content.get(file))
					.equals(String.valueOf(now.get(file))));
				throw new IllegalStateException(
					"a test changed the gpg home written once for " + name + ": " + differ);
			}
		}
	}

	/**
	 * A copy of the template of the given name, written by the writer on the first call in this JVM
	 *
	 * @param name
	 *            the template's name, one per writer
	 * @param writer
	 *            writes the template
	 * @param target
	 *            where the copy goes, a directory of the test class that does not exist yet
	 * @return the copy
	 * @throws IllegalStateException
	 *             when the template is no longer what was written
	 */
	public static <T> Copy<T> copy(final String name, final Writer<T> writer, final Path target)
		throws IOException
	{
		Template<T> template = template(name, writer);
		template.checkUnchanged();
		copyTree(template.root(), target);
		return new Copy<>(target, template.home().at(target.resolve(HOME)), template.facts(),
			template);
	}

	@SuppressWarnings("unchecked")
	private static synchronized <T> Template<T> template(final String name, final Writer<T> writer)
		throws IOException
	{
		Template<?> written = TEMPLATES.get(name);
		if (written == null)
		{
			written = write(name, writer);
			TEMPLATES.put(name, written);
		}
		return (Template<T>)written;
	}

	private static <T> Template<T> write(final String name, final Writer<T> writer)
		throws IOException
	{
		Path root = Files.createTempDirectory("gpg-" + name + "-");
		Runtime.getRuntime().addShutdownHook(new Thread(() -> delete(root)));
		ThrowawayGnuPgHome home = ThrowawayGnuPgHome.create(root.resolve(HOME));
		T facts;
		try
		{
			facts = writer.write(home, root);
		}
		finally
		{
			home.close();
		}
		return new Template<>(name, root, home, facts, contentOf(root));
	}

	/**
	 * Copies the directories and regular files of a tree, the directories readable by their owner
	 * only, as gpg wants its home; the sockets an agent leaves are not copied
	 *
	 * @param from
	 *            the tree
	 * @param to
	 *            where the copy goes
	 */
	public static void copyTree(final Path from, final Path to) throws IOException
	{
		try (Stream<Path> paths = Files.walk(from))
		{
			for (Path path : paths.toList())
			{
				Path target = to.resolve(from.relativize(path).toString());
				if (Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS))
				{
					Files.createDirectories(target);
					Files.setPosixFilePermissions(target,
						PosixFilePermissions.fromString("rwx------"));
				}
				else if (Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
				{
					Files.copy(path, target, StandardCopyOption.COPY_ATTRIBUTES);
				}
			}
		}
	}

	/**
	 * Every regular file of a tree with the SHA-256 of its content
	 *
	 * @param root
	 *            the tree
	 * @return the relative paths, sorted, with the digests in hex
	 */
	public static Map<String, String> contentOf(final Path root) throws IOException
	{
		Map<String, String> content = new TreeMap<>();
		try (Stream<Path> files = Files.walk(root))
		{
			for (Path file : files
				.filter(path -> Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)).toList())
			{
				content.put(root.relativize(file).toString(),
					HexFormat.of().formatHex(sha256().digest(Files.readAllBytes(file))));
			}
		}
		return content;
	}

	private static MessageDigest sha256()
	{
		try
		{
			return MessageDigest.getInstance("SHA-256");
		}
		catch (NoSuchAlgorithmException everyJdkHasIt)
		{
			throw new IllegalStateException("SHA-256 is missing from this JDK", everyJdkHasIt);
		}
	}

	/** Deletes a template when the JVM ends; what cannot be deleted stays in the temp directory */
	private static void delete(final Path root)
	{
		List<Path> left = new ArrayList<>();
		try (Stream<Path> paths = Files.walk(root))
		{
			for (Path path : paths.sorted(Comparator.reverseOrder()).toList())
			{
				if (!path.toFile().delete())
				{
					left.add(path);
				}
			}
		}
		catch (IOException | RuntimeException notWalked)
		{
			left.add(root);
		}
		if (!left.isEmpty())
		{
			System.getLogger(WrittenOnce.class.getName()).log(System.Logger.Level.WARNING,
				"not deleted when the JVM ended: " + left);
		}
	}
}
