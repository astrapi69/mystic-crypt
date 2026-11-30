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
package io.github.astrapi69.mystic.crypt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

/**
 * Every package of the main sources says what it is for: a package with at least one class has a
 * {@code package-info.java} that carries a Javadoc comment before its package declaration, so the
 * javadoc of the library has a line for every package it exports.
 */
class PackageInfoTest
{

	private static final Path MAIN_SOURCES = Path.of("src", "main", "java");

	private static final String PACKAGE_INFO = "package-info.java";

	private static final String MODULE_INFO = "module-info.java";

	/** A Javadoc comment, then the package declaration, with only white space between them */
	private static final Pattern JAVADOC_BEFORE_PACKAGE = Pattern
		.compile("/\\*\\*(?:(?!\\*/).)*\\*/\\s*package\\s", Pattern.DOTALL);

	@Test
	void everyPackageWithAClass_hasAPackageInfoWithJavadoc() throws IOException
	{
		Set<String> packages = packagesWithAClass();
		Set<String> without = new TreeSet<>();
		for (String packageName : packages)
		{
			if (!hasPackageInfoWithJavadoc(packageName))
			{
				without.add(packageName);
			}
		}

		assertTrue(packages.size() > 1,
			"no package found under " + MAIN_SOURCES.toAbsolutePath() + ", the check read nothing");
		assertEquals(Set.of(), without, without.size() + " of " + packages.size()
			+ " packages with a class have no package-info.java with a Javadoc comment");
	}

	private static Set<String> packagesWithAClass() throws IOException
	{
		Set<String> packages = new TreeSet<>();
		try (Stream<Path> files = Files.walk(MAIN_SOURCES))
		{
			List<Path> classes = files.filter(Files::isRegularFile)
				.filter(file -> file.getFileName().toString().endsWith(".java"))
				.filter(file -> !file.getFileName().toString().equals(PACKAGE_INFO))
				.filter(file -> !file.getFileName().toString().equals(MODULE_INFO)).toList();
			for (Path file : classes)
			{
				packages.add(packageNameOf(file.getParent()));
			}
		}
		return packages;
	}

	private static String packageNameOf(final Path directory)
	{
		return MAIN_SOURCES.relativize(directory).toString()
			.replace(directory.getFileSystem().getSeparator(), ".");
	}

	private static boolean hasPackageInfoWithJavadoc(final String packageName) throws IOException
	{
		Path packageInfo = MAIN_SOURCES.resolve(packageName.replace('.', '/'))
			.resolve(PACKAGE_INFO);
		return Files.isRegularFile(packageInfo)
			&& JAVADOC_BEFORE_PACKAGE.matcher(Files.readString(packageInfo)).find();
	}
}
