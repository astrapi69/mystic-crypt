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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.ServerSocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@link WrittenOnce}: a template is written once per JVM, every copy is a directory of its own,
 * and a test that changes the template is found. Each test writes under a name of its own, since
 * the templates live as long as the JVM
 */
class WrittenOnceTest
{

	/** A writer that writes plain files and counts its calls, without gpg */
	private static WrittenOnce.Writer<String> filesCounted(final AtomicInteger calls)
	{
		return (home, beside) -> {
			calls.incrementAndGet();
			Files.writeString(home.directory().resolve("in-the-home.txt"), "as written");
			Files.writeString(beside.resolve("beside-the-home.txt"), "as written");
			return "facts";
		};
	}

	@Test
	@DisplayName("the template is written on the first copy only, and every copy gets its facts")
	void copy_writesTheTemplateOncePerName(@TempDir final Path directory) throws IOException
	{
		AtomicInteger calls = new AtomicInteger();

		try (
			WrittenOnce.Copy<String> first = WrittenOnce.copy("once", filesCounted(calls),
				directory.resolve("first"));
			WrittenOnce.Copy<String> second = WrittenOnce.copy("once", filesCounted(calls),
				directory.resolve("second")))
		{
			assertEquals(1, calls.get());
			assertSame(first.facts(), second.facts());
			assertEquals("facts", second.facts());
		}
	}

	@Test
	@DisplayName("a copy holds the home and the files beside it, in a directory of its own")
	void copy_isADirectoryOfItsOwn(@TempDir final Path directory) throws IOException
	{
		try (WrittenOnce.Copy<String> copy = WrittenOnce.copy("own",
			filesCounted(new AtomicInteger()), directory.resolve("copy")))
		{
			assertEquals(directory.resolve("copy"), copy.root());
			assertEquals(directory.resolve("copy").resolve("home"), copy.home().directory());
			assertEquals("as written",
				Files.readString(copy.home().directory().resolve("in-the-home.txt")));
			assertEquals("as written",
				Files.readString(copy.root().resolve("beside-the-home.txt")));
			assertNotEquals(copy.templateRoot(), copy.root());
			assertEquals("rwx------", PosixFilePermissions
				.toString(Files.getPosixFilePermissions(copy.home().directory())));
		}
	}

	@Test
	@DisplayName("what a test changes in its copy reaches neither the template nor the next copy")
	void copy_changedLeavesTheTemplateAsWritten(@TempDir final Path directory) throws IOException
	{
		WrittenOnce.Writer<String> writer = filesCounted(new AtomicInteger());
		try (WrittenOnce.Copy<String> changed = WrittenOnce.copy("independent", writer,
			directory.resolve("changed")))
		{
			Files.writeString(changed.home().directory().resolve("in-the-home.txt"), "changed");
			Files.delete(changed.root().resolve("beside-the-home.txt"));
			Files.writeString(changed.home().directory().resolve("new.txt"), "new");
		}

		try (WrittenOnce.Copy<String> next = WrittenOnce.copy("independent", writer,
			directory.resolve("next")))
		{
			assertEquals("as written",
				Files.readString(next.home().directory().resolve("in-the-home.txt")));
			assertTrue(Files.exists(next.root().resolve("beside-the-home.txt")));
			assertFalse(Files.exists(next.home().directory().resolve("new.txt")));
		}
	}

	@Test
	@DisplayName("a test that changes the template fails when its copy is closed, naming the file")
	void close_failsWhenTheTemplateWasChanged(@TempDir final Path directory) throws IOException
	{
		WrittenOnce.Copy<String> copy = WrittenOnce.copy("changed-template",
			filesCounted(new AtomicInteger()), directory.resolve("copy"));
		Files.writeString(copy.templateRoot().resolve("home").resolve("in-the-home.txt"), "changed",
			StandardCharsets.UTF_8);

		IllegalStateException thrown = assertThrows(IllegalStateException.class, copy::close);

		assertTrue(thrown.getMessage().contains("changed-template"), thrown.getMessage());
		assertTrue(thrown.getMessage().contains("in-the-home.txt"), thrown.getMessage());
	}

	@Test
	@DisplayName("a changed template is refused before the next copy is made")
	void copy_refusesAChangedTemplate(@TempDir final Path directory) throws IOException
	{
		WrittenOnce.Writer<String> writer = filesCounted(new AtomicInteger());
		Path template;
		try (WrittenOnce.Copy<String> copy = WrittenOnce.copy("refused", writer,
			directory.resolve("first")))
		{
			template = copy.templateRoot();
		}
		Files.writeString(template.resolve("added.txt"), "added");

		IllegalStateException thrown = assertThrows(IllegalStateException.class,
			() -> WrittenOnce.copy("refused", writer, directory.resolve("second")));

		assertTrue(thrown.getMessage().contains("added.txt"), thrown.getMessage());
		assertFalse(Files.exists(directory.resolve("second")));
	}

	@Test
	@DisplayName("the socket an agent leaves in the template is not copied")
	void copy_leavesOutSockets(@TempDir final Path directory) throws IOException
	{
		WrittenOnce.Writer<String> withASocket = (home, beside) -> {
			try (ServerSocketChannel agent = ServerSocketChannel.open(StandardProtocolFamily.UNIX))
			{
				agent.bind(UnixDomainSocketAddress.of(home.directory().resolve("S.gpg-agent")));
			}
			return "a socket";
		};

		try (WrittenOnce.Copy<String> copy = WrittenOnce.copy("socket", withASocket,
			directory.resolve("copy")))
		{
			assertTrue(Files.exists(copy.templateRoot().resolve("home").resolve("S.gpg-agent")),
				"precondition: the socket file stays in the template");
			assertFalse(Files.exists(copy.home().directory().resolve("S.gpg-agent")));
		}
	}

	@Test
	@DisplayName("a copy opens the template's secret keys, and each copy has an agent of its own")
	void copy_signsWithTheTemplatesKeysAndAnAgentOfItsOwn(@TempDir final Path directory)
		throws IOException
	{
		WrittenOnce.Writer<String> aKey = (home, beside) -> home
			.generate("Copy Test <copy@example.org>", "ed25519", "sign,cert", "0");
		byte[] document = "a document".getBytes(StandardCharsets.UTF_8);

		try (WrittenOnce.Copy<String> first = WrittenOnce.copy("signing", aKey,
			directory.resolve("first")))
		{
			try (WrittenOnce.Copy<String> second = WrittenOnce.copy("signing", aKey,
				directory.resolve("second")))
			{
				assertTrue(second.home().detachSign(second.facts(), document).length > 0);
			}
			assertTrue(first.home().detachSign(first.facts(), document).length > 0,
				"the first copy still signs after the second stopped its agent");
		}
	}
}
