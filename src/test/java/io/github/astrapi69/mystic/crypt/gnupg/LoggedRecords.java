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

import java.util.ArrayList;
import java.util.List;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * Listens to what one class logs while it is open: the gnupg readers log through
 * {@link System.Logger}, which the JDK hands to java.util.logging under the class's name, so the
 * records arrive at a handler of the logger of that name. A reader that skips a file says so only
 * in its log, and a test that asserts the log is the one that notices when it stops saying it.
 * <p>
 * While it listens, the logger passes every level, so that what a test sees does not depend on the
 * level the test JVM's logging was configured with; closing restores the level and removes the
 * handler.
 */
final class LoggedRecords implements AutoCloseable
{

	private final Logger logger;

	/** The level the logger had, null when it took its parent's */
	private final Level levelBefore;

	private final List<LogRecord> records = new ArrayList<>();

	private final Handler listener = new Handler()
	{
		@Override
		public void publish(final LogRecord logged)
		{
			synchronized (records)
			{
				records.add(logged);
			}
		}

		@Override
		public void flush()
		{
		}

		@Override
		public void close()
		{
		}
	};

	private LoggedRecords(final Class<?> source)
	{
		logger = Logger.getLogger(source.getName());
		levelBefore = logger.getLevel();
		logger.setLevel(Level.ALL);
		logger.addHandler(listener);
	}

	/**
	 * Starts listening to the given class's logger
	 *
	 * @param source
	 *            the class whose log is listened to
	 * @return the listener, to be closed when the test has read it
	 */
	static LoggedRecords of(final Class<?> source)
	{
		return new LoggedRecords(source);
	}

	/**
	 * The records logged since the listening started
	 *
	 * @return a copy, in the order they were logged
	 */
	List<LogRecord> records()
	{
		synchronized (records)
		{
			return List.copyOf(records);
		}
	}

	/**
	 * Each record as its level and its message, the way a test compares them
	 *
	 * @return for example {@code WARNING could not read the key copy /tmp/x}
	 */
	List<String> lines()
	{
		return records().stream().map(logged -> logged.getLevel() + " " + logged.getMessage())
			.toList();
	}

	@Override
	public void close()
	{
		logger.removeHandler(listener);
		logger.setLevel(levelBefore);
	}
}
