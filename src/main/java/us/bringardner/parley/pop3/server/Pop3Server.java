package us.bringardner.parley.pop3.server;

import us.bringardner.parley.net.server.ServerMain;
import us.bringardner.parley.mail.server.AbstractMailServer;
import java.io.IOException;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;

import us.bringardner.parley.core.setting.SettingDescriptor;
import us.bringardner.parley.core.setting.SettingType;
import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.net.IProcessor;
import us.bringardner.parley.net.IProcessorFactory;
import us.bringardner.parley.iam.ParleyPrincipal;
import us.bringardner.parley.pop3.POP3;

/**
 * A POP3 server (RFC 1939) built on the BJL network framework, following the
 * design of FtpServer:
 * <ul>
 * <li>Pop3Server accepts connections and holds the configuration;</li>
 * <li>a {@link Pop3RequestProcessor} runs each session;</li>
 * <li>{@link Pop3CommandFactory} maps each command to a class in the
 *     {@code commands} package.</li>
 * </ul>
 * Each user's maildrop is a directory under the mail store (the data store), a
 * {@link FileSource}, holding one file per message (see {@link Maildrop}).
 * <p>
 * Users come from the server's parley-iam user registry: one given with {@code setUserRegistry}
 * (or the class {@code parley.iam.registry} names), or the class the
 * {@code parley.mail.pop3.authenticationProvider} property names (parley-net's FileUserRegistry,
 * say). With none, a login is a configuration error, not a refused login. The registry decides
 * the permissions: a user needs read to open a maildrop and write to delete messages. The
 * principal attribute {@code maildrop} names the user's maildrop directory (relative to the
 * root); the default is the user name. Failed logins are counted and answered late by parley-net
 * (loginFailureDelay, maxLoginAttempts).
 * <p>
 * A server reads its settings from its own configuration (the system properties for a server made
 * by code, see parley-core's {@code BaseObject.setConfiguration}), or they are set with the matching
 * setter. A server's own settings (port, key store, limits, user registry, maxIdleTime, requireTls,
 * utf8Downgrade) are read with its property prefix: {@value #POP3_PREFIX}, or {@value #POP3S_PREFIX}
 * for a server with implicit TLS (parley.mail.pop3s.maxIdleTime, say).
 * <table>
 * <caption>Configuration</caption>
 * <tr><td>parley.mail.pop3.port</td><td>110</td><td>Port (parley.mail.pop3s.port, 995, with implicit TLS)</td></tr>
 * <tr><td>parley.mail.dataStore</td><td>(required)</td><td>The mail store: a path or a filesource: URL</td></tr>
 * <tr><td>parley.mail.pop3.hostname</td><td>the machine's name</td><td>The name in the greeting's APOP timestamp</td></tr>
 * <tr><td>parley.mail.pop3.maxIdleTime</td><td>10m</td><td>Idle sessions are closed (RFC 1939: at least 10 minutes)</td></tr>
 * <tr><td>parley.mail.pop3.loginFailureDelay</td><td>1000 ms</td><td>Delay before replying to a failed login</td></tr>
 * <tr><td>parley.mail.pop3.maxLoginAttempts</td><td>3</td><td>Failed logins before the connection is closed</td></tr>
 * <tr><td>parley.mail.pop3.requireTls</td><td>false</td><td>Refuse USER, PASS, APOP and AUTH until STLS (or implicit TLS)</td></tr>
 * <tr><td>parley.mail.pop3.utf8Downgrade</td><td>surrogate</td><td>For sessions without UTF8: send messages with
 * UTF-8 headers as RFC 6858 surrogates, or "reject" them with -ERR [UTF8]</td></tr>
 * </table>
 * TLS (STLS, or implicit TLS) uses the key store properties of the framework's
 * SecureBaseObject, with the server's prefix (parley.mail.pop3.keyStoreName,
 * parley.mail.pop3.keyStorePassword, ...).
 */
public class Pop3Server extends AbstractMailServer implements POP3 {


	public static final String POP3_NAME = "JPop3";
	/** The prefix of the properties of a POP3 server (port 110, STLS). */
	public static final String POP3_PREFIX = "parley.mail.pop3";
	/** The prefix of the properties of a POP3 server with implicit TLS (port 995). */
	public static final String POP3S_PREFIX = "parley.mail.pop3s";
	/** A properties file main loads into the system properties. */
	public static final String CONFIG_PROP = POP3_PREFIX + ".configFile";

	/** RFC 1939 section 3: the autologout timer must be at least 10 minutes. The default of {@code maxIdleTime}. */
	public static final long DEFAULT_POP3_MAX_IDLE_TIME = 10 * 60 * 1000L;

	/** Delay (ms) before replying to a failed login, to slow down password guessing. */
	public static final int DEFAULT_LOGIN_FAILURE_DELAY = 1000;

	/** A server's require-TLS setting, after its prefix */
	public static final String REQUIRE_TLS = "requireTls";
	/** The POP3 (port 110) server's {@link #REQUIRE_TLS} */
	public static final String REQUIRE_TLS_PROP = POP3_PREFIX + "." + REQUIRE_TLS;

	/**
	 * What a session that didn't send UTF8 (RFC 6856) gets for a message with
	 * non-ASCII headers.
	 */
	public enum Utf8Downgrade {
		/** The RFC 6858 surrogate message (default). */
		SURROGATE,
		/** "-ERR [UTF8]" for RETR, TOP and LIST of the message. */
		REJECT;

		public static Utf8Downgrade parse(String value) {
			return valueOf(value.trim().toUpperCase(Locale.ROOT));
		}
	}

	/** A server's UTF-8 downgrade setting, after its prefix */
	public static final String UTF8_DOWNGRADE = "utf8Downgrade";
	/** The POP3 (port 110) server's {@link #UTF8_DOWNGRADE} */
	public static final String UTF8_DOWNGRADE_PROP = POP3_PREFIX + "." + UTF8_DOWNGRADE;

	/** The name a server calls itself (in the APOP timestamp), after its prefix */
	public static final String HOSTNAME = "hostname";

	private volatile Utf8Downgrade utf8Downgrade = Utf8Downgrade.SURROGATE;
	/** True when the application set the downgrade: the settings don't replace it */
	private volatile boolean utf8DowngradeSet;

	/** Maildrops in use, by canonical path (RFC 1939: one session per maildrop). */
	private final ConcurrentHashMap<String, Pop3RequestProcessor> locks = new ConcurrentHashMap<>();

	public Pop3Server(int port, String name, boolean secure) {
		super(port, name, secure ? POP3S_PREFIX : POP3_PREFIX, secure);
		initMe();
	}

	@Override
	protected String getSettingsFileName() {
		return "parley-pop3.properties";
	}

	@Override
	protected String getSettingsFileProperty() {
		return CONFIG_PROP;
	}

	@Override
	protected long getDefaultMaxIdleTime() {
		return DEFAULT_POP3_MAX_IDLE_TIME;
	}

	public Pop3Server() {
		this(POP3_PORT, POP3_NAME, false);
	}

	public Pop3Server(boolean secure) {
		this(secure ? POP3S_PORT : POP3_PORT, POP3_NAME, secure);
	}

	public Pop3Server(FileSource root, boolean secure) {
		this(secure);
		try {
			setMaildropRoot(root);
		} catch (IOException e) {
			throw new java.io.UncheckedIOException("Invalid maildrop root " + root, e);
		}
	}

	/**
	 * Run POP3 (parley.mail.pop3.port, default 110) and, when there is a TLS key store, POP3 with
	 * implicit TLS (parley.mail.pop3s.port, default 995) in this process until it is stopped, with
	 * parley-net's ServerMain.run: the settings are parley-pop3.properties in the settings folder (or
	 * the file parley.mail.pop3.configFile names) and the command line, read as system properties.
	 * Each server's store is the JMX bean us.bringardner.parley:type=MailStore,name=<its id> while it
	 * runs (MailServerMain).
	 */
	public static void main(String[] args) throws Exception {
		ServerMain.run("Pop3Server", args, () -> {
			java.util.List<ServerMain.Service> ret = new java.util.ArrayList<>();
			{
				int p = POP3_PORT;
				ret.add(us.bringardner.parley.mail.server.MailServerMain.service(new Pop3Server(p, POP3_NAME, false), "POP3 server", "pop3"));
			}
			int p = POP3S_PORT;
			ret.add(us.bringardner.parley.mail.server.MailServerMain.service(new Pop3Server(p, POP3_NAME, true), "POP3 server (implicit TLS)", "pop3s"));
			return ret;
		});
	}



	private void initMe() {
		setName("Pop3Server");
		setProcessorFactory(new IProcessorFactory() {
			@Override
			public IProcessor getProcessor() {
				Pop3RequestProcessor ret = new Pop3RequestProcessor();
				return ret;
			}
		});
		readServerSettings();

		// make the user registry now (authenticationProvider property), or warn that there is none
		warnIfNoAccessControl();
	}

	/** This server's own settings, read when it is made, when the start has read its file and when values are applied */
	@Override
	protected void readServerSettings() {
		String tls = setting(REQUIRE_TLS);
		if (tls != null) {
			setRequireTls(Boolean.parseBoolean(tls));
		}
		if (!utf8DowngradeSet) {
			String v = setting(UTF8_DOWNGRADE);
			utf8Downgrade = v == null ? Utf8Downgrade.SURROGATE : Utf8Downgrade.parse(v);
		}
	}

	@Override
	public List<SettingDescriptor> getSettingDescriptors() {
		List<SettingDescriptor> ret = super.getSettingDescriptors();
		ret.add(SettingDescriptor.builder(HOSTNAME, SettingType.TEXT).section("Mail")
				.label("Host name").description("The name in the greeting's APOP timestamp. Empty: the machine's name.")
				.defaultValue("")
				.setter(v -> give(HOSTNAME, v)).getter(() -> {
					String v = setting(HOSTNAME);
					return v == null ? "" : v;
				}).build());
		ret.add(SettingDescriptor.builder(UTF8_DOWNGRADE, SettingType.CHOICE).section("Mail")
				.label("UTF-8 downgrade")
				.description("What a client that didn't send UTF8 gets for a message with UTF-8 headers: a surrogate (RFC 6858), or a refusal.")
				.defaultValue("surrogate").allowed("surrogate", "reject")
				.setter(v -> {
					utf8DowngradeSet = false;
					give(UTF8_DOWNGRADE, v);
				}).getter(() -> utf8Downgrade.name().toLowerCase(Locale.ROOT)).build());
		return ret;
	}

	/** The name in the greeting's APOP timestamp: the hostname setting, else the machine's name */
	String getApopHostName() {
		String ret = setting(HOSTNAME);
		if (ret != null) {
			return ret;
		}
		try {
			return java.net.InetAddress.getLocalHost().getHostName();
		} catch (IOException | RuntimeException e) {
			return "localhost";
		}
	}

	// ------------------------------------------------------------------ maildrops

	/**
	 * The maildrop directory of a user: the principal's {@code maildrop}
	 * attribute, or the user name, resolved inside the maildrop root (".." can't
	 * leave the root).
	 */
	public FileSource getMaildropDirectory(ParleyPrincipal principal) throws IOException {
		Object param = principal.getAttribute(Pop3RequestProcessor.PARAMETER_MAILDROP);
		return getMaildropDirectory(param != null ? param.toString() : principal.getName());
	}

	/** The maildrop directory for a path relative to the root. */
	public FileSource getMaildropDirectory(String path) throws IOException {
		java.util.ArrayDeque<String> segments = new java.util.ArrayDeque<>();
		for (String s : path.replace('\\', '/').split("/")) {
			if (s.isEmpty() || s.equals(".")) {
				continue;
			}
			if (s.equals("..")) {
				segments.pollLast();
			} else {
				segments.add(s);
			}
		}
		if (segments.isEmpty()) {
			throw new IOException("Invalid maildrop path '" + path + "'");
		}
		FileSource dir = getMaildropRoot();
		for (String s : segments) {
			dir = dir.getChild(s);
		}
		return dir;
	}

	/** Lock a maildrop for a session; false if another session has it (RFC 1939 [IN-USE]). */
	boolean lockMaildrop(String key, Pop3RequestProcessor owner) {
		return locks.putIfAbsent(key, owner) == null;
	}

	void unlockMaildrop(String key, Pop3RequestProcessor owner) {
		locks.remove(key, owner);
	}

	// ------------------------------------------------------------------ settings


	public Utf8Downgrade getUtf8Downgrade() {
		return utf8Downgrade;
	}

	/** How sessions without UTF8 (RFC 6856) get messages with non-ASCII headers. */
	public void setUtf8Downgrade(Utf8Downgrade utf8Downgrade) {
		this.utf8Downgrade = java.util.Objects.requireNonNull(utf8Downgrade);
		this.utf8DowngradeSet = true;
	}

	/** The line a client is given when the server refuses its connection: {@value}. */
	public static final String DEFAULT_SERVER_BUSY_MESSAGE = "-ERR [SYS/TEMP] Too busy or too many failed logins from your address, try again later";

	/**
	 * The line for a refused connection (too many connections, or an address banned for failed logins):
	 * the one set, else {@link #DEFAULT_SERVER_BUSY_MESSAGE}, a negative reply with the SYS/TEMP response code (RFC 3206).
	 */
	@Override
	public String getServerBusyMessage() {
		String ret = super.getServerBusyMessage();
		return ret == null ? DEFAULT_SERVER_BUSY_MESSAGE : ret;
	}

}
