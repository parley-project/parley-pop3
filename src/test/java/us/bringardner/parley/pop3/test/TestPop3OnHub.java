package us.bringardner.parley.pop3.test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.ServiceLoader;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import us.bringardner.parley.core.setting.SettingDescriptor;
import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.logging.testing.ErrorsExpected;
import us.bringardner.parley.net.server.ParleyServer;
import us.bringardner.parley.pop3.server.Pop3Server;

/** Pop3Server as a ParleyServer: a program that configures servers can find it and give it its settings. */
@ErrorsExpected
public class TestPop3OnHub {

	@TempDir
	File dir;

	@Test
	public void theServerCanBeFoundAndConfigured() {
		assertTrue(ServiceLoader.load(ParleyServer.class).stream().anyMatch(p -> p.type() == Pop3Server.class));
		Pop3Server s = new Pop3Server(0, Pop3Server.POP3_NAME, false);
		List<String> keys = s.getSettingDescriptors().stream().map(SettingDescriptor::getKey).collect(Collectors.toList());
		assertEquals(List.of(), keys.stream().filter(k -> keys.indexOf(k) != keys.lastIndexOf(k)).collect(Collectors.toList()));
		for (String key : new String[] { "dataStore", "sharedStore", "serverId", "requireTls", "maxIdleTime", "hostname", "utf8Downgrade" }) {
			assertTrue(keys.contains(key), key + " in " + keys);
		}
		Map<String, String> values = new LinkedHashMap<>();
		values.put(s.getPropertyPrefix() + ".dataStore", new File(dir, "mail").getPath());
		values.put(s.getPropertyPrefix() + ".utf8Downgrade", "reject");
		values.put(s.getPropertyPrefix() + ".requireTls", "true");
		assertEquals(List.of(), s.validateSettings(values));
		s.applySettings(values);
		assertEquals(Pop3Server.Utf8Downgrade.REJECT, s.getUtf8Downgrade());
		assertTrue(s.isRequireTls());
	}

	/** A client that logs in with APOP sees the server's configured name; a silent one is disconnected. */
	@Test
	public void theGreetingAndTheLoginTimeLimit() throws Exception {
		Pop3Server s = new Pop3Server(0, Pop3Server.POP3_NAME, false);
		s.setMaildropRoot(FileSource.of(new File(dir, "mail")));
		Map<String, String> values = new LinkedHashMap<>();
		values.put(s.getPropertyPrefix() + ".hostname", "pop.example.test");
		s.applySettings(values);
		s.setUserRegistry(new us.bringardner.parley.net.server.FileUserRegistry() {
			{
				parseLine("tony, secret, READ|WRITE");
			}
		});
		s.setLoginTimeLimit(500);
		s.startAndWait(10000);
		try (Socket socket = new Socket("127.0.0.1", s.getLocalPort())) {
			socket.setSoTimeout(10000);
			BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
			String greeting = in.readLine();
			assertTrue(greeting.endsWith("@pop.example.test>"), greeting);
			while (in.readLine() != null) {
				// a refusal perhaps, then the end; a connection left open would time out the read
			}
		} finally {
			s.stop();
		}
	}
}
