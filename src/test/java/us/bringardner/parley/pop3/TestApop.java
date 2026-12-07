package us.bringardner.parley.pop3;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import us.bringardner.parley.iam.AuthenticationResult;
import us.bringardner.parley.iam.StoredCredential;
import us.bringardner.parley.iam.StoredCredentialType;
import us.bringardner.parley.iam.credential.ProofCredential;
import us.bringardner.parley.net.ServerTestSupport;
import us.bringardner.parley.net.server.FileUserRegistry;
import us.bringardner.parley.net.server.BlockingServer;

/** APOP (RFC 1939 section 7): the digest, the verifier, and the check through the server's door. */
public class TestApop {

	@Test
	public void apopIsCheckedThroughTheServer() throws Exception {
		String hashed = FileUserRegistry.hashPassword("pw".toCharArray());
		FileUserRegistry registry = ServerTestSupport.registry("plain, tanstaaf, READ", "hashed, " + hashed + ", READ");
		assertTrue(registry.supports(ProofCredential.class, StoredCredentialType.PLAIN_TEXT));
		String ts = "<1896.697170952@dbc.mtview.ca.us>";
		// RFC 1939's example
		assertEquals("c4c9334bac560ecc979e58001b3e22fb", ApopDigest.digest(ts, "tanstaaf"));

		StoredCredential secret = registry.findStoredCredential("plain", StoredCredentialType.PLAIN_TEXT);
		assertTrue(new ApopVerifier(ts, "c4c9334bac560ecc979e58001b3e22fb").verify(secret));
		assertTrue(new ApopVerifier(ts, "C4C9334BAC560ECC979E58001B3E22FB").verify(secret), "hex in any case");
		assertFalse(new ApopVerifier("<other@x>", "c4c9334bac560ecc979e58001b3e22fb").verify(secret));
		assertFalse(new ApopVerifier(ts, "c4c9334bac560ecc979e58001b3e22fb").verify(null));
		assertFalse(new ApopVerifier(ts, "c4c9334bac560ecc979e58001b3e22fb")
				.verify(new StoredCredential(StoredCredentialType.TSIG_SECRET, "tanstaaf")), "only a plain text secret");
		assertNull(registry.findStoredCredential("hashed", StoredCredentialType.PLAIN_TEXT), "no APOP with a hashed password");

		BlockingServer svr = new BlockingServer(0, "ApopServer-" + System.nanoTime());
		svr.setUserRegistry(registry);
		AuthenticationResult in = apop(svr, "plain", ts, "c4c9334bac560ecc979e58001b3e22fb");
		assertEquals(AuthenticationResult.Status.AUTHENTICATED, in.getStatus());
		assertEquals("plain", in.getPrincipal().getName());
		assertEquals(StoredCredentialType.PLAIN_TEXT.getName(), in.getMethod());
		assertEquals(AuthenticationResult.Status.REFUSED, apop(svr, "plain", ts, "00").getStatus());
		assertEquals(AuthenticationResult.Status.REFUSED, apop(svr, "nobody", ts, "c4c9334bac560ecc979e58001b3e22fb").getStatus());
		assertEquals(AuthenticationResult.Status.REFUSED, apop(svr, "hashed", ts, ApopDigest.digest(ts, hashed)).getStatus());
		assertEquals(AuthenticationResult.Status.REFUSED, apop(svr, null, ts, "00").getStatus());

		FileUserRegistry onlyHashed = ServerTestSupport.registry("hashed, " + hashed + ", READ");
		assertFalse(onlyHashed.supports(ProofCredential.class, StoredCredentialType.PLAIN_TEXT));
	}

	private static AuthenticationResult apop(BlockingServer svr, String user, String ts, String digest) {
		return svr.authenticate(new ProofCredential(user, StoredCredentialType.PLAIN_TEXT,
				new ApopVerifier(ts, digest), ServerTestSupport.requester()));
	}
}
