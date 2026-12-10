package kr.ac.postech.bettervpn;

import org.junit.Test;
import static org.junit.Assert.*;

public class PortalTest {
    @Test public void requiresOfficialHttpsOrigin() {
        assertTrue(Portal.isOfficial("https://VPN.POSTECH.AC.KR:443/my.policy"));
        for (String url : new String[]{null, "http://vpn.postech.ac.kr", "https://vpn.postech.ac.kr:444",
                "https://vpn.postech.ac.kr.example.com", "https://vpn.postech.ac.kr@example.com/",
                "https://foo@vpn.postech.ac.kr/", "file:///vdesk/", "about:blank"}) {
            assertFalse(Portal.isOfficial(url));
        }
    }

    @Test public void requiresBothWebtopAndSessionCookie() {
        String webtop = Portal.URL + "vdesk/webtop.eui";
        assertTrue(Portal.loggedIn(webtop, "F5_ST=abc; MRHSession=mock"));
        assertFalse(Portal.loggedIn(Portal.URL + "my.policy", "MRHSession=mock"));
        assertFalse(Portal.loggedIn("https://example.com/vdesk/", "MRHSession=mock"));
        assertFalse(Portal.loggedIn(Portal.URL + "vdesk/hangup.php3", "MRHSession=mock"));
        for (String header : new String[]{null, "F5_ST=mock", "LastMRHSession=mock", "MRHSession=", "MRHSession=deleted"}) {
            assertFalse(Portal.loggedIn(webtop, header));
        }
    }
}
