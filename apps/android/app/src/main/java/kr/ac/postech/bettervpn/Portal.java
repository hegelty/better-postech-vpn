package kr.ac.postech.bettervpn;

import java.net.URI;

final class Portal {
    static final String HOST = "vpn.postech.ac.kr";
    static final String URL = "https://" + HOST + "/";

    static boolean isOfficial(String url) {
        if (url == null) return false;
        try {
            URI uri = URI.create(url);
            return "https".equalsIgnoreCase(uri.getScheme()) && HOST.equalsIgnoreCase(uri.getHost())
                    && uri.getRawUserInfo() == null && (uri.getPort() == -1 || uri.getPort() == 443);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    static boolean loggedIn(String url, String cookies) {
        if (!isOfficial(url) || cookies == null) return false;
        String path = URI.create(url).normalize().getPath();
        if (!path.startsWith("/vdesk/") || path.endsWith("/hangup.php3")) return false;
        for (String part : cookies.split(";")) {
            String item = part.trim();
            if (item.startsWith("MRHSession=")) {
                String value = item.substring("MRHSession=".length());
                return !value.isEmpty() && !value.equals("deleted");
            }
        }
        return false;
    }
}
