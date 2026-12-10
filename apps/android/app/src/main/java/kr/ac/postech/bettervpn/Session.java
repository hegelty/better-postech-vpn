package kr.ac.postech.bettervpn;

// Main-thread state shared by the activities and service in this process.
// Android may recreate these components; it must never replay a login cookie.
final class Session {
    static String pendingCookie;
    static int status = R.string.idle;
    static Runnable observer;

    static boolean active() {
        return status == R.string.connecting || status == R.string.connected || status == R.string.stopping;
    }

    static void show(int value) {
        status = value;
        if (observer != null) observer.run();
    }
}
