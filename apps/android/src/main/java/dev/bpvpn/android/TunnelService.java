package dev.bpvpn.android;

import android.app.*;
import android.content.*;
import android.net.*;
import android.os.Handler;
import android.net.Network;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.system.OsConstants;
import android.util.Base64;

import org.infradead.libopenconnect.LibOpenConnect;
import org.json.JSONArray;
import org.json.JSONObject;

import java.io.*;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.*;

public final class TunnelService extends VpnService {
    static final String HOST = "vpn.postech.ac.kr";
    static final String STOP = "dev.bpvpn.android.STOP";
    private static final String CHANNEL = "tunnel";
    private static final int NOTIFICATION = 1;
    // Process-local handoff. A restarted service must authenticate again.
    private static final AtomicReference<String> pendingCookie = new AtomicReference<>();
    static int status = R.string.disconnected;
    static boolean active;
    static Runnable listener;
    private static TunnelService instance;
    static long received, sent;

    static void requestStats() {
        TunnelService service = instance;
        if (service == null) return;
        synchronized (service.sessionLock) {
            if (service.engine != null) service.engine.requestStats();
        }
    }

    private final Handler main = new Handler(Looper.getMainLooper());
    private final Object sessionLock = new Object();
    private Engine engine;
    private boolean stopping;
    private boolean running;
    private ConnectivityManager.NetworkCallback monitor;
    private ConnectivityManager connectivity;
    private volatile Network physicalNetwork;
    private volatile boolean bridgeReady;

    static void connect(Context context, String cookie) {
        if (active) return;
        pendingCookie.set(cookie);
        try {
            context.startForegroundService(new Intent(context, TunnelService.class));
        } catch (RuntimeException e) {
            pendingCookie.set(null);
            throw e;
        }
        update(R.string.connecting, true);
    }

    private static void update(int message, boolean busy) {
        status = message;
        active = busy;
        if (listener != null) listener.run();
    }

    private PendingIntent dashboard() {
        return PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class)
                        .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    private Notification notification(int message) {
        PendingIntent stop = PendingIntent.getService(this, 1,
                new Intent(this, TunnelService.class).setAction(STOP), PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle("Better POSTECH VPN").setContentText(getString(message))
                .setContentIntent(dashboard()).setOngoing(true)
                .addAction(new Notification.Action.Builder(null, getString(R.string.disconnect), stop).build())
                .build();
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || STOP.equals(intent.getAction())) {
            stopTunnel();
            return START_NOT_STICKY;
        }
        if (running) return START_NOT_STICKY;
        NotificationManager manager = getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(CHANNEL, getString(R.string.channel),
                NotificationManager.IMPORTANCE_LOW));
        try {
            startForeground(NOTIFICATION, notification(R.string.connecting));
        } catch (SecurityException revoked) {
            pendingCookie.set(null);
            finishSession(R.string.permission_failed);
            return START_NOT_STICKY;
        }
        stopping = false;
        String cookie = pendingCookie.getAndSet(null);
        if (cookie == null) {
            finishSession(R.string.disconnected);
            return START_NOT_STICKY;
        }
        instance = this;
        received = sent = 0;
        running = true;
        update(R.string.connecting, true);
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        connectivity = cm;
        physicalNetwork = cm.getActiveNetwork();
        monitor = new ConnectivityManager.NetworkCallback() {
            @Override public void onLinkPropertiesChanged(Network network, LinkProperties link) { refreshLink(); }
            @Override public void onLost(Network network) { refreshLink(); }
        };
        cm.registerNetworkCallback(new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), monitor, main);
        new Thread(() -> runTunnel(cookie), "postech-vpn").start();
        return START_NOT_STICKY;
    }

    private void runTunnel(String cookie) {
        int result = R.string.connection_failed;
        try {
            // Load JNI before the superclass initializes its static native methods.
            System.loadLibrary("openconnect");
            Engine session = new Engine();
            synchronized (sessionLock) {
                engine = session;
                if (stopping) return;
            }
            session.setSystemTrust(false);
            session.setCAFile(writeTrustAnchors().getAbsolutePath());
            if (session.setProtocol("f5") != 0 || session.parseURL("https://" + HOST + "/") != 0) return;
            session.setCookie(cookie);
            if (session.makeCSTPConnection() != 0) {
                if (session.failure != 0) result = session.failure;
                return;
            }
            session.setupDTLS(60);
            // F5 negotiates PPP addresses in the main loop. onSetupTun runs
            // once they exist, including when the server delays assignment.
            session.mainloop(120, LibOpenConnect.RECONNECT_INTERVAL_MIN);
            if (session.failure != 0) result = session.failure;
        } catch (Exception | LinkageError e) {
            // Native diagnostics may contain F5 cookies. Expose stage errors only.
        } finally {
            bridgeReady = false;
            Routes.stop();
            synchronized (sessionLock) {
                if (engine != null) {
                    engine.destroy();
                    if (engine.socket != null) {
                        try { engine.socket.close(); } catch (IOException ignored) {}
                    }
                }
                engine = null;
            }
            int message = result;
            main.post(() -> finishSession(stopping ? R.string.disconnected : message));
        }
    }

    private void stopTunnel() {
        synchronized (sessionLock) {
            stopping = true;
            if (engine != null) engine.cancel();
        }
        if (running) update(R.string.disconnecting, true);
        else finishSession(R.string.disconnected);
    }

    private void finishSession(int message) {
        if (monitor != null) {
            connectivity.unregisterNetworkCallback(monitor);
            monitor = null;
        }
        instance = null;
        running = false;
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
        update(message, false);
    }

    @Override public void onRevoke() { main.post(this::stopTunnel); }

    @Override public void onDestroy() {
        synchronized (sessionLock) {
            stopping = true;
            if (engine != null) engine.cancel();
        }
        super.onDestroy();
    }

    private File writeTrustAnchors() throws Exception {
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init((KeyStore) null);
        File pem = new File(getCacheDir(), "vpn-trust.pem");
        int count = 0;
        try (Writer writer = new OutputStreamWriter(new FileOutputStream(pem), StandardCharsets.US_ASCII)) {
            for (TrustManager tm : factory.getTrustManagers()) {
                if (!(tm instanceof X509TrustManager)) continue;
                for (X509Certificate cert : ((X509TrustManager) tm).getAcceptedIssuers()) {
                    writer.write("-----BEGIN CERTIFICATE-----\n");
                    writer.write(Base64.encodeToString(cert.getEncoded(), Base64.DEFAULT));
                    writer.write("-----END CERTIFICATE-----\n");
                    count++;
                }
            }
        }
        if (count == 0) throw new IOException("Empty Android trust store");
        return pem;
    }

    private final class Engine extends LibOpenConnect {
        volatile int failure;
        ParcelFileDescriptor socket;
        @Override public int onProcessAuthForm(AuthForm form) { return OC_FORM_RESULT_CANCELLED; }
        @Override public int onValidatePeerCert(String reason) {
            failure = R.string.cert_failed;
            return -1;
        }
        @Override public void onProgress(int level, String message) {}
        @Override public void onStatsUpdate(VPNStats stats) {
            main.post(() -> { received = stats.rxBytes; sent = stats.txBytes; });
        }
        @Override public void onProtectSocket(int fd) {
            if (!protect(fd)) {
                failure = R.string.interface_failed;
                cancel();
            }
        }
        @Override public void onSetupTun() {
            try {
                if (isCanceled()) return;
                IPInfo info = getIPInfo();
                TunnelInterface iface = new TunnelInterface(info);
                JSONObject request = Routes.settings(getSharedPreferences("routes", MODE_PRIVATE));
                JSONObject link = linkProperties();
                request.put("network", link.getLong("network"))
                        .put("direct_dns", link.getJSONArray("direct_dns"))
                        .put("protected", link.getJSONArray("protected"))
                        .put("transport", new JSONArray().put(info.gatewayAddr))
                        .put("vpn_dns", iface.dns).put("addresses", iface.addresses)
                        .put("server_excludes", new JSONArray(info.splitExcludes))
                        .put("tunnel_v4", iface.v4 != null).put("tunnel_v6", iface.v6 != null)
                        .put("mtu", info.MTU);
                // libopenconnect borrows the socket fd when no vpnc-script is installed.
                // Keep the owning descriptor until mainloop has exited.
                socket = ParcelFileDescriptor.adoptFd(Routes.start(iface, request.toString()));
                bridgeReady = true;
                if (setupTunFD(socket.getFd()) != 0) throw new IOException("Socket setup failed");
                main.post(TunnelService.this::refreshLink);
            } catch (Exception e) {
                failure = R.string.interface_failed;
                cancel();
            }
        }
    }

    // Called on the Rust packet thread. Never call synchronous LibOpenConnect
    // methods here: mainloop holds its Java monitor on the VPN worker.
    final class TunnelInterface implements Routes.Device {
        final String v4, v6, search;
        final int mtu;
        final JSONArray dns = new JSONArray(), addresses = new JSONArray();

        TunnelInterface(LibOpenConnect.IPInfo info) throws IOException {
            v4 = info.addr;
            String address = info.addr6 != null ? info.addr6 : info.netmask6;
            if (address != null) address = address.split("/")[0];
            v6 = "::".equals(address) ? null : address;
            if (v4 != null) addresses.put(v4);
            if (v6 != null) addresses.put(v6);
            if (addresses.length() == 0) throw new IOException("Missing PPP address");
            for (String server : info.DNS)
                if (server.contains(":") ? v6 != null : v4 != null) dns.put(server);
            if (dns.length() == 0) throw new IOException("No reachable VPN DNS");
            search = info.domain;
            mtu = info.MTU;
        }

        public int install(String prefixes, String resolver, boolean full) {
            try {
                Builder builder = new Builder().setSession("Better POSTECH VPN").setConfigureIntent(dashboard());
                if (mtu > 0) builder.setMtu(mtu);
                if (v4 != null) builder.addAddress(v4, 32);
                if (v6 != null) builder.addAddress(v6, 128);
                builder.addDnsServer(resolver);
                builder.addRoute(resolver, resolver.contains(":") ? 128 : 32);
                if (search != null && !search.trim().isEmpty())
                    for (String suffix : search.trim().split("\\s+")) builder.addSearchDomain(suffix);
                for (String route : prefixes.split(" ")) {
                    if (route.isEmpty()) continue;
                    String[] prefix = route.split("/");
                    builder.addRoute(prefix[0], Integer.parseInt(prefix[1]));
                }
                if (!full) {
                    if (v6 == null) builder.allowFamily(OsConstants.AF_INET6);
                    if (v4 == null) builder.allowFamily(OsConstants.AF_INET);
                }
                ParcelFileDescriptor tun = builder.establish();
                if (tun == null) return -1;
                main.post(() -> {
                    if (!stopping && status != R.string.connected) {
                        update(R.string.connected, true);
                        getSystemService(NotificationManager.class).notify(NOTIFICATION, notification(R.string.connected));
                    }
                });
                return tun.detachFd();
            } catch (RuntimeException e) { return -1; }
        }

        public void failed() {
            synchronized (sessionLock) {
                if (engine != null) {
                    engine.failure = R.string.interface_failed;
                    engine.cancel();
                }
            }
        }
    }

    private boolean physical(Network network) {
        NetworkCapabilities caps = connectivity.getNetworkCapabilities(network);
        return caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
    }

    private void refreshLink() {
        if (!running || stopping) return;
        Network selected = connectivity.getActiveNetwork();
        if (selected == null || !physical(selected)) {
            selected = null;
            for (Network candidate : connectivity.getAllNetworks()) {
                if (!physical(candidate)) continue;
                if (selected == null) selected = candidate;
                NetworkCapabilities caps = connectivity.getNetworkCapabilities(candidate);
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                    selected = candidate;
                    break;
                }
            }
        }
        physicalNetwork = selected;
        setUnderlyingNetworks(selected == null ? null : new Network[]{selected});
        if (bridgeReady) {
            try { Routes.network(linkProperties().toString()); }
            catch (org.json.JSONException ignored) {}
        }
    }

    private JSONObject linkProperties() throws org.json.JSONException {
        Network network = physicalNetwork;
        LinkProperties physical = connectivity.getLinkProperties(network);
        JSONArray direct = new JSONArray(), dns = new JSONArray();
        if (physical != null) {
            for (RouteInfo route : physical.getRoutes()) {
                InetAddress gateway = route.getGateway();
                if ((gateway == null || gateway.isAnyLocalAddress()) && !route.isDefaultRoute())
                    direct.put(route.getDestination().toString());
            }
            for (InetAddress server : physical.getDnsServers()) {
                String host = server.getHostAddress().split("%")[0];
                boolean v4 = server.getAddress().length == 4;
                direct.put(host + (v4 ? "/32" : "/128"));
                if (server instanceof java.net.Inet6Address) {
                    int scope = ((java.net.Inet6Address) server).getScopeId();
                    if (scope != 0) host += "%" + scope;
                }
                dns.put(v4 ? host + ":53" : "[" + host + "]:53");
            }
        }
        return new JSONObject().put("network", network == null ? 0 : network.getNetworkHandle())
                .put("protected", direct).put("direct_dns", dns);
    }
}
