package kr.ac.postech.bettervpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.system.OsConstants;

import org.infradead.libopenconnect.LibOpenConnect;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Base64;

import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

public final class CampusVpnService extends VpnService {
    static final String START = "kr.ac.postech.bettervpn.START";
    static final String STOP = "kr.ac.postech.bettervpn.STOP";
    private static final int NOTIFICATION_ID = 1;
    private final Handler main = new Handler(Looper.getMainLooper());
    private Worker worker;

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && STOP.equals(intent.getAction())) {
            stopTunnel();
        } else if (worker == null && intent != null && START.equals(intent.getAction())
                && Session.pendingCookie != null) {
            String cookie = Session.pendingCookie;
            Session.pendingCookie = null;
            if (prepare(this) != null) {
                Session.show(R.string.no_permission);
                stopSelf();
                return START_NOT_STICKY;
            }
            startForeground(NOTIFICATION_ID, notification(R.string.connecting));
            worker = new Worker(cookie, getSharedPreferences("routing", MODE_PRIVATE).getBoolean("full", false));
            worker.start();
        } else if (worker == null) {
            stopSelf();
        }
        return START_NOT_STICKY;
    }

    private Notification notification(int status) {
        NotificationManager manager = getSystemService(NotificationManager.class);
        String channel = "tunnel";
        manager.createNotificationChannel(new NotificationChannel(channel, getString(R.string.channel),
                NotificationManager.IMPORTANCE_LOW));
        int flags = PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT;
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), flags);
        PendingIntent stop = PendingIntent.getService(this, 0, new Intent(this, CampusVpnService.class)
                .setAction(STOP), flags);
        return new Notification.Builder(this, channel).setSmallIcon(R.drawable.ic_vpn)
                .setContentTitle(getString(R.string.app_name)).setContentText(getString(status))
                .setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true)
                .addAction(new Notification.Action.Builder(null, getString(R.string.disconnect), stop).build())
                .build();
    }

    // Revocation may arrive on a binder thread.
    @Override public void onRevoke() { main.post(this::stopTunnel); }

    private void stopTunnel() {
        if (worker == null) {
            stopSelf();
        } else {
            Session.show(R.string.stopping);
            worker.requestStop();
        }
    }

    @Override public void onDestroy() {
        if (worker != null) {
            worker.requestStop();
            worker = null;
            Session.show(R.string.idle);
        }
        super.onDestroy();
    }

    private final class Worker extends Thread {
        private String cookie;
        private final boolean full;
        private Tunnel tunnel;
        private volatile boolean stopping;
        private int error = R.string.tunnel_failed;

        Worker(String cookie, boolean full) {
            super("postech-vpn");
            this.cookie = cookie;
            this.full = full;
        }

        synchronized void requestStop() {
            stopping = true;
            if (tunnel != null) tunnel.cancel();
        }

        @Override public void run() {
            try {
                System.loadLibrary("openconnect");
                synchronized (this) {
                    if (stopping) return;
                    tunnel = new Tunnel();
                }
                tunnel.setLogLevel(LibOpenConnect.PRG_ERR);
                tunnel.setSystemTrust(false);
                tunnel.setCAFile(trustBundle().getAbsolutePath());
                if (tunnel.setProtocol("f5") != 0 || tunnel.parseURL(Portal.URL) != 0) return;
                tunnel.disableIPv6();
                tunnel.setCookie(cookie);
                cookie = null;
                int ret = tunnel.makeCSTPConnection();
                if (ret == 0 && !stopping) {
                    tunnel.setupDTLS(60);
                    ret = tunnel.mainloop(120, LibOpenConnect.RECONNECT_INTERVAL_MIN);
                }
                if (ret == -OsConstants.EPERM && error == R.string.tunnel_failed) error = R.string.expired;
            } catch (Exception | LinkageError ignored) {
                // Native diagnostics may contain the session cookie or the signed tunnel URL.
            } finally {
                cookie = null;
                synchronized (this) {
                    if (tunnel != null) {
                        tunnel.destroy();
                        if (tunnel.tunFd != null) {
                            try { tunnel.tunFd.close(); } catch (IOException ignored) { }
                        }
                        tunnel = null;
                    }
                }
                main.post(() -> {
                    if (worker != this) return;
                    worker = null;
                    stopForeground(STOP_FOREGROUND_REMOVE);
                    stopSelf();
                    Session.show(stopping ? R.string.idle : error);
                });
            }
        }

        private final class Tunnel extends LibOpenConnect {
            private ParcelFileDescriptor tunFd;

            @Override public int onValidatePeerCert(String reason) {
                error = R.string.certificate_failed;
                return -1;
            }

            @Override public int onProcessAuthForm(AuthForm form) { return OC_FORM_RESULT_CANCELLED; }
            @Override public void onProgress(int level, String message) { }

            @Override public void onProtectSocket(int fd) {
                if (!protect(fd)) {
                    error = R.string.route_failed;
                    cancel();
                }
            }

            // F5 completes PPP address negotiation inside mainloop, after the TLS connection.
            @Override public void onSetupTun() {
                if (stopping) return;
                try {
                    IPInfo ip = getIPInfo();
                    if (ip == null || ip.addr == null) throw new IOException();
                    Builder builder = new Builder().setSession(getString(R.string.app_name))
                            .addAddress(ip.addr, 32);
                    if (ip.MTU > 0) builder.setMtu(ip.MTU);
                    if (full) builder.addRoute("0.0.0.0", 0);
                    else {
                        builder.addRoute("141.223.0.0", 16);
                        builder.allowFamily(OsConstants.AF_INET6);
                    }
                    for (String dns : ip.DNS) {
                        if (dns.contains(":")) continue;
                        builder.addDnsServer(dns);
                        if (!full) builder.addRoute(dns, 32);
                    }
                    if (ip.domain != null && !ip.domain.isEmpty()) builder.addSearchDomain(ip.domain);
                    tunFd = builder.establish();
                    if (tunFd == null || setupTunFD(tunFd.getFd()) != 0) throw new IOException();
                    main.post(() -> {
                        if (worker != Worker.this || stopping) return;
                        Session.show(R.string.connected);
                        startForeground(NOTIFICATION_ID, notification(R.string.connected));
                    });
                } catch (IOException | RuntimeException e) {
                    error = R.string.route_failed;
                    cancel();
                }
            }
        }
    }

    private File trustBundle() throws Exception {
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init((KeyStore) null);
        File pem = new File(getCacheDir(), "android-roots.pem");
        try (java.io.BufferedWriter out = Files.newBufferedWriter(pem.toPath(), StandardCharsets.US_ASCII)) {
            for (TrustManager manager : factory.getTrustManagers()) {
                if (!(manager instanceof X509TrustManager)) continue;
                for (X509Certificate cert : ((X509TrustManager) manager).getAcceptedIssuers()) {
                    out.write("-----BEGIN CERTIFICATE-----\n");
                    out.write(Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(cert.getEncoded()));
                    out.write("\n-----END CERTIFICATE-----\n");
                }
            }
        }
        return pem;
    }
}
