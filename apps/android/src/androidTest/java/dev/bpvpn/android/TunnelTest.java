package dev.bpvpn.android;

import android.content.Context;
import android.content.ContextWrapper;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import androidx.test.platform.app.InstrumentationRegistry;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import org.infradead.libopenconnect.LibOpenConnect;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.FileDescriptor;
import java.lang.reflect.Method;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class TunnelTest {
    @Test public void packagedLibrarySupportsF5() {
        System.loadLibrary("openconnect");
        LibOpenConnect client = new LibOpenConnect() {
            public int onProcessAuthForm(AuthForm form) { return OC_FORM_RESULT_CANCELLED; }
            public void onProgress(int level, String message) {}
            public int onValidatePeerCert(String reason) { return -1; }
        };
        try {
            assertEquals(0, client.setProtocol("f5"));
            assertEquals(0, client.parseURL("https://" + TunnelService.HOST + "/"));
            assertEquals("f5", client.getProtocol());
        } finally { client.destroy(); }
    }

    private static class TestDevice implements Routes.Device {
        final BlockingQueue<ParcelFileDescriptor> interfaces = new LinkedBlockingQueue<>();
        volatile boolean failed;
        public int install(String prefixes, String resolver, boolean full) {
            FileDescriptor app = new FileDescriptor(), bridge = new FileDescriptor();
            try {
                Os.socketpair(OsConstants.AF_UNIX, OsConstants.SOCK_DGRAM | OsConstants.SOCK_NONBLOCK,
                        0, app, bridge);
                interfaces.add(ParcelFileDescriptor.dup(app));
                return ParcelFileDescriptor.dup(bridge).detachFd();
            } catch (Exception e) { throw new AssertionError(e); }
            finally {
                try { if (app.valid()) Os.close(app); if (bridge.valid()) Os.close(bridge); }
                catch (Exception e) { throw new AssertionError(e); }
            }
        }
        public void failed() { failed = true; }
    }

    private static void transfer(ParcelFileDescriptor from, ParcelFileDescriptor to) throws Exception {
        byte[] ipv4 = new byte[]{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, (byte)141, (byte)223, 1, 2};
        Os.write(from.getFileDescriptor(), ipv4, 0, ipv4.length);
        StructPollfd poll = new StructPollfd();
        poll.fd = to.getFileDescriptor();
        poll.events = (short) OsConstants.POLLIN;
        assertEquals(1, Os.poll(new StructPollfd[]{poll}, 5000));
        byte[] packet = new byte[ipv4.length];
        assertEquals(ipv4.length, Os.read(to.getFileDescriptor(), packet, 0, packet.length));
        assertArrayEquals(ipv4, packet);
    }

    // The test runner grants VPN consent on its disposable emulator. Skip on
    // other devices unless the user has already granted consent and no VPN is active.
    @Test public void kernelRoutesTrafficAcrossTunHandover() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        org.junit.Assume.assumeTrue(VpnService.prepare(context) == null);
        ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
        for (Network net : cm.getAllNetworks()) {
            NetworkCapabilities caps = cm.getNetworkCapabilities(net);
            org.junit.Assume.assumeFalse(caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN));
        }

        // Attach the declared VPN component to the target app's context. The
        // system enforces the package, service permission and user grant on establish().
        TunnelService service = new TunnelService();
        Method attach = ContextWrapper.class.getDeclaredMethod("attachBaseContext", Context.class);
        attach.setAccessible(true);
        attach.invoke(service, context);
        LibOpenConnect.IPInfo info = new LibOpenConnect.IPInfo();
        info.addr = "10.234.0.2";
        info.DNS.add("10.234.0.53");
        info.MTU = 1400;
        Routes.Device real = service.new TunnelInterface(info);
        BlockingQueue<Boolean> installed = new LinkedBlockingQueue<>();
        Routes.Device observed = new Routes.Device() {
            public int install(String prefixes, String dns, boolean full) {
                int fd = real.install(prefixes, dns, full);
                installed.add(fd >= 0);
                return fd;
            }
            public void failed() { installed.add(false); }
        };
        JSONObject config = new JSONObject().put("include", "192.0.2.0/24").put("tunnel_v4", true);
        try (ParcelFileDescriptor peer = ParcelFileDescriptor.adoptFd(Routes.start(observed, config.toString()))) {
            assertEquals(Boolean.TRUE, installed.poll(15, TimeUnit.SECONDS));
            expectDatagram(cm, peer, "192.0.2.9");
            Routes.update(config.put("include", "198.51.100.0/24").toString());
            assertEquals(Boolean.TRUE, installed.poll(15, TimeUnit.SECONDS));
            expectDatagram(cm, peer, "198.51.100.9");
            checkVirtualDns(cm);
        } finally { Routes.stop(); }
    }

    private static void checkVirtualDns(ConnectivityManager cm) throws Exception {
        InetAddress dns = null;
        for (Network net : cm.getAllNetworks()) {
            NetworkCapabilities caps = cm.getNetworkCapabilities(net);
            android.net.LinkProperties link = cm.getLinkProperties(net);
            if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                    && link != null && !link.getDnsServers().isEmpty()) dns = link.getDnsServers().get(0);
        }
        assertNotNull(dns);
        // The shared DoH canary has a local NXDOMAIN answer; no external resolver is needed.
        java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
        java.io.DataOutputStream query = new java.io.DataOutputStream(bytes);
        for (int field : new int[]{0x1234, 0x0100, 1, 0, 0, 0}) query.writeShort(field);
        for (String label : new String[]{"use-application-dns", "net"}) {
            query.writeByte(label.length());
            query.writeBytes(label);
        }
        query.writeByte(0);
        query.writeShort(1);
        query.writeShort(1);
        byte[] wire = bytes.toByteArray();
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(5000);
            socket.send(new DatagramPacket(wire, wire.length, dns, 53));
            DatagramPacket response = new DatagramPacket(new byte[512], 512);
            socket.receive(response);
            assertDnsAnswer(response.getData());
        }
        try (java.net.Socket tcp = new java.net.Socket()) {
            tcp.connect(new java.net.InetSocketAddress(dns, 53), 5000);
            tcp.setSoTimeout(5000);
            java.io.DataOutputStream out = new java.io.DataOutputStream(tcp.getOutputStream());
            out.writeShort(wire.length);
            out.write(wire);
            java.io.DataInputStream in = new java.io.DataInputStream(tcp.getInputStream());
            byte[] reply = new byte[in.readUnsignedShort()];
            in.readFully(reply);
            assertDnsAnswer(reply);
        }
    }

    private static void assertDnsAnswer(byte[] reply) {
        assertTrue(reply.length >= 12);
        assertEquals(0x12, reply[0]);
        assertEquals(0x34, reply[1]);
        assertEquals(0x80, reply[2] & 0x80);
        assertEquals(3, reply[3] & 0x0f);
    }

    private static void expectDatagram(ConnectivityManager cm, ParcelFileDescriptor peer, String host) throws Exception {
        long deadline = SystemClock.elapsedRealtime() + 15000;
        InetAddress dest = InetAddress.getByName(host);
        byte[] marker = {21, 42, 63};
        StructPollfd poll = new StructPollfd();
        poll.fd = peer.getFileDescriptor();
        poll.events = (short) OsConstants.POLLIN;
        while (SystemClock.elapsedRealtime() < deadline) {
            for (Network net : cm.getAllNetworks()) {
                android.net.LinkProperties props = cm.getLinkProperties(net);
                NetworkCapabilities caps = cm.getNetworkCapabilities(net);
                if (props == null || caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                        || !props.getRoutes().stream().anyMatch(route -> route.matches(dest))) continue;
                try (DatagramSocket socket = new DatagramSocket()) {
                    socket.send(new DatagramPacket(marker, marker.length, dest, 19876));
                }
            }
            if (Os.poll(new StructPollfd[]{poll}, 100) == 0) continue;
            byte[] packet = new byte[2048];
            int n = Os.read(peer.getFileDescriptor(), packet, 0, packet.length);
            if (n >= 31 && packet[9] == 17 && java.util.Arrays.equals(dest.getAddress(),
                    java.util.Arrays.copyOfRange(packet,16,20)) && java.util.Arrays.equals(marker,
                    java.util.Arrays.copyOfRange(packet,n-marker.length,n))) return;
        }
        fail("Kernel did not send the test datagram into the negotiated prefix");
    }

    @Test public void handoverKeepsOpenConnectSocket() throws Exception {
        TestDevice device = new TestDevice();
        JSONObject config = new JSONObject().put("campus", true).put("tunnel_v4", true);
        try (ParcelFileDescriptor engine = ParcelFileDescriptor.adoptFd(Routes.start(device, config.toString()))) {
            try (ParcelFileDescriptor first = device.interfaces.poll(10, TimeUnit.SECONDS)) {
                assertNotNull(first);
                transfer(first, engine);
                transfer(engine, first);
                Routes.update(config.put("mode", "full").toString());
                try (ParcelFileDescriptor second = device.interfaces.poll(10, TimeUnit.SECONDS)) {
                    assertNotNull(second);
                    transfer(second, engine);
                    transfer(engine, second);
                }
            }
        } finally { Routes.stop(); }
        assertFalse(device.failed);
    }
}
