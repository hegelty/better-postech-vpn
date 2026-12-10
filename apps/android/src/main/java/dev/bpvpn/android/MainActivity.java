package dev.bpvpn.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.*;
import android.graphics.Color;
import android.net.Uri;
import android.net.VpnService;
import android.os.Bundle;
import android.view.View;
import android.view.WindowManager;
import android.webkit.*;
import android.widget.*;
import java.util.Objects;
import org.json.JSONObject;

public final class MainActivity extends Activity {
    private static final int CONSENT = 10;
    private static final String PORTAL = "https://" + TunnelService.HOST + "/";
    private WebView portal;
    private boolean pendingConsent;
    private LinearLayout panel;
    private EditText include, exclude;
    private Switch full, campus, campusDomain;
    private final Runnable onStatus = this::showHome;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        pendingConsent = state != null && state.getBoolean("consent");
        showHome();
    }

    @Override protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putBoolean("consent", pendingConsent);
    }

    @Override protected void onStart() {
        super.onStart();
        TunnelService.listener = onStatus;
        if (portal == null && (TunnelService.active || displayedStatus != TunnelService.status)) showHome();
        scheduleStats();
    }

    @Override protected void onStop() {
        main.removeCallbacks(refreshStats);
        if (TunnelService.listener == onStatus) TunnelService.listener = null;
        super.onStop();
    }

    private TextView stats;
    private final android.os.Handler main = new android.os.Handler(android.os.Looper.getMainLooper());
    private final Runnable refreshStats = new Runnable() {
        @Override public void run() {
            if (TunnelService.status == R.string.connected && stats != null) {
                TunnelService.requestStats();
                stats.setText(getString(R.string.traffic,
                        android.text.format.Formatter.formatShortFileSize(MainActivity.this, TunnelService.received),
                        android.text.format.Formatter.formatShortFileSize(MainActivity.this, TunnelService.sent)));
            }
            if (TunnelService.status == R.string.connected) main.postDelayed(this, 2500);
        }
    };
    private void scheduleStats() {
        main.removeCallbacks(refreshStats);
        if (TunnelService.listener == onStatus && TunnelService.status == R.string.connected) main.post(refreshStats);
    }

    private int displayedStatus;
    private int dp(int value) { return Math.round(getResources().getDisplayMetrics().density * value); }

    private void setPage(View page) {
        page.setFitsSystemWindows(true);
        setContentView(page);
    }

    private void showHome() {
        SharedPreferences prefs = getSharedPreferences("routes", MODE_PRIVATE);
        displayedStatus = TunnelService.status;
        ScrollView scroll = new ScrollView(this);
        panel = new LinearLayout(this);
        panel.setPadding(dp(24), dp(24), dp(24), dp(32));
        panel.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(panel);
        text("Better POSTECH VPN", 28);
        text(TunnelService.HOST, 16);
        TextView status = text(getString(displayedStatus), 20);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        status.setPadding(0, dp(24), 0, dp(12));
        stats = displayedStatus == R.string.connected ? text("", 16) : null;
        Button action = new Button(this);
        action.setText(TunnelService.active ? R.string.disconnect : R.string.connect);
        action.setEnabled(displayedStatus != R.string.disconnecting && !pendingConsent);
        action.setOnClickListener(v -> {
            if (TunnelService.active) startService(new Intent(this, TunnelService.class).setAction(TunnelService.STOP));
            else requestConnection();
        });
        panel.addView(action);
        full = toggle(R.string.full, prefs.getBoolean("full", false));
        campus = toggle(R.string.campus, prefs.getBoolean("campus", true));
        campusDomain = toggle(R.string.campus_domain, prefs.getBoolean("campus_domain", true));
        include = prefixes(R.string.include, prefs.getString("include", ""));
        exclude = prefixes(R.string.exclude, prefs.getString("exclude", ""));
        full.setOnCheckedChangeListener((button, checked) -> enableRules());
        if (displayedStatus == R.string.connected) {
            Button apply = new Button(this);
            apply.setText(R.string.apply);
            apply.setOnClickListener(v -> requestConnection());
            panel.addView(apply);
        }
        full.setEnabled(!TunnelService.active || displayedStatus == R.string.connected);
        enableRules();
        setPage(scroll);
        scheduleStats();
        if (displayedStatus == R.string.connected && android.os.Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED
                && !prefs.getBoolean("asked_notifications", false)) {
            prefs.edit().putBoolean("asked_notifications", true).apply();
            requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS}, 11);
        }
    }

    private void enableRules() {
        boolean enabled = (!TunnelService.active || displayedStatus == R.string.connected) && !full.isChecked();
        campusDomain.setEnabled(enabled);
        campus.setEnabled(enabled);
        include.setEnabled(enabled);
        exclude.setEnabled(enabled);
    }

    private TextView text(String label, int size) {
        TextView view = new TextView(this);
        view.setText(label);
        view.setTextSize(size);
        view.setTextColor(Color.rgb(40, 44, 52));
        panel.addView(view);
        return view;
    }

    private Switch toggle(int label, boolean checked) {
        Switch view = new Switch(this);
        view.setText(label);
        view.setChecked(checked);
        view.setMinHeight(dp(52));
        panel.addView(view);
        return view;
    }

    private EditText prefixes(int label, String value) {
        TextView caption = text(getString(label), 15);
        EditText view = new EditText(this);
        view.setId(View.generateViewId());
        caption.setLabelFor(view.getId());
        view.setText(value);
        view.setMinHeight(dp(48));
        view.setHint(R.string.cidr_hint);
        view.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        panel.addView(view);
        return view;
    }

    private void requestConnection() {
        try {
            String includes = include.getText().toString().trim(), excludes = exclude.getText().toString().trim();
            JSONObject request = new JSONObject().put("mode", full.isChecked() ? "full" : "split")
                    .put("campus", campus.isChecked()).put("campus_domain", campusDomain.isChecked()).put("include", includes).put("exclude", excludes);
            Routes.plan(request.toString());
            if (TunnelService.active) Routes.update(request.toString());
            getSharedPreferences("routes", MODE_PRIVATE).edit().putBoolean("full", full.isChecked())
                    .putBoolean("campus_domain", campusDomain.isChecked()).putBoolean("campus", campus.isChecked()).putString("include", includes)
                    .putString("exclude", excludes).apply();
            if (TunnelService.active) {
                Toast.makeText(this, R.string.saved, Toast.LENGTH_SHORT).show();
                return;
            }
            Intent consent = VpnService.prepare(this);
            if (consent == null) signIn();
            else {
                pendingConsent = true;
                startActivityForResult(consent, CONSENT);
            }
        } catch (IllegalArgumentException e) {
            new AlertDialog.Builder(this).setTitle(R.string.invalid_rule).setMessage(e.getMessage())
                    .setPositiveButton(android.R.string.ok, null).show();
        } catch (Exception e) {
            alert(R.string.permission_failed);
        }
    }

    @Override public void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == CONSENT) {
            pendingConsent = false;
            if (result == RESULT_OK) signIn();
            else { showHome(); alert(R.string.permission_failed); }
        }
    }

    private static boolean official(Uri uri) {
        return "https".equalsIgnoreCase(uri.getScheme()) && TunnelService.HOST.equalsIgnoreCase(uri.getHost())
                && (uri.getPort() == -1 || uri.getPort() == 443) && uri.getUserInfo() == null;
    }

    private void signIn() {
        WebView web = new WebView(this);
        portal = web;
        WebSettings settings = web.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setSaveFormData(false);
        CookieManager cookies = CookieManager.getInstance();
        cookies.setAcceptThirdPartyCookies(web, false);
        web.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return !official(request.getUrl());
            }
            @Override public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                if (official(request.getUrl())) return null;
                return new WebResourceResponse("text/plain", "UTF-8", null);
            }
            @Override public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (request.isForMainFrame() && portal == web) {
                    closePortal();
                    showHome();
                    alert(R.string.login_failed);
                }
            }
            @Override public void onReceivedSslError(WebView view, SslErrorHandler handler, android.net.http.SslError error) {
                handler.cancel();
                if (portal == web) { closePortal(); showHome(); alert(R.string.cert_failed); }
            }
            @Override public void onPageFinished(WebView view, String url) {
                Uri uri = Uri.parse(url);
                if (portal != web || !official(uri) || !Objects.toString(uri.getPath(), "").startsWith("/vdesk/")) return;
                String cookie = cookies.getCookie(PORTAL);
                if (cookie == null) return;
                for (String part : cookie.split(";")) {
                    String field = part.trim();
                    if (field.startsWith("MRHSession=") && field.length() > "MRHSession=".length()
                            && !field.equals("MRHSession=deleted")) {
                        closePortal();
                        try { TunnelService.connect(MainActivity.this, cookie); }
                        catch (RuntimeException e) { showHome(); alert(R.string.connection_failed); }
                        if (TunnelService.listener == null) showHome();
                        return;
                    }
                }
            }
        });
        setPage(web);
        cookies.removeAllCookies(ignored -> { if (portal == web) web.loadUrl(PORTAL); });
    }

    private void closePortal() {
        WebView web = portal;
        if (web == null) return;
        portal = null;
        web.stopLoading();
        web.setWebViewClient(new WebViewClient());
        setContentView(new View(this));
        web.clearHistory();
        web.clearCache(true);
        web.destroy();
        CookieManager.getInstance().removeAllCookies(ignored -> CookieManager.getInstance().flush());
    }

    private void alert(int message) {
        new AlertDialog.Builder(this).setMessage(message).setPositiveButton(android.R.string.ok, null).show();
    }

    @Override public void onBackPressed() {
        if (portal == null) super.onBackPressed();
        else { closePortal(); showHome(); }
    }

    @Override public void onDestroy() {
        closePortal();
        super.onDestroy();
    }
}
