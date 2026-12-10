package kr.ac.postech.bettervpn;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.WindowManager;
import android.webkit.CookieManager;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.LinearLayout;
import android.widget.Toolbar;

import java.io.ByteArrayInputStream;

public final class LoginActivity extends Activity {
    private WebView web;
    private boolean done;
    private boolean resumed;
    private String authenticatedCookie;

    @android.annotation.SuppressLint("SetJavaScriptEnabled") // Official portal requires auto-submit.
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        LinearLayout frame = new LinearLayout(this);
        frame.setOrientation(LinearLayout.VERTICAL);
        frame.setFitsSystemWindows(true);
        setContentView(frame);
        Toolbar toolbar = new Toolbar(this);
        toolbar.setTitle(Portal.HOST);
        frame.addView(toolbar);
        web = new WebView(this);
        frame.addView(web);
        WebSettings settings = web.getSettings();
        settings.setJavaScriptEnabled(true); // F5 submits intermediate forms using JavaScript.
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        CookieManager cookies = CookieManager.getInstance();
        cookies.setAcceptThirdPartyCookies(web, false);
        web.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest req) {
                if (Portal.isOfficial(req.getUrl().toString())) return false;
                if (req.isForMainFrame()) fail();
                return true;
            }

            @Override public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest req) {
                if (Portal.isOfficial(req.getUrl().toString())) return null;
                return new WebResourceResponse("text/plain", "UTF-8", new ByteArrayInputStream(new byte[0]));
            }

            @Override public void onReceivedError(WebView view, WebResourceRequest req, WebResourceError err) {
                if (req.isForMainFrame()) fail();
            }

            @Override public void onReceivedHttpError(WebView view, WebResourceRequest req, WebResourceResponse res) {
                if (req.isForMainFrame()) fail();
            }

            @Override public void onPageFinished(WebView view, String url) {
                if (done || !Portal.isOfficial(url) || !url.equals(view.getUrl())) return;
                String header = cookies.getCookie(Portal.URL);
                if (Portal.loggedIn(url, header)) {
                    done = true;
                    authenticatedCookie = header;
                    connectIfVisible();
                }
            }
        });
        cookies.removeAllCookies(ignored -> {
            if (!done && !isDestroyed() && !isFinishing()) web.loadUrl(Portal.URL);
        });
    }

    private void connectIfVisible() {
        if (!resumed || authenticatedCookie == null) return;
        if (!Session.active()) {
            Session.pendingCookie = authenticatedCookie;
            Session.show(R.string.connecting);
            try {
                startForegroundService(new Intent(this, CampusVpnService.class).setAction(CampusVpnService.START));
            } catch (RuntimeException e) {
                Session.pendingCookie = null;
                Session.show(R.string.tunnel_failed);
            }
        }
        authenticatedCookie = null;
        finish();
    }

    private void fail() {
        if (!done) {
            done = true;
            Session.show(R.string.login_failed);
            finish();
        }
    }

    @Override protected void onResume() {
        super.onResume();
        resumed = true;
        connectIfVisible();
    }

    @Override protected void onPause() {
        resumed = false;
        super.onPause();
    }

    @Override protected void onDestroy() {
        done = true;
        authenticatedCookie = null;
        web.stopLoading();
        ((LinearLayout) web.getParent()).removeView(web);
        web.destroy();
        CookieManager.getInstance().removeAllCookies(null);
        super.onDestroy();
    }
}
