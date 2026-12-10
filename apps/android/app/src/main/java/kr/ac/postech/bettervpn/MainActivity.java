package kr.ac.postech.bettervpn;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.widget.Button;
import android.widget.RadioGroup;
import android.widget.TextView;

public final class MainActivity extends Activity {
    private static final int CONSENT = 1;
    private static final int NOTIFICATIONS = 2;
    private RadioGroup routes;
    private Button action;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        setContentView(R.layout.home);
        routes = findViewById(R.id.routes);
        action = findViewById(R.id.action);
        boolean full = getSharedPreferences("routing", MODE_PRIVATE).getBoolean("full", false);
        routes.check(full ? R.id.full : R.id.campus);
        routes.setOnCheckedChangeListener((group, id) -> {
            getSharedPreferences("routing", MODE_PRIVATE).edit().putBoolean("full", id == R.id.full).apply();
            render();
        });
        action.setOnClickListener(v -> {
            if (Session.active()) {
                startService(new Intent(this, CampusVpnService.class).setAction(CampusVpnService.STOP));
            } else if (android.os.Build.VERSION.SDK_INT >= 33
                    && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                    != android.content.pm.PackageManager.PERMISSION_GRANTED
                    && !getPreferences(MODE_PRIVATE).getBoolean("askedNotifications", false)) {
                getPreferences(MODE_PRIVATE).edit().putBoolean("askedNotifications", true).apply();
                requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS}, NOTIFICATIONS);
            } else {
                requestVpn();
            }
        });
    }

    @Override protected void onStart() {
        super.onStart();
        Session.observer = this::render;
        render();
    }

    @Override protected void onStop() {
        Session.observer = null;
        super.onStop();
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == CONSENT) {
            if (result == RESULT_OK) login();
            else Session.show(R.string.no_permission);
        }
    }

    @Override public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        if (request == NOTIFICATIONS && results.length > 0) requestVpn();
    }

    private void requestVpn() {
        Intent consent = VpnService.prepare(this);
        if (consent == null) login();
        else startActivityForResult(consent, CONSENT);
    }

    private void login() {
        if (!Session.active()) startActivity(new Intent(this, LoginActivity.class));
    }

    private void render() {
        boolean active = Session.active();
        ((TextView) findViewById(R.id.status)).setText(Session.status);
        ((TextView) findViewById(R.id.hint)).setText(routes.getCheckedRadioButtonId() == R.id.full
                ? R.string.full_hint : R.string.campus_hint);
        action.setText(active ? R.string.disconnect : R.string.connect);
        action.setEnabled(Session.status != R.string.stopping);
        for (int i = 0; i < routes.getChildCount(); i++) routes.getChildAt(i).setEnabled(!active);
    }
}
