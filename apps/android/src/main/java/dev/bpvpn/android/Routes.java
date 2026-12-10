package dev.bpvpn.android;

import android.content.SharedPreferences;
import org.json.JSONException;
import org.json.JSONObject;

final class Routes {
    static { System.loadLibrary("pvpn_android"); }
    static native String plan(String request);

    interface Device {
        int install(String prefixes, String resolver, boolean full);
        void failed();
    }
    static native int start(Device host, String config);
    static native void update(String settings);
    static native void network(String link);
    static native void stop();

    static JSONObject settings(SharedPreferences prefs) throws JSONException {
        return new JSONObject()
                .put("mode", prefs.getBoolean("full", false) ? "full" : "split")
                .put("campus", prefs.getBoolean("campus", true))
                .put("campus_domain", prefs.getBoolean("campus_domain", true))
                .put("include", prefs.getString("include", ""))
                .put("exclude", prefs.getString("exclude", ""));
    }
}
