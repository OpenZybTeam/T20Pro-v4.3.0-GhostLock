package org.json;

/** 编译期 stub：仅声明 Frp.java 用到的方法，运行时由系统真类接管。 */
public class JSONObject {
    public JSONObject() {}
    public JSONObject(String src) throws JSONException {}
    public String optString(String key, String fallback) { return fallback; }
    public int optInt(String key, int fallback) { return fallback; }
    public Object opt(String key) { return null; }
    public boolean optBoolean(String key, boolean fallback) { return fallback; }
    public JSONObject optJSONObject(String key) { return null; }
    public JSONArray optJSONArray(String key) { return null; }
    public JSONObject getJSONObject(String key) throws JSONException { return null; }
    public JSONArray getJSONArray(String key) throws JSONException { return null; }
}
