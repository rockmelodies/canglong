package facts

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestScanAndroidManifestAndWebView(t *testing.T) {
	dir := t.TempDir()
	manifest := `<manifest>
  <application android:allowBackup="true" android:debuggable="true" android:usesCleartextTraffic="true">
    <activity android:name=".ExportActivity" android:exported="true" />
  </application>
</manifest>`
	java := `package demo;
class Bridge {
  void setup(android.webkit.WebView view) {
    view.getSettings().setJavaScriptEnabled(true);
    view.addJavascriptInterface(this, "app");
    getSharedPreferences("s", MODE_WORLD_READABLE);
  }
}`
	if err := os.MkdirAll(filepath.Join(dir, "app", "src", "main"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app", "src", "main", "AndroidManifest.xml"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app", "src", "main", "Bridge.java"), []byte(java), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := ScanMobile(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"CL070", "CL071", "CL072", "CL073", "CL074"} {
		if !hasNativeRule(rep, rule) {
			t.Fatalf("缺少规则 %s: %+v", rule, rep.Hits)
		}
	}
}

func TestScanIOSPlistAndKeychain(t *testing.T) {
	dir := t.TempDir()
	plist := `<?xml version="1.0"?>
<plist>
<dict>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsArbitraryLoads</key>
    <true/>
  </dict>
</dict>
</plist>`
	ent := `<?xml version="1.0"?>
<plist>
<dict>
  <key>get-task-allow</key>
  <true/>
</dict>
</plist>`
	swift := `import Security
func save() {
  let q: [String: Any] = [kSecAttrAccessible as String: kSecAttrAccessibleAlways]
  UserDefaults.standard.set("secret-token", forKey: "token")
}`
	if err := os.WriteFile(filepath.Join(dir, "Info.plist"), []byte(plist), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.entitlements"), []byte(ent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Store.swift"), []byte(swift), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := ScanMobile(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"CL080", "CL081", "CL082", "CL084"} {
		if !hasNativeRule(rep, rule) {
			t.Fatalf("缺少规则 %s: %+v", rule, rep.Hits)
		}
	}
}
