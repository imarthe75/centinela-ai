"""Pruebas de reglas móviles OWASP MASVS v2.1 multi-stack en Centinela, MR review, SCA móvil y starter móvil."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from auditors import auditor_sca_dependencies as sca, mr_review
from auditors.auditor_arch_rules import scan_arch_rules

ROS_ROOT = Path(__file__).resolve().parents[1] / "libs" / "resident-agent-os"
if str(ROS_ROOT) not in sys.path:
    sys.path.insert(0, str(ROS_ROOT))

from verifiers.checks import CUMPLE, mobile_security  # noqa: E402


class MobileRulesTest(unittest.TestCase):
    def test_detects_all_mobile_masvs_rules_across_stacks(self):
        # React Native / Expo
        ts_bad = (
            "await AsyncStorage.setItem('refresh_token', tok);\n"
            "const s = process.env.EXPO_PUBLIC_PAYMENT_SECRET;\n"
        )
        self.assertEqual(
            {f["cve_id"] for f in scan_arch_rules("src/services/auth.ts", ts_bad)},
            {"MOBILE-INSECURE-TOKEN-STORAGE", "MOBILE-PUBLIC-ENV-SECRET"},
        )

        # Flutter / Dart
        dart_bad = (
            "const secret = String.fromEnvironment('CLIENT_SECRET');\n"
            "await prefs.setString('access_token', token);\n"
            "httpClient.badCertificateCallback = (cert, host, port) => true;\n"
            "webCtrl.allowUniversalAccessFromFileURLs = true;\n"
        )
        self.assertEqual(
            {f["cve_id"] for f in scan_arch_rules("lib/core/auth.dart", dart_bad)},
            {
                "MOBILE-INSECURE-TOKEN-STORAGE",
                "MOBILE-PUBLIC-ENV-SECRET",
                "MOBILE-TLS-CERT-BYPASS",
                "MOBILE-WEBVIEW-JS-INJECTION",
            },
        )

        # Android Kotlin + Gradle + AndroidManifest + network_security_config
        kt_bad = (
            'prefs.edit().putString("jwt", token).apply()\n'
            "val v = ALLOW_ALL_HOSTNAME_VERIFIER\n"
            "webView.settings.setAllowUniversalAccessFromFileURLs(true)\n"
        )
        self.assertEqual(
            {f["cve_id"] for f in scan_arch_rules("app/src/main/java/Auth.kt", kt_bad)},
            {"MOBILE-INSECURE-TOKEN-STORAGE", "MOBILE-TLS-CERT-BYPASS", "MOBILE-WEBVIEW-JS-INJECTION"},
        )
        gradle_bad = 'buildConfigField("String", "API_SECRET", "\\"hard\\"")'
        self.assertEqual(
            {f["cve_id"] for f in scan_arch_rules("app/build.gradle.kts", gradle_bad)},
            {"MOBILE-PUBLIC-ENV-SECRET"},
        )

        manifest_bad = '<application android:allowBackup="true" android:usesCleartextTraffic="true" android:debuggable="true" />'
        self.assertEqual(
            {f["cve_id"] for f in scan_arch_rules("android/app/src/main/AndroidManifest.xml", manifest_bad)},
            {"MOBILE-CLEARTEXT-TRAFFIC", "MOBILE-ANDROID-BACKUP-ENABLED", "MOBILE-ANDROID-DEBUGGABLE"},
        )
        nsc_bad = '<network-security-config><base-config cleartextTrafficPermitted="true" /></network-security-config>'
        self.assertEqual(
            {f["cve_id"] for f in scan_arch_rules("android/app/src/main/res/xml/network_security_config.xml", nsc_bad)},
            {"MOBILE-CLEARTEXT-TRAFFIC"},
        )

        # iOS Swift + Info.plist
        swift_bad = (
            '@AppStorage("access_token") var tok: String = ""\n'
            "let trust = DisabledTrustEvaluator()\n"
        )
        self.assertEqual(
            {f["cve_id"] for f in scan_arch_rules("Sources/Auth.swift", swift_bad)},
            {"MOBILE-INSECURE-TOKEN-STORAGE", "MOBILE-TLS-CERT-BYPASS"},
        )
        plist_bad = "<dict><key>NSAllowsArbitraryLoads</key><true/></dict>"
        self.assertEqual(
            {f["cve_id"] for f in scan_arch_rules("ios/App/Info.plist", plist_bad)},
            {"MOBILE-CLEARTEXT-TRAFFIC"},
        )

        # Capacitor & .NET MAUI
        cap_bad = "await Preferences.set({ key: 'id_token', value: tok });"
        self.assertEqual(
            {f["cve_id"] for f in scan_arch_rules("src/capAuth.ts", cap_bad)},
            {"MOBILE-INSECURE-TOKEN-STORAGE"},
        )
        maui_bad = (
            'Preferences.Default.Set("api_key", k);\n'
            "handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;\n"
        )
        self.assertEqual(
            {f["cve_id"] for f in scan_arch_rules("Services/HttpClient.cs", maui_bad)},
            {"MOBILE-INSECURE-TOKEN-STORAGE", "MOBILE-TLS-CERT-BYPASS"},
        )

    def test_ignores_clean_mobile_code_and_safe_public_urls(self):
        ts_clean = (
            "import * as SecureStore from 'expo-secure-store';\n"
            "const api = process.env.EXPO_PUBLIC_VALIDADOR_QR_API_URL;\n"
            "const clientId = process.env.EXPO_PUBLIC_OIDC_CLIENT_ID;\n"
            "await SecureStore.setItemAsync('oidc_access_token', token);\n"
        )
        self.assertEqual(scan_arch_rules("src/services/secureAuth.ts", ts_clean), [])

        dart_clean = (
            "const baseUrl = String.fromEnvironment('API_BASE_URL');\n"
            "await secureStorage.write(key: 'access_token', value: token);\n"
        )
        self.assertEqual(scan_arch_rules("lib/core/auth.dart", dart_clean), [])

        nsc_clean = (
            '<network-security-config><base-config cleartextTrafficPermitted="false" />'
            '<debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>'
            "</network-security-config>"
        )
        self.assertEqual(scan_arch_rules("app/src/main/res/xml/network_security_config.xml", nsc_clean), [])

        starter_dir = Path(__file__).resolve().parents[1] / "data" / "mobile-validador-agendador"
        if starter_dir.is_dir():
            res = mobile_security(starter_dir)
            self.assertEqual(res.status, CUMPLE, f"detalle inesperado: {res.detail}")

    def test_mr_review_dispatches_mobile_files_and_manifests(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lib").mkdir()
            (root / "lib" / "bad.dart").write_text("await prefs.setString('jwt', t);\n", encoding="utf-8")
            (root / "Auth.swift").write_text("let e = DisabledTrustEvaluator()\n", encoding="utf-8")
            (root / "AndroidManifest.xml").write_text('<application android:debuggable="true" />', encoding="utf-8")
            (root / "Info.plist").write_text("<dict><key>NSAllowsArbitraryLoads</key><true/></dict>", encoding="utf-8")
            findings = mr_review.scan_changed_files(
                str(root),
                ["lib/bad.dart", "Auth.swift", "AndroidManifest.xml", "Info.plist"],
            )
            ids = {f["cve_id"] for f in findings}
            self.assertTrue(
                {
                    "MOBILE-INSECURE-TOKEN-STORAGE",
                    "MOBILE-TLS-CERT-BYPASS",
                    "MOBILE-ANDROID-DEBUGGABLE",
                    "MOBILE-CLEARTEXT-TRAFFIC",
                }.issubset(ids),
                f"faltaron reglas en dispatch: {ids}",
            )

    def test_mobile_sca_parsers_pass_expected_ecosystems_to_osv(self):
        captured = []

        def fake_osv(deps, ecosystem):
            captured.append((ecosystem, list(deps)))
            return {}

        with patch.object(sca, "query_osv_batch", side_effect=fake_osv):
            pubspec_lock = (
                "# Generated by pub\n"
                "packages:\n"
                "  dio:\n"
                '    dependency: "direct main"\n'
                "    description:\n"
                "      name: dio\n"
                "    source: hosted\n"
                '    version: "5.4.0"\n'
                "sdks:\n"
                '  dart: ">=3.3.0 <4.0.0"\n'
            )
            sca.audit_pubspec_lock("pubspec.lock", pubspec_lock)

            gradle_kts = (
                "dependencies {\n"
                '    implementation("com.squareup.okhttp3:okhttp:4.12.0")\n'
                '    implementation("com.example:dynamic:$versionVar")\n'
                "}\n"
            )
            sca.audit_gradle_dependencies("app/build.gradle.kts", gradle_kts)

            podfile_lock = (
                "PODS:\n"
                "  - Alamofire (5.8.1)\n"
                "  - Firebase/Auth (10.22.0):\n"
                "    - FirebaseCore (~> 10.22.0)\n"
                "DEPENDENCIES:\n"
                "  - Alamofire\n"
            )
            sca.audit_podfile_lock("ios/Podfile.lock", podfile_lock)

        self.assertEqual(
            captured,
            [
                ("Pub", [("dio", "5.4.0")]),
                ("Maven", [("com.squareup.okhttp3:okhttp", "4.12.0")]),
                ("CocoaPods", [("Alamofire", "5.8.1"), ("Firebase", "10.22.0")]),
            ],
        )


if __name__ == "__main__":
    unittest.main()