"""Pruebas de reglas móviles OWASP MASVS v2.1 en Centinela y cumplimiento del starter móvil."""
from pathlib import Path
import sys
import unittest

from auditors.auditor_arch_rules import scan_arch_rules

ROS_ROOT = Path(__file__).resolve().parents[1] / "libs" / "resident-agent-os"
if str(ROS_ROOT) not in sys.path:
    sys.path.insert(0, str(ROS_ROOT))

from verifiers.checks import CUMPLE, mobile_security  # noqa: E402


class MobileRulesTest(unittest.TestCase):
    def test_detects_all_mobile_masvs_rules(self):
        ts_bad = (
            "await AsyncStorage.setItem('refresh_token', tok);\n"
            "const s = process.env.EXPO_PUBLIC_PAYMENT_SECRET;\n"
        )
        codes_ts = {f["cve_id"] for f in scan_arch_rules("src/services/auth.ts", ts_bad)}
        self.assertEqual(codes_ts, {"MOBILE-INSECURE-TOKEN-STORAGE", "MOBILE-PUBLIC-ENV-SECRET"})

        manifest_bad = '<application android:allowBackup="true" android:usesCleartextTraffic="true" />'
        codes_android = {f["cve_id"] for f in scan_arch_rules("android/app/src/main/AndroidManifest.xml", manifest_bad)}
        self.assertEqual(codes_android, {"MOBILE-CLEARTEXT-TRAFFIC", "MOBILE-ANDROID-BACKUP-ENABLED"})

        plist_bad = "<dict><key>NSAllowsArbitraryLoads</key><true/></dict>"
        codes_ios = {f["cve_id"] for f in scan_arch_rules("ios/App/Info.plist", plist_bad)}
        self.assertEqual(codes_ios, {"MOBILE-CLEARTEXT-TRAFFIC"})

    def test_ignores_clean_mobile_code_and_safe_public_urls(self):
        ts_clean = (
            "import * as SecureStore from 'expo-secure-store';\n"
            "const api = process.env.EXPO_PUBLIC_VALIDADOR_QR_API_URL;\n"
            "const clientId = process.env.EXPO_PUBLIC_OIDC_CLIENT_ID;\n"
            "await SecureStore.setItemAsync('oidc_access_token', token);\n"
        )
        self.assertEqual(scan_arch_rules("src/services/secureAuth.ts", ts_clean), [])

        starter_dir = Path(__file__).resolve().parents[1] / "data" / "mobile-validador-agendador"
        if starter_dir.is_dir():
            res = mobile_security(starter_dir)
            self.assertEqual(res.status, CUMPLE, f"detalle inesperado: {res.detail}")


if __name__ == "__main__":
    unittest.main()
