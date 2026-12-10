#!/usr/bin/env python3
"""Dry run of the Authentik configuration audit: reads the Authentik API (read-only) and PRINTS what idp-config would report, without
writing to the database. Use it to check the service-account token before enabling the audit in the scan cycle.

    docker exec -e AUTHENTIK_API_TOKEN=<token> centinela-ai python scripts/audit_authentik.py [--url https://auth...] [--json]

Exit code: 0 = read everything, 1 = some list could not be read (it is NOT EVALUADO), 2 = no token or URL.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from auditors import auditor_idp_config as idp  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", default=None, help="API base URL (default AUTHENTIK_API_URL or AUTHENTIK_URL)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    token, base = os.getenv("AUTHENTIK_API_TOKEN", "").strip(), a.url or idp.authentik_target()
    if not token or not base:
        print("Falta AUTHENTIK_API_TOKEN o la URL de la API (AUTHENTIK_API_URL / AUTHENTIK_URL / --url).", file=sys.stderr)
        return 2
    data, bindings, bindings_ok = idp.read_config(base, token)
    findings = idp.evaluate(data, bindings, idp.load_policy())
    mark = idp.marker(data, bindings_ok)
    complete = all(v is not None for v in data.values()) and bindings_ok
    if a.json:
        print(json.dumps({"marker": mark, "findings": findings, "complete": complete}, ensure_ascii=False, indent=2))
    else:
        print(mark["description"])
        for f in findings:
            print(f"[{f['severity']:<6}] {f['cve_id']:<32} {f['url_path']}\n         {f['description']}")
        print(f"\n{len(findings)} hallazgo(s); lectura {'completa' if complete else 'INCOMPLETA (parte NO EVALUADA)'}.")
    return 0 if complete else 1


if __name__ == "__main__":
    sys.exit(main())
