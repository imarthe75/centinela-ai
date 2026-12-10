"""Pruebas estáticas de SQL ON CONFLICT y BFLA (objeto sin función) en Spring Boot y FastAPI (ADR-0028 Fase 3)."""
import tempfile
from pathlib import Path
import unittest

from auditors import auditor_arch_rules, auditor_authz, auditor_master_vulnerabilities


class SqlOnConflictAndBflaTest(unittest.TestCase):
    def test_sql_on_conflict_partitioned_and_missing_unique(self):
        bad_partitioned = """
        CREATE TABLE public.asistencia (
            id uuid NOT NULL,
            alumno_id uuid NOT NULL,
            fecha date NOT NULL,
            PRIMARY KEY (id, fecha)
        ) PARTITION BY RANGE (fecha);

        INSERT INTO public.asistencia (id, alumno_id, fecha)
        VALUES ($1, $2, $3)
        ON CONFLICT (alumno_id) DO NOTHING;
        """
        f_bad_part = auditor_arch_rules.scan_arch_rules("db/migrations/002_asistencia.sql", bad_partitioned)
        self.assertEqual([x["cve_id"] for x in f_bad_part], ["SQL-ON-CONFLICT-NO-UNIQUE"])

        bad_no_uniq = """
        CREATE TABLE public.catalogo (
            id uuid PRIMARY KEY,
            clave text NOT NULL
        );
        INSERT INTO public.catalogo (id, clave) VALUES ($1, $2) ON CONFLICT (clave) DO UPDATE SET clave = EXCLUDED.clave;
        """
        f_bad_no_uniq = auditor_arch_rules.scan_arch_rules("db/migrations/003_catalogo.sql", bad_no_uniq)
        self.assertEqual([x["cve_id"] for x in f_bad_no_uniq], ["SQL-ON-CONFLICT-NO-UNIQUE"])

        good_sql = """
        CREATE TABLE public.asistencia (
            id uuid NOT NULL,
            alumno_id uuid NOT NULL,
            fecha date NOT NULL,
            PRIMARY KEY (id, fecha)
        ) PARTITION BY RANGE (fecha);
        CREATE UNIQUE INDEX uq_asistencia_alumno_fecha ON public.asistencia (alumno_id, fecha);
        INSERT INTO public.asistencia (id, alumno_id, fecha)
        VALUES ($1, $2, $3)
        ON CONFLICT (alumno_id, fecha) DO NOTHING;
        """
        self.assertEqual(auditor_arch_rules.scan_arch_rules("db/migrations/004_ok.sql", good_sql), [])

    def test_spring_and_fastapi_bfla_object_without_function(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "SecurityConfig.java").write_text(
                """
                @Configuration
                public class SecurityConfig {
                    @Bean SecurityFilterChain filter(HttpSecurity http) throws Exception {
                        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build();
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "CalificacionController.java").write_text(
                """
                @RestController
                @RequestMapping("/api/calificaciones")
                public class CalificacionController {
                    @PatchMapping("/{id}")
                    public ResponseEntity<?> actualizar(@PathVariable Long id) {
                        return ResponseEntity.ok().build();
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "routes.py").write_text(
                """
                @router.patch("/items/{item_id}")
                def update_item(item_id: str, user=Depends(get_current_user)):
                    return {"id": item_id}
                """,
                encoding="utf-8",
            )
            (root / "safe_routes.py").write_text(
                """
                @router.delete("/items/{item_id}")
                def delete_item(item_id: str, user=Depends(get_current_user), _=Depends(require_role("admin"))):
                    return {"deleted": item_id}
                """,
                encoding="utf-8",
            )

            findings = auditor_authz.run_authz_audit(str(root), asset_id=None)
            bfla = [f for f in findings if f["cve_id"] == "AUTHZ-OBJECT-WITHOUT-FUNCTION"]
            files = {Path(f["file"]).name for f in bfla}
            self.assertEqual(files, {"CalificacionController.java", "routes.py"})

    def test_springboot_csrf_only_fires_on_java_or_kt(self):
        snippet = 'http.csrf().disable()'
        py_hits = [
            f for f in auditor_master_vulnerabilities.scan_sast_code("auditors/auditor_authz.py", f'desc = "{snippet}"')
            if f["cve_id"] == "SPRINGBOOT-CSRF-DISABLED"
        ]
        self.assertEqual(py_hits, [])
        java_hits = [
            f for f in auditor_master_vulnerabilities.scan_sast_code("SecurityConfig.java", snippet)
            if f["cve_id"] == "SPRINGBOOT-CSRF-DISABLED"
        ]
        self.assertEqual(len(java_hits), 1)


if __name__ == "__main__":
    unittest.main()
