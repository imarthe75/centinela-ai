"""Rules added 2026-10-27 from the shared org skills: org database/audit standard in .sql migrations, dangerous ddl-auto,
insecure OIDC client config and Starter code conventions. Each rule has a case that must fire and one that must not."""
import unittest

from auditors.auditor_standards_rules import scan_standards_rules
from core.coverage_matrix import classify_rule
from core.deduplication_engine import classify_finding_category


def ids(path, content):
    return sorted({f["cve_id"] for f in scan_standards_rules(path, content)})


STANDARD_TABLE = """CREATE TABLE IF NOT EXISTS public.ct_sedes ();
ALTER TABLE public.ct_sedes ADD COLUMN IF NOT EXISTS id uuid NOT NULL DEFAULT uuidv7(), ADD COLUMN IF NOT EXISTS ref uuid,
 ADD COLUMN IF NOT EXISTS row_version integer, ADD COLUMN IF NOT EXISTS fecha_creacion timestamptz, ADD COLUMN IF NOT EXISTS datos jsonb,
 ADD COLUMN IF NOT EXISTS monto numeric(12,2), ADD COLUMN IF NOT EXISTS creado timestamp with time zone DEFAULT CURRENT_TIMESTAMP;
ALTER TABLE public.ct_sedes ADD CONSTRAINT pk_ct_sedes PRIMARY KEY (id);
"""


class TestSqlStandard(unittest.TestCase):
    def test_table_following_the_standard_is_clean(self):
        # also the regression of SQL-TABLE-WITHOUT-PRIMARY-KEY: the key added later with ALTER TABLE counts
        self.assertEqual(ids("/r/db/V1.sql", STANDARD_TABLE), [])

    def test_non_conforming_table_fires_each_rule(self):
        sql = "CREATE TABLE ventas (id bigserial PRIMARY KEY, fecha timestamp, extra json, monto double precision);"
        self.assertEqual(ids("/r/db/V2.sql", sql), ["SQL-FLOAT-FOR-MONEY", "SQL-JSON-NOT-JSONB", "SQL-PK-NOT-UUID",
                                                    "SQL-TABLE-WITHOUT-AUDIT-COLUMNS", "SQL-TIMESTAMP-WITHOUT-TIMEZONE"])

    def test_legacy_audit_convention_is_left_alone(self):
        sql = "CREATE TABLE app.personas (id uuid PRIMARY KEY, fccreacion timestamp DEFAULT localtimestamp, boborrado boolean);"
        self.assertEqual(ids("/r/db/V3.sql", sql), [])

    def test_audit_schema_objects_are_not_asked_for_uuid(self):
        sql = ("CREATE TABLE auditoria.log_auditoria (id bigint NOT NULL, recorddatetime timestamp with time zone);\n"
               "ALTER TABLE ONLY auditoria.log_auditoria ADD CONSTRAINT log_auditoria_pk PRIMARY KEY (id, recorddatetime);")
        self.assertEqual(ids("/r/db/auditoria.sql", sql), [])

    def test_other_engine_tables_are_skipped(self):
        sql = "CREATE TABLE analytics.eventos (id UInt64, ts DateTime) ENGINE = MergeTree ORDER BY id;"
        self.assertEqual(ids("/r/sql/clickhouse.sql", sql), [])

    def test_aggregated_per_file(self):
        sql = "\n".join(f"CREATE TABLE t{i} (id serial PRIMARY KEY, row_version int);" for i in range(15))
        found = [f for f in scan_standards_rules("/r/db/V4.sql", sql) if f["cve_id"] == "SQL-PK-NOT-UUID"]
        self.assertEqual(len(found), 1)
        self.assertIn("15 tabla(s)", found[0]["description"])


class TestSpringConfig(unittest.TestCase):
    def test_ddl_auto_update_in_base_profile(self):
        f = scan_standards_rules("/r/src/main/resources/application.properties", "spring.jpa.hibernate.ddl-auto=update\n")
        self.assertEqual([(x["cve_id"], x["severity"]) for x in f], [("SPRING-JPA-DDL-AUTO-SCHEMA-CHANGE", "MEDIUM")])

    def test_create_drop_is_high_and_dev_profile_low(self):
        hi = scan_standards_rules("/r/application-qa.yml", "spring:\n  jpa:\n    hibernate:\n      ddl-auto: create-drop\n")
        lo = scan_standards_rules("/r/application-dev.yml", "    ddl-auto: create-drop\n")
        self.assertEqual(hi[0]["severity"], "HIGH")
        self.assertEqual(lo[0]["severity"], "LOW")

    def test_none_and_validate_are_fine(self):
        self.assertEqual(ids("/r/application.properties", "spring.jpa.hibernate.ddl-auto=none\n"), [])
        self.assertEqual(ids("/r/application.yml", "ddl-auto: validate\n"), [])


class TestJavaConventions(unittest.TestCase):
    def test_controller_conventions_fire(self):
        java = ("@RestController\npublic class A { @Autowired\n  private FooService foo;\n  @Autowired private BarRepository bar;\n"
                "  @Transactional\n  @PostMapping public void x(){}\n  List<Object[]> q();\n}")
        self.assertEqual(ids("/r/src/main/java/A.java", java),
                         ["API-ENDPOINT-UNDOCUMENTED", "FIELD-INJECTION-AUTOWIRED", "JPA-OBJECT-ARRAY-RESULT", "TRANSACTIONAL-ON-CONTROLLER"])

    def test_constructor_injection_is_fine(self):
        java = ("@RestController @RequiredArgsConstructor\npublic class B { private final FooService foo;\n"
                "  @Autowired\n  public B(FooService f){ this.foo=f; } }")
        self.assertEqual(ids("/r/src/main/java/B.java", java), [])

    def test_tests_are_skipped(self):
        self.assertEqual(ids("/r/src/test/java/ATest.java", "@Autowired\nprivate Foo foo;\n"), [])


class TestApiDocumentation(unittest.TestCase):
    def test_undocumented_endpoint_fires_with_count(self):
        java = ('@RestController\n@RequestMapping("/sedes")\npublic class SedeController {\n'
                '  @Operation(summary = "Listar")\n  @GetMapping\n  public List<X> listar(){return null;}\n'
                '  @PostMapping\n  public X crear(@Valid @RequestBody X x){return null;}\n}')
        f = [x for x in scan_standards_rules("/r/src/main/java/SedeController.java", java) if x["cve_id"] == "API-ENDPOINT-UNDOCUMENTED"]
        self.assertEqual(len(f), 1)
        self.assertIn("1 de 2", f[0]["description"])

    def test_fully_documented_controller_is_fine(self):
        java = ('@RestController\n@RequestMapping("/sedes")\npublic class SedeController {\n'
                '  @Operation(summary = "Listar")\n  @ApiResponses({@ApiResponse(responseCode = "200")})\n  @GetMapping\n  public List<X> listar(){return null;}\n}')
        self.assertNotIn("API-ENDPOINT-UNDOCUMENTED", ids("/r/src/main/java/SedeController.java", java))


class TestFrontendRules(unittest.TestCase):
    def test_insecure_oidc_in_production_environment(self):
        self.assertEqual(ids("/r/src/environments/environment.prod.ts",
                             "export const environment={production:true, oidc:{requireHttps: false}};"), ["FRONTEND-OIDC-INSECURE-CONFIG"])

    def test_local_dev_environment_and_guarded_code_are_fine(self):
        self.assertEqual(ids("/r/src/environments/environment.local.ts", "export const e={oidc:{requireHttps: false}};"), [])
        self.assertEqual(ids("/r/src/environments/environment.ts", "export const e={production: false, oidc:{requireHttps: false}};"), [])
        guarded = "if (environment.useLocalMockAuth) {\n  oauthService.configure({ requireHttps: false });\n  return; }"
        self.assertEqual(ids("/r/src/app/core/auth/oidc.initializer.ts", guarded), [])

    def test_hardcoded_url_in_service(self):
        self.assertEqual(ids("/r/src/app/x/tramite.service.ts", "return this.http.get('https://api.ejemplo.gob.mx/v1/t');"),
                         ["FRONTEND-HARDCODED-API-URL"])
        self.assertEqual(ids("/r/src/app/x/tramite.service.ts", "return this.api.get(API_ENDPOINTS.TRAMITES.BASE);"), [])


class TestSoftDeleteRestore(unittest.TestCase):
    """Starter "Módulo X" standard (2026-11-23): soft delete that stays consistent and can be restored."""
    SQL = ("CREATE TABLE IF NOT EXISTS public.ct_sedes ();\n"
           "ALTER TABLE public.ct_sedes ADD COLUMN IF NOT EXISTS id uuid NOT NULL DEFAULT uuidv7();\n"
           "ALTER TABLE public.ct_sedes ADD COLUMN IF NOT EXISTS activo boolean NOT NULL DEFAULT true;\n"
           "ALTER TABLE public.ct_sedes ADD COLUMN IF NOT EXISTS borrado boolean NOT NULL DEFAULT false;\n"
           "ALTER TABLE public.ct_sedes ADD CONSTRAINT pk_ct_sedes PRIMARY KEY (id);\n")

    def test_soft_delete_without_check(self):
        self.assertIn("SQL-SOFT-DELETE-NO-CHECK", ids("/r/m.sql", self.SQL))
        ok = self.SQL + "ALTER TABLE public.ct_sedes ADD CONSTRAINT chk_activo_borrado CHECK (NOT (activo = true AND borrado = true));\n"
        self.assertNotIn("SQL-SOFT-DELETE-NO-CHECK", ids("/r/m.sql", ok))
        self.assertNotIn("SQL-SOFT-DELETE-NO-CHECK", ids("/r/m.sql", "CREATE TABLE t (id uuid PRIMARY KEY, activo boolean);"))

    def test_sqlrestriction_on_borrado(self):
        self.assertEqual(ids("/r/src/main/java/Sede.java", '@Entity\n@SQLRestriction("borrado = false")\npublic class Sede {}'),
                         ["JPA-SQLRESTRICTION-SOFT-DELETE"])
        self.assertEqual(ids("/r/src/main/java/Sede.java", '@Entity\n@Where(clause = "borrado = false")\npublic class Sede {}'),
                         ["JPA-SQLRESTRICTION-SOFT-DELETE"])
        self.assertEqual(ids("/r/src/main/java/Sede.java", '@Entity\n@SQLRestriction("tipo = 1")\npublic class Sede {}'), [])
        self.assertEqual(ids("/r/src/main/java/Sede.java", '@Entity\npublic class Sede {}'), [])

class TestRegistration(unittest.TestCase):
    NEW = ["SQL-PK-NOT-UUID", "SQL-TIMESTAMP-WITHOUT-TIMEZONE", "SQL-JSON-NOT-JSONB", "SQL-FLOAT-FOR-MONEY", "SQL-TABLE-WITHOUT-AUDIT-COLUMNS",
           "TRANSACTIONAL-ON-CONTROLLER", "FIELD-INJECTION-AUTOWIRED", "JPA-OBJECT-ARRAY-RESULT", "FRONTEND-HARDCODED-API-URL",
           "SPRING-JPA-DDL-AUTO-SCHEMA-CHANGE", "FRONTEND-OIDC-INSECURE-CONFIG"]
    INFO_EXTRA = ["API-ENDPOINT-UNDOCUMENTED", "SQL-SOFT-DELETE-NO-CHECK", "JPA-SQLRESTRICTION-SOFT-DELETE"]

    def test_every_new_rule_is_classified_in_the_coverage_matrix(self):
        self.assertEqual([r for r in self.NEW + self.INFO_EXTRA if classify_rule(r) is None], [])

    def test_categories(self):
        for r in self.NEW[:9] + self.INFO_EXTRA:
            self.assertEqual(classify_finding_category(r, "sast-native"), "INFORMATIONAL", r)
        for r in self.NEW[9:]:
            self.assertEqual(classify_finding_category(r, "sast-native"), "VULNERABILITY", r)


if __name__ == "__main__":
    unittest.main()


class PersonalDataRulesTest(unittest.TestCase):
    """Datos personales en esquemas (ADR-0026, core/personal_data.py): por nombre de columna, nunca valores."""
    SQL = ("CREATE TABLE solicitante (id uuid PRIMARY KEY, curp varchar(18), nombre text, correo varchar(100), numero_tarjeta varchar(19),\n"
           " tarjeta_token text, diagnostico text);\n"
           "COMMENT ON COLUMN solicitante.curp IS 'Dato personal: CURP del solicitante';\n"
           "CREATE TABLE ct_rol (id uuid primary key, nombre text, nombre_archivo text);\n")

    def _found(self, sql=None, path="db/V1.sql"):
        return {f["cve_id"]: f for f in scan_standards_rules(path, sql or self.SQL) if f["cve_id"].startswith("PII")}

    def test_unclassified_columns_are_listed_and_the_declared_one_is_not(self):
        d = self._found()["PII-COLUMN-UNCLASSIFIED"]["description"]
        for col in ("solicitante.nombre", "solicitante.correo", "solicitante.numero_tarjeta", "solicitante.diagnostico (health, sensible)"):
            self.assertIn(col, d)
        self.assertNotIn("solicitante.curp", d, "su COMMENT ya lo clasifica")
        self.assertNotIn("ct_rol", d, "un catálogo de roles no es una tabla de personas")

    def test_card_number_in_text_is_flagged_but_a_token_column_is_not(self):
        f = self._found()["PII-CARD-NUMBER-PLAINTEXT"]
        self.assertEqual(f["severity"], "MEDIUM")
        self.assertIn("numero_tarjeta", f["description"])
        self.assertNotIn("tarjeta_token", f["description"])

    def test_binary_column_is_not_flagged_as_plaintext(self):
        self.assertNotIn("PII-CARD-NUMBER-PLAINTEXT", self._found("CREATE TABLE pago (id uuid PRIMARY KEY, numero_tarjeta bytea);"))

    def test_non_sql_files_and_clean_schemas_produce_nothing(self):
        self.assertEqual(self._found(path="src/App.java"), {})
        self.assertEqual(self._found("CREATE TABLE ct_estado (id uuid PRIMARY KEY, clave text, descripcion text);"), {})


class PersonalDataClassifierTest(unittest.TestCase):
    def test_classification_rules(self):
        from core.personal_data import classify_column, PII, NOT_PII, REVIEW
        cases = [("solicitante", "CURP", PII, "government_id"), ("x", "correo_contacto", PII, "email_address"), ("x", "TelefonoCelular", PII, "phone_number"),
                 ("persona", "fecha_nacimiento", PII, "date_of_birth"), ("beneficiario", "clabe_interbancaria", PII, "banking"),
                 ("paciente", "diagnostico", PII, "health"), ("cliente", "nombre", PII, "person_name"), ("empleado", "salario", PII, "financial"),
                 ("ct_rol", "nombre", REVIEW, None), ("documento", "nombre_archivo", NOT_PII, None), ("x", "email_enviado", REVIEW, None),
                 ("x", "telefono_soporte", NOT_PII, None), ("x", "id", REVIEW, None),
                 ("incidents", "fingerprint", REVIEW, None), ("x", "fingerprint_hash", REVIEW, None), ("x", "huella_dactilar", PII, "biometric")]
        for table, col, status, cat in cases:
            d = classify_column(table, col)
            self.assertEqual((d.status, d.category), (status, cat), f"{table}.{col}")

    def test_sensitive_categories_are_marked(self):
        from core.personal_data import classify_column
        self.assertTrue(classify_column("x", "religion").sensitive)
        self.assertFalse(classify_column("x", "curp").sensitive)

    def test_the_catalog_inventory_reads_metadata_only(self):
        from core import db_manager
        from core.personal_data import inventory_from_catalog
        with db_manager.get_db_cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS public.zz_solicitante_inv")
            cur.execute("CREATE TABLE public.zz_solicitante_inv (id uuid, curp text, estatus text)")
            cur.execute("COMMENT ON COLUMN public.zz_solicitante_inv.curp IS 'Dato personal: CURP'")
        try:
            with db_manager.get_db_cursor() as cur:
                inv = [r for r in inventory_from_catalog(cur) if r["table"] == "zz_solicitante_inv"]
        finally:
            with db_manager.get_db_cursor() as cur:
                cur.execute("DROP TABLE IF EXISTS public.zz_solicitante_inv")
        self.assertEqual([(r["column"], r["category"], r["declared"]) for r in inv], [("curp", "government_id", True)])
