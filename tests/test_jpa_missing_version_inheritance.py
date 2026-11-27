"""JPA-ENTITY-MISSING-VERSION follows inheritance inside the same Java source tree (decision 2026-11-23: @Version for business
entities edited by several people, usually through a versioned base class; catalogs may accept last-write-wins as accepted risk)."""
import os
import tempfile
import unittest

from auditors import auditor_master_vulnerabilities as amv


def _write(root, rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def _ids(path):
    with open(path, encoding="utf-8") as fh:
        return [f["cve_id"] for f in amv.scan_sast_code(path, fh.read())]


class TestMissingVersionInheritance(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.src = os.path.join(self.tmp.name, "repo", "src", "main", "java", "com", "ej")
        amv._JAVA_CLASS_INDEX.clear()
        _write(self.src, "model/EntidadAuditable.java",
               "@MappedSuperclass\npublic abstract class EntidadAuditable {\n"
               "  @Column(name = \"row_version\", insertable = false, updatable = false)\n  @Generated\n  private int rowVersion;\n}\n")
        _write(self.src, "model/EntidadVersionada.java",
               "@MappedSuperclass\npublic abstract class EntidadVersionada extends EntidadAuditable {\n"
               "  @Version\n  @Column(name = \"row_version\")\n  private Integer rowVersion;\n}\n")
        _write(self.src, "model/EntidadTramite.java",
               "@MappedSuperclass\npublic abstract class EntidadTramite extends EntidadVersionada {\n  private String folio;\n}\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_entity_with_versioned_base_is_not_reported(self):
        p = _write(self.src, "model/Expediente.java",
                   "@Entity\npublic class Expediente extends EntidadVersionada {\n  @Column private String nombre;\n}\n")
        self.assertNotIn("JPA-ENTITY-MISSING-VERSION", _ids(p))

    def test_version_two_levels_up_is_followed(self):
        p = _write(self.src, "model/Solicitud.java",
                   "@Entity\npublic class Solicitud extends EntidadTramite {\n  @Column private String estado;\n}\n")
        self.assertNotIn("JPA-ENTITY-MISSING-VERSION", _ids(p))

    def test_catalog_on_read_only_row_version_base_is_still_reported(self):
        p = _write(self.src, "model/CtSede.java",
                   "@Entity\npublic class CtSede extends EntidadAuditable {\n  @Column private String nombre;\n}\n")
        self.assertIn("JPA-ENTITY-MISSING-VERSION", _ids(p))

    def test_unknown_external_base_is_still_reported(self):
        p = _write(self.src, "model/Otra.java",
                   "@Entity\npublic class Otra extends org.lib.BaseEntity {\n  @Column private String nombre;\n}\n")
        self.assertIn("JPA-ENTITY-MISSING-VERSION", _ids(p))


if __name__ == "__main__":
    unittest.main()
