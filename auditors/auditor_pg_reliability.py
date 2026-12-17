"""
Auditor pasivo de confiabilidad PostgreSQL (Senior DBRE / pg_monitor, solo lectura).

Inspecciona salud operativa e internals de PostgreSQL sin ejecutar DDL/DML ni cancelar consultas:
  - Edad de XID (`age(datfrozenxid)`) contra XID wraparound (`PG-REL-XID-WRAPAROUND`);
  - Slots de replicación inactivos reteniendo WAL (`PG-REL-INACTIVE-REPL-SLOT`);
  - Autovacuum desactivado o tablas con acumulación alta de tuplas muertas (`PG-REL-AUTOVACUUM-OFF`, `PG-REL-HIGH-DEAD-TUPLES`);
  - Guardarraíles de sesión (`statement_timeout`, `idle_in_transaction_session_timeout`);
  - Archivado WAL / PITR (`archive_mode`, fallos recientes en `pg_stat_archiver`);
  - Saturación de conexiones respecto a `max_connections` (`PG-REL-HIGH-CONN-USAGE`).
"""
import logging
from typing import Any, Dict, List, Optional

import psycopg2

from core import db_manager, deduplication_engine

logger = logging.getLogger("centinela.pg_reliability")

DEFAULT_THRESHOLDS: Dict[str, Any] = {
    "xid_warn_age": 500_000_000,
    "xid_critical_age": 1_500_000_000,
    "slot_wal_warn_bytes": 1_073_741_824,      # 1 GiB
    "dead_tuples_warn": 100_000,
    "dead_ratio_warn": 0.20,
    "conn_usage_warn": 0.80,
}


def collect_pg_metrics(conn) -> Dict[str, Any]:
    """Ejecuta únicamente consultas de catálogo/estadísticas en solo lectura sobre PostgreSQL."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT datname, age(datfrozenxid) AS xid_age
            FROM pg_database
            WHERE datallowconn
            ORDER BY xid_age DESC
            """
        )
        databases = [{"datname": r[0], "xid_age": int(r[1] or 0)} for r in cur.fetchall()]

        cur.execute(
            """
            SELECT schemaname || '.' || relname AS table_name,
                   COALESCE(n_live_tup, 0) AS n_live_tup,
                   COALESCE(n_dead_tup, 0) AS n_dead_tup
            FROM pg_stat_user_tables
            ORDER BY n_dead_tup DESC
            LIMIT 50
            """
        )
        tables = [
            {"table": r[0], "n_live_tup": int(r[1]), "n_dead_tup": int(r[2])}
            for r in cur.fetchall()
        ]

        cur.execute(
            """
            SELECT slot_name,
                   slot_type,
                   active,
                   CASE
                       WHEN pg_is_in_recovery() THEN pg_wal_lsn_diff(pg_last_wal_replay_lsn(), restart_lsn)
                       ELSE pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)
                   END AS retained_bytes
            FROM pg_replication_slots
            """
        )
        slots = [
            {
                "slot_name": r[0],
                "slot_type": r[1],
                "active": bool(r[2]),
                "retained_bytes": int(r[3] or 0),
            }
            for r in cur.fetchall()
        ]

        cur.execute(
            """
            SELECT name, setting
            FROM pg_settings
            WHERE name IN (
                'autovacuum',
                'statement_timeout',
                'idle_in_transaction_session_timeout',
                'archive_mode',
                'max_connections'
            )
            """
        )
        settings = {r[0]: str(r[1]) for r in cur.fetchall()}

        cur.execute("SELECT COUNT(*) FROM pg_stat_activity WHERE backend_type = 'client backend'")
        active_connections = int((cur.fetchone() or [0])[0] or 0)

        cur.execute("SELECT archived_count, failed_count FROM pg_stat_archiver")
        arch_row = cur.fetchone()
        archiver = {
            "archived_count": int(arch_row[0] or 0) if arch_row else 0,
            "failed_count": int(arch_row[1] or 0) if arch_row else 0,
        }

    return {
        "databases": databases,
        "tables": tables,
        "slots": slots,
        "settings": settings,
        "active_connections": active_connections,
        "archiver": archiver,
    }


def _ms_setting(raw: Optional[str]) -> Optional[int]:
    if raw is None:
        return None
    try:
        return int(float(str(raw).strip()))
    except ValueError:
        return None


def evaluate_pg_metrics(
    metrics: Dict[str, Any],
    thresholds: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Evalúa métricas recolectadas de PostgreSQL y produce hallazgos normalizados sin consultar red."""
    cfg = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    findings: List[Dict[str, Any]] = []
    settings = metrics.get("settings") or {}

    for db in metrics.get("databases") or []:
        age = int(db.get("xid_age") or 0)
        if age >= cfg["xid_critical_age"]:
            findings.append({
                "cve_id": "PG-REL-XID-WRAPAROUND",
                "severity": "CRITICAL",
                "location": f"pg:database:{db['datname']}",
                "description": (
                    f"Base `{db['datname']}` presenta `age(datfrozenxid) = {age:,}` (>= {cfg['xid_critical_age']:,}), "
                    "riesgo inminente de parada por XID wraparound. Revisa transacciones antiguas y ejecuta `VACUUM FREEZE`."
                ),
            })
        elif age >= cfg["xid_warn_age"]:
            findings.append({
                "cve_id": "PG-REL-XID-WRAPAROUND",
                "severity": "HIGH",
                "location": f"pg:database:{db['datname']}",
                "description": (
                    f"Base `{db['datname']}` acumula `age(datfrozenxid) = {age:,}` (>= {cfg['xid_warn_age']:,}). "
                    "Verifica autovacuum freeze y slots de replicación."
                ),
            })

    for slot in metrics.get("slots") or []:
        if not slot.get("active"):
            retained = int(slot.get("retained_bytes") or 0)
            sev = "CRITICAL" if retained >= cfg["slot_wal_warn_bytes"] else "HIGH"
            findings.append({
                "cve_id": "PG-REL-INACTIVE-REPL-SLOT",
                "severity": sev,
                "location": f"pg:slot:{slot['slot_name']}",
                "description": (
                    f"Replication slot `{slot['slot_name']}` ({slot.get('slot_type')}) está inactivo "
                    f"reteniendo {retained:,} bytes de WAL. Riesgo de llenar `pg_wal` y detener el primario."
                ),
            })

    if str(settings.get("autovacuum", "on")).lower() == "off":
        findings.append({
            "cve_id": "PG-REL-AUTOVACUUM-OFF",
            "severity": "HIGH",
            "location": "pg:setting:autovacuum",
            "description": "`autovacuum = off` en el servidor PostgreSQL: provocará acumulación de bloat, degradación de índices y riesgo de XID wraparound.",
        })

    for tbl in metrics.get("tables") or []:
        dead = int(tbl.get("n_dead_tup") or 0)
        live = max(int(tbl.get("n_live_tup") or 0), 1)
        ratio = dead / (live + dead)
        if dead >= cfg["dead_tuples_warn"] or (dead >= 10_000 and ratio >= cfg["dead_ratio_warn"]):
            findings.append({
                "cve_id": "PG-REL-HIGH-DEAD-TUPLES",
                "severity": "MEDIUM",
                "location": f"pg:table:{tbl['table']}",
                "description": (
                    f"Tabla `{tbl['table']}` acumula {dead:,} tuplas muertas ({ratio:.1%} del total vivo+muerto): "
                    "revisa `autovacuum_vacuum_scale_factor` y transacciones abiertas."
                ),
            })

    stmt_ms = _ms_setting(settings.get("statement_timeout"))
    if stmt_ms == 0:
        findings.append({
            "cve_id": "PG-REL-NO-STATEMENT-TIMEOUT",
            "severity": "MEDIUM",
            "location": "pg:setting:statement_timeout",
            "description": "`statement_timeout = 0` a nivel global/sesión: consultas desbocadas pueden consumir CPU/I/O sin límite.",
        })

    idle_tx_ms = _ms_setting(settings.get("idle_in_transaction_session_timeout"))
    if idle_tx_ms == 0:
        findings.append({
            "cve_id": "PG-REL-NO-IDLE-TX-TIMEOUT",
            "severity": "MEDIUM",
            "location": "pg:setting:idle_in_transaction_session_timeout",
            "description": "`idle_in_transaction_session_timeout = 0`: sesiones abiertas inactivas dentro de transacción impiden a VACUUM reclamar tuplas muertas.",
        })

    arch_mode = str(settings.get("archive_mode", "off")).lower()
    if arch_mode == "off":
        findings.append({
            "cve_id": "PG-REL-ARCHIVING-DISABLED",
            "severity": "MEDIUM",
            "location": "pg:setting:archive_mode",
            "description": "`archive_mode = off`: sin archivado continuo de WAL no es posible ejecutar Point-in-Time Recovery (PITR) ni acotar el RPO ante pérdida lógica.",
        })

    failed_arch = int((metrics.get("archiver") or {}).get("failed_count") or 0)
    if arch_mode != "off" and failed_arch > 0:
        findings.append({
            "cve_id": "PG-REL-ARCHIVER-FAILING",
            "severity": "HIGH",
            "location": "pg:stat:pg_stat_archiver",
            "description": f"`pg_stat_archiver` reporta {failed_arch} fallo(s) al archivar segmentos WAL: el RPO y PITR están degradados.",
        })

    max_conn = _ms_setting(settings.get("max_connections")) or 100
    active_conn = int(metrics.get("active_connections") or 0)
    if max_conn > 0 and (active_conn / max_conn) >= cfg["conn_usage_warn"]:
        findings.append({
            "cve_id": "PG-REL-HIGH-CONN-USAGE",
            "severity": "HIGH",
            "location": "pg:stat:pg_stat_activity",
            "description": (
                f"Saturación de conexiones: {active_conn}/{max_conn} ({active_conn / max_conn:.0%}) en uso. "
                "Enruta aplicaciones a través de PgPool-II/PgBouncer y revisa fugas de conexiones."
            ),
        })

    return findings


def audit_postgres_reliability(
    asset_id: Optional[int],
    dsn_params: Optional[Dict[str, Any]] = None,
    *,
    conn=None,
    thresholds: Optional[Dict[str, Any]] = None,
    persist: bool = True,
) -> Dict[str, Any]:
    """Ejecuta la auditoría pasiva de confiabilidad PostgreSQL en modo solo lectura y persiste hallazgos deduplicados."""
    own_conn = False
    target_conn = conn
    if target_conn is None:
        if not dsn_params:
            raise ValueError("Se requieren dsn_params o conn para auditar PostgreSQL.")
        target_conn = psycopg2.connect(
            host=dsn_params["host"],
            port=int(dsn_params.get("port", 5432)),
            dbname=dsn_params.get("database", "postgres"),
            user=dsn_params["user"],
            password=dsn_params["password"],
            connect_timeout=5,
            options="-c default_transaction_read_only=on -c statement_timeout=5000",
        )
        target_conn.set_session(readonly=True, autocommit=True)
        own_conn = True

    try:
        metrics = collect_pg_metrics(target_conn)
    finally:
        if own_conn:
            target_conn.close()

    findings = evaluate_pg_metrics(metrics, thresholds=thresholds)
    if persist and asset_id is not None:
        try:
            active_fps = set()
            with db_manager.get_db_cursor() as cur:
                for item in findings:
                    active_fps.add(
                        deduplication_engine.calculate_fingerprint(
                            asset_id, item["cve_id"], item["location"]
                        )
                    )
                    deduplication_engine.log_finding_deduplicated(
                        cur,
                        asset_id,
                        item["cve_id"],
                        item["severity"],
                        item["description"],
                        "pg-reliability",
                        url_path=item["location"],
                        open_status="OPEN",
                        preserve_status=True,
                    )
                deduplication_engine.reconcile_resolved_findings(
                    cur, asset_id, "pg-reliability", active_fps
                )
        except Exception as exc:
            logger.error("Error persistiendo hallazgos de pg-reliability para activo %s: %s", asset_id, exc, exc_info=True)
            raise
    return {"metrics": metrics, "findings": findings}
