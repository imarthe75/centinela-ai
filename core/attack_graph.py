"""
Módulo de Grafo de Ataque Neo4j Incremental (Attack Storyline) para Centinela Omni-XDR.
Modela y correlaciona nodos de Identidad, IPs de Origen, Activos de Red y Vulnerabilidades.

Ideas de Cartography (CNCF, Apache-2.0; ADR-0027):
- Etiquetado por corrida (`update_tag`) en aristas `AFECTADO_POR` para purgar relaciones obsoletas tras
  una sincronización COMPLETA (todos los pares abiertos, por lotes `UNWIND`) sin borrar el historial forense de nodos.
- Severidad y decisión SSVC por activo en la arista `AFECTADO_POR`; `is_cisa_kev`/`epss_score` en el nodo `CVE`.
- Cálculo determinista de *Blast Radius* (`compute_blast_radius`) sobre el grafo completo (`blast_radius_cypher`).
"""
import logging
import os
import uuid
from typing import Any, Dict, List

try:
    from neo4j import GraphDatabase
except ImportError:
    GraphDatabase = None
from core import db_manager
from core.ssvc import evaluate_ssvc, ssvc_priority

logger = logging.getLogger("centinela.attack_graph")

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://centinela-neo4j:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "")


def get_neo4j_driver():
    """Establece la conexión con la base de datos de grafos Neo4j."""
    if not GraphDatabase:
        return None
    try:
        driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
        return driver
    except Exception:
        logger.error("Attack-Graph: no se pudo crear el driver de Neo4j", exc_info=True)
        return None


SYNC_BATCH = 500             # filas por UNWIND: ninguna consulta Cypher recibe miles de parámetros de una vez
VIEW_LIMIT = 200             # relaciones que se devuelven para dibujar el grafo (solo la vista; el blast radius usa el grafo completo)
MAX_PATHS_LISTED = 500       # rutas críticas listadas; los conteos siempre son exactos

_SEV_RANK = {"CRITICAL": 2, "HIGH": 1}


def blast_radius_cypher() -> str:
    """Consulta Cypher de rutas críticas IP -> Host -> CVE (KEV / CRITICAL / ACT) sobre el grafo completo.

    La severidad y la decisión SSVC viven en la arista `AFECTADO_POR` (dependen del activo: severidad efectiva y criticidad
    del activo); `is_cisa_kev` vive en el nodo `CVE` porque es una propiedad del CVE.
    """
    return """
        MATCH (ip:IP)-[:IMPACTO_SOBRE]->(h:Host)-[r:AFECTADO_POR]->(cve:CVE)
        WHERE cve.is_cisa_kev = true OR toUpper(r.severity) = 'CRITICAL' OR r.ssvc_decision = 'ACT'
        RETURN ip.address AS source_ip, h.name AS host, cve.cve_id AS cve_id,
               r.severity AS severity, r.ssvc_decision AS ssvc_decision,
               coalesce(cve.is_cisa_kev, false) AS is_cisa_kev
    """.strip()


def compute_blast_radius(
    nodes: List[Dict[str, Any]],
    relationships: List[Dict[str, Any]],
    max_paths: int = MAX_PATHS_LISTED,
) -> Dict[str, Any]:
    """Función pura: rutas críticas `IP -> Host -> CVE` sobre un grafo.

    Las propiedades de una arista `AFECTADO_POR` (`severity`, `ssvc_decision`, `is_cisa_kev`) prevalecen sobre las del nodo
    CVE. Los conteos son exactos; la lista de rutas se acota a `max_paths` y `critical_paths_truncated` lo indica. Una ruta sin
    decisión SSVC registrada sale como `NO_EVALUADO` (no se infiere).
    """
    node_map = {n.get("id"): n for n in nodes if n.get("id")}
    ip_to_hosts: Dict[str, List[str]] = {}
    host_to_cves: Dict[str, List[Dict[str, Any]]] = {}

    for rel in relationships:
        src = rel.get("source")
        dst = rel.get("target")
        rtype = rel.get("type")
        if rtype == "IMPACTO_SOBRE" and src and dst:
            ip_to_hosts.setdefault(dst, []).append(src)
        elif rtype == "AFECTADO_POR" and src and dst:
            host_to_cves.setdefault(src, []).append(rel)

    critical_paths: List[Dict[str, Any]] = []
    total_paths = 0
    exposed_hosts = set()
    for host, rels in host_to_cves.items():
        source_ips = sorted(set(ip_to_hosts.get(host, [])))
        if not source_ips:
            continue
        for rel in rels:
            cve = rel["target"]
            meta = node_map.get(cve) or {}
            sev = str(rel.get("severity") or meta.get("severity") or "").upper()
            ssvc = str(rel.get("ssvc_decision") or meta.get("ssvc_decision") or "").upper()
            is_kev = bool(rel.get("is_cisa_kev") if rel.get("is_cisa_kev") is not None else meta.get("is_cisa_kev"))
            if is_kev or sev == "CRITICAL" or ssvc == "ACT":
                exposed_hosts.add(host)
                for ip in source_ips:
                    total_paths += 1
                    if len(critical_paths) < max_paths:
                        critical_paths.append({
                            "source_ip": ip,
                            "host": host,
                            "cve_id": cve,
                            "severity": sev or "UNKNOWN",
                            "is_cisa_kev": is_kev,
                            "ssvc_decision": ssvc or "NO_EVALUADO",
                        })

    return {
        "exposed_hosts_count": len(exposed_hosts),
        "exposed_hosts": sorted(exposed_hosts),
        "critical_paths_count": total_paths,
        "critical_paths": critical_paths,
        "critical_paths_truncated": total_paths > len(critical_paths),
    }


def _empty_result(status: str, detail: str = "") -> Dict[str, Any]:
    return {
        "nodes": [],
        "relationships": [],
        "attack_paths_count": 0,
        "blast_radius": compute_blast_radius([], []),
        "sync": {"status": status, "detail": detail, "edges_synced": 0, "edges_purged": 0},
    }


def _batches(rows: List[Dict[str, Any]], size: int = SYNC_BATCH):
    for i in range(0, len(rows), size):
        yield rows[i:i + size]


def open_vuln_edges(cur) -> List[Dict[str, Any]]:
    """Todos los pares (activo, CVE/regla) abiertos de severidad efectiva CRITICAL/HIGH, uno por par, con su decisión SSVC.

    Sin LIMIT: la purga por `update_tag` borra lo que esta corrida no tocó, así que la corrida debe cubrir el conjunto
    completo (con un LIMIT se borraban como «resueltas» relaciones abiertas que solo quedaron fuera del corte).
    """
    cur.execute("""
        SELECT v.asset_id::text, v.cve_id,
               CASE WHEN bool_or(UPPER(COALESCE(v.real_severity, v.severity)) = 'CRITICAL') THEN 'CRITICAL' ELSE 'HIGH' END AS severity,
               bool_or(COALESCE(v.is_cisa_kev, FALSE)) AS is_cisa_kev,
               MAX(v.epss_score) AS epss_score,
               COALESCE(MAX(i.criticality), 'MEDIUM') AS criticality,
               COALESCE(MIN(v.scan_engine), '') AS scan_engine,
               CASE WHEN bool_or(UPPER(COALESCE(v.reachability_status, '')) = 'REACHABLE') THEN 'REACHABLE'
                    WHEN bool_and(UPPER(COALESCE(v.reachability_status, '')) = 'UNREACHABLE') THEN 'UNREACHABLE'
                    ELSE 'UNKNOWN' END AS reachability_status
          FROM public.vulnerability_log v
          JOIN public.infra_inventory i ON i.id = v.asset_id
         WHERE v.asset_id IS NOT NULL
           AND v.status NOT IN ('RESOLVED', 'SUPPRESSED')
           AND UPPER(COALESCE(v.real_severity, v.severity)) IN ('CRITICAL', 'HIGH')
         GROUP BY v.asset_id, v.cve_id
         ORDER BY v.asset_id, v.cve_id
    """)
    out = []
    for asset_id, cve_id, sev, kev, epss, crit, engine, reach in cur.fetchall():
        ssvc = evaluate_ssvc(
            is_cisa_kev=bool(kev),
            epss_score=float(epss) if epss is not None else None,
            effective_severity=str(sev),
            cve_id=str(cve_id),
            scan_engine=str(engine or ""),
            asset_criticality=str(crit or "MEDIUM"),
            reachability_status=str(reach or "UNKNOWN"),
        )
        out.append({"asset_id": str(asset_id), "cve_id": str(cve_id), "severity": str(sev), "is_kev": bool(kev),
                    "epss": float(epss) if epss is not None else None, "ssvc": ssvc["decision"]})
    return out


def cve_node_rows(edges: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Propiedades por nodo CVE agregadas sobre todos sus activos: KEV y EPSS son del CVE; severidad y SSVC del nodo son el
    máximo entre sus aristas (el valor por activo vive en la arista)."""
    nodes: Dict[str, Dict[str, Any]] = {}
    for e in edges:
        n = nodes.setdefault(e["cve_id"], {"cve_id": e["cve_id"], "severity": e["severity"], "is_kev": False,
                                            "epss": None, "ssvc": e["ssvc"]})
        if _SEV_RANK.get(e["severity"], 0) > _SEV_RANK.get(n["severity"], 0):
            n["severity"] = e["severity"]
        if ssvc_priority(e["ssvc"]) > ssvc_priority(n["ssvc"]):
            n["ssvc"] = e["ssvc"]
        n["is_kev"] = n["is_kev"] or e["is_kev"]
        if e["epss"] is not None:
            n["epss"] = e["epss"] if n["epss"] is None else max(n["epss"], e["epss"])
    return list(nodes.values())


def build_attack_storyline():
    """Construye y actualiza de forma INCREMENTAL la historia del ataque en Neo4j.

    Usa `update_tag` (patrón de Cartography) en aristas `AFECTADO_POR`: tras sincronizar el conjunto COMPLETO de pares
    abiertos, se borran las aristas que esta corrida no tocó (resueltas o de corridas anteriores). Si algo falla antes de
    terminar la sincronización, no se purga nada. Los nodos (historial forense) no se borran.

    `sync.status`: `ok`, `disabled` (sin driver de Neo4j) o `error`; un grafo vacío con `error` NO significa «sin rutas».
    """
    driver = get_neo4j_driver()
    if not driver:
        return _empty_result("disabled", "Neo4j no está disponible (sin paquete neo4j o sin conexión)")

    nodes: List[Dict[str, Any]] = []
    relationships: List[Dict[str, Any]] = []
    update_tag = str(uuid.uuid4())
    sync = {"status": "ok", "detail": "", "edges_synced": 0, "edges_purged": 0}
    blast: Dict[str, Any] = compute_blast_radius([], [])

    try:
        with driver.session() as session:
            with db_manager.get_db_cursor() as cur:
                cur.execute("""
                    SELECT i.id::text, i.asset_name, i.endpoint, i.status, COALESCE(i.criticality, 'MEDIUM'),
                           COUNT(DISTINCT v.id) AS vulns,
                           COUNT(DISTINCT r.id) AS alerts
                    FROM public.infra_inventory i
                    LEFT JOIN public.vulnerability_log v
                      ON i.id = v.asset_id
                     AND LOWER(COALESCE(v.real_severity, v.severity)) NOT IN ('info', 'none')
                     AND v.status NOT IN ('RESOLVED', 'SUPPRESSED')
                    LEFT JOIN public.runtime_alerts r ON i.id = r.asset_id
                    GROUP BY i.id, i.asset_name, i.endpoint, i.status, i.criticality
                """)
                hosts = [{"asset_id": a[0], "name": a[1], "endpoint": a[2], "status": a[3], "criticality": a[4],
                          "vulns": a[5], "alerts": a[6]} for a in cur.fetchall()]
                edges = open_vuln_edges(cur)
                cur.execute("""
                    SELECT r.asset_id::text, r.rule_name, r.priority, r.output_fields->>'client_ip'
                    FROM public.runtime_alerts r
                    WHERE r.asset_id IS NOT NULL
                      AND r.output_fields->>'client_ip' IS NOT NULL
                      AND r.output_fields->>'client_ip' NOT IN ('0.0.0.0', '127.0.0.1')
                    ORDER BY r.detected_at DESC
                    LIMIT 100
                """)
                alerts = [{"asset_id": r[0], "rule": r[1], "severity": r[2], "ip": r[3]} for r in cur.fetchall()]

            for batch in _batches(hosts):
                session.run("""
                    UNWIND $rows AS row
                    MERGE (h:Host {asset_id: row.asset_id})
                    ON CREATE SET h.created_at = timestamp()
                    SET h.name = row.name, h.endpoint = row.endpoint, h.status = row.status,
                        h.criticality = row.criticality, h.vulns = row.vulns, h.alerts = row.alerts,
                        h.update_tag = $update_tag, h.last_seen = timestamp()
                """, rows=batch, update_tag=update_tag)

            for batch in _batches(cve_node_rows(edges)):
                session.run("""
                    UNWIND $rows AS row
                    MERGE (cve:CVE {cve_id: row.cve_id})
                    ON CREATE SET cve.created_at = timestamp()
                    SET cve.severity = row.severity, cve.is_cisa_kev = row.is_kev, cve.epss_score = row.epss,
                        cve.ssvc_decision = row.ssvc, cve.update_tag = $update_tag, cve.last_seen = timestamp()
                """, rows=batch, update_tag=update_tag)

            for batch in _batches(edges):
                session.run("""
                    UNWIND $rows AS row
                    MATCH (h:Host {asset_id: row.asset_id})
                    MATCH (cve:CVE {cve_id: row.cve_id})
                    MERGE (h)-[r:AFECTADO_POR]->(cve)
                    ON CREATE SET r.created_at = timestamp()
                    SET r.severity = row.severity, r.ssvc_decision = row.ssvc, r.update_tag = $update_tag
                """, rows=batch, update_tag=update_tag)
            sync["edges_synced"] = len(edges)

            # Solo se llega aquí si TODOS los lotes se escribieron: lo no tocado ya no está abierto en PostgreSQL.
            purged = session.run("""
                MATCH (:Host)-[r:AFECTADO_POR]->(:CVE)
                WHERE r.update_tag IS NULL OR r.update_tag <> $update_tag
                DELETE r
                RETURN count(r) AS purged
            """, update_tag=update_tag).single()
            sync["edges_purged"] = int(purged["purged"]) if purged else 0

            for batch in _batches(alerts):
                session.run("""
                    UNWIND $rows AS row
                    MERGE (ip:IP {address: row.ip})
                    ON CREATE SET ip.created_at = timestamp()
                    SET ip.last_seen = timestamp()
                    WITH ip, row
                    MATCH (h:Host {asset_id: row.asset_id})
                    MERGE (ip)-[rel:IMPACTO_SOBRE]->(h)
                    ON CREATE SET rel.rule = row.rule, rel.severity = row.severity
                    SET rel.update_tag = $update_tag
                """, rows=batch, update_tag=update_tag)

            # Blast radius sobre el grafo completo (no sobre la vista acotada).
            br_rels: List[Dict[str, Any]] = []
            seen_ip_edges = set()
            for rec in session.run(blast_radius_cypher()):
                if (rec["source_ip"], rec["host"]) not in seen_ip_edges:
                    seen_ip_edges.add((rec["source_ip"], rec["host"]))
                    br_rels.append({"source": rec["source_ip"], "target": rec["host"], "type": "IMPACTO_SOBRE"})
                br_rels.append({"source": rec["host"], "target": rec["cve_id"], "type": "AFECTADO_POR",
                                "severity": rec["severity"], "ssvc_decision": rec["ssvc_decision"], "is_cisa_kev": rec["is_cisa_kev"]})
            blast = compute_blast_radius([], br_rels)

            # Vista acotada para dibujar el grafo.
            result = session.run("""
                MATCH (a)-[r]->(b)
                RETURN labels(a)[0] AS a_type, COALESCE(a.name, a.cve_id, a.address, 'Nodo') AS a_name,
                       a.severity AS a_sev, a.is_cisa_kev AS a_kev, a.ssvc_decision AS a_ssvc,
                       type(r) AS rel, r.severity AS r_sev, r.ssvc_decision AS r_ssvc,
                       labels(b)[0] AS b_type, COALESCE(b.name, b.cve_id, b.address, 'Nodo') AS b_name,
                       b.severity AS b_sev, b.is_cisa_kev AS b_kev, b.ssvc_decision AS b_ssvc
                LIMIT $limit
            """, limit=VIEW_LIMIT)
            node_idx: Dict[str, Dict[str, Any]] = {}
            for record in result:
                aname, bname = record["a_name"], record["b_name"]
                node_idx[aname] = {"id": aname, "type": record["a_type"], "severity": record["a_sev"],
                                   "is_cisa_kev": bool(record["a_kev"]), "ssvc_decision": record["a_ssvc"]}
                node_idx[bname] = {"id": bname, "type": record["b_type"], "severity": record["b_sev"],
                                   "is_cisa_kev": bool(record["b_kev"]), "ssvc_decision": record["b_ssvc"]}
                relationships.append({"source": aname, "target": bname, "type": record["rel"],
                                      "severity": record["r_sev"], "ssvc_decision": record["r_ssvc"]})
            nodes = list(node_idx.values())
    except Exception as exc:
        logger.error("Attack-Graph: actualización incremental fallida; no se purgó nada que no se hubiera sincronizado", exc_info=True)
        sync["status"] = "error"
        sync["detail"] = f"{type(exc).__name__}: la sincronización con Neo4j no terminó (detalle en el log)"
    finally:
        driver.close()

    return {
        "nodes": nodes,
        "relationships": relationships,
        "attack_paths_count": len(relationships),
        "view_truncated": len(relationships) >= VIEW_LIMIT,
        "blast_radius": blast,
        "sync": sync,
    }
