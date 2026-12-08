"""
Módulo de Grafo de Ataque Neo4j Incremental (Attack Storyline) para Centinela Omni-XDR.
Modela y correlaciona nodos de Identidad, IPs de Origen, Activos de Red y Vulnerabilidades.

Ideas de Cartography (CNCF, Apache-2.0; ADR-0027):
- Etiquetado por corrida (`update_tag`) en aristas `AFECTADO_POR` para purgar relaciones obsoletas tras
  una ingesta completa sin borrar el historial forense de nodos.
- Enriquecimiento de nodos `CVE` con `is_cisa_kev`, `epss_score` y `ssvc_decision`.
- Cálculo determinista de *Blast Radius* (`compute_blast_radius`) y consulta Cypher equivalente (`blast_radius_cypher`).
"""
import os
import uuid
from typing import Any, Dict, List

try:
    from neo4j import GraphDatabase
except ImportError:
    GraphDatabase = None
from core import db_manager
from core.ssvc import evaluate_ssvc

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
        import traceback
        print("❌ [Attack-Graph] Error al conectar con Neo4j:")
        traceback.print_exc()
        return None


def blast_radius_cypher() -> str:
    """Consulta Cypher para identificar rutas críticas IP -> Host -> CVE (KEV / CRITICAL / ACT)."""
    return """
        MATCH (ip:IP)-[:IMPACTO_SOBRE]->(h:Host)-[:AFECTADO_POR]->(cve:CVE)
        WHERE cve.is_cisa_kev = true OR toUpper(cve.severity) = 'CRITICAL' OR cve.ssvc_decision = 'ACT'
        RETURN ip.address AS source_ip, h.name AS host, h.endpoint AS endpoint,
               cve.cve_id AS cve_id, cve.severity AS severity,
               coalesce(cve.ssvc_decision, 'UNKNOWN') AS ssvc_decision,
               coalesce(cve.is_cisa_kev, false) AS is_cisa_kev
        ORDER BY is_cisa_kev DESC, severity ASC
        LIMIT 100
    """.strip()


def compute_blast_radius(
    nodes: List[Dict[str, Any]],
    relationships: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Función pura: calcula rutas críticas `IP -> Host -> CVE` y puntaje de exposición sobre un grafo."""
    node_map = {n.get("id"): n for n in nodes if n.get("id")}
    ip_to_hosts: Dict[str, List[str]] = {}
    host_to_cves: Dict[str, List[str]] = {}

    for rel in relationships:
        src = rel.get("source")
        dst = rel.get("target")
        rtype = rel.get("type")
        if rtype == "IMPACTO_SOBRE" and src and dst:
            ip_to_hosts.setdefault(dst, []).append(src)
        elif rtype == "AFECTADO_POR" and src and dst:
            host_to_cves.setdefault(src, []).append(dst)

    critical_paths: List[Dict[str, Any]] = []
    exposed_hosts = set()
    for host, cves in host_to_cves.items():
        source_ips = sorted(set(ip_to_hosts.get(host, [])))
        if not source_ips:
            continue
        for cve in cves:
            meta = node_map.get(cve) or {}
            sev = str(meta.get("severity") or "").upper()
            ssvc = str(meta.get("ssvc_decision") or "").upper()
            is_kev = bool(meta.get("is_cisa_kev"))
            if is_kev or sev == "CRITICAL" or ssvc == "ACT":
                exposed_hosts.add(host)
                for ip in source_ips:
                    critical_paths.append({
                        "source_ip": ip,
                        "host": host,
                        "cve_id": cve,
                        "severity": sev or "UNKNOWN",
                        "is_cisa_kev": is_kev,
                        "ssvc_decision": ssvc or ("ACT" if is_kev else "ATTEND"),
                    })

    return {
        "exposed_hosts_count": len(exposed_hosts),
        "exposed_hosts": sorted(exposed_hosts),
        "critical_paths_count": len(critical_paths),
        "critical_paths": critical_paths,
    }


def build_attack_storyline():
    """Construye y actualiza de forma INCREMENTAL la historia del ataque en Neo4j.

    Usa `update_tag` (Cartography pattern) en aristas `AFECTADO_POR` para retirar relaciones ya
    resueltas en PostgreSQL sin perder el historial de nodos.
    """
    driver = get_neo4j_driver()
    if not driver:
        return {
            "nodes": [],
            "relationships": [],
            "attack_paths_count": 0,
            "blast_radius": {"exposed_hosts_count": 0, "exposed_hosts": [], "critical_paths_count": 0, "critical_paths": []},
        }

    nodes: List[Dict[str, Any]] = []
    relationships: List[Dict[str, Any]] = []
    update_tag = str(uuid.uuid4())

    try:
        with driver.session() as session:
            with db_manager.get_db_cursor() as cur:
                cur.execute("""
                    SELECT i.id, i.asset_name, i.endpoint, i.status, i.criticality,
                           COALESCE(COUNT(DISTINCT v.id), 0) as vulns,
                           COALESCE(COUNT(DISTINCT r.id), 0) as alerts
                    FROM public.infra_inventory i
                    LEFT JOIN public.vulnerability_log v
                      ON i.id = v.asset_id
                     AND LOWER(COALESCE(v.real_severity, v.severity)) NOT IN ('info', 'none')
                     AND v.status NOT IN ('RESOLVED', 'SUPPRESSED')
                    LEFT JOIN public.runtime_alerts r ON i.id = r.asset_id
                    GROUP BY i.id, i.asset_name, i.endpoint, i.status, i.criticality;
                """)
                assets = cur.fetchall()

                for a in assets:
                    session.run("""
                        MERGE (h:Host {asset_id: $asset_id})
                        ON CREATE SET h.name = $name, h.endpoint = $endpoint, h.status = $status,
                                      h.criticality = $criticality, h.vulns = $vulns, h.alerts = $alerts,
                                      h.update_tag = $update_tag, h.created_at = timestamp()
                        ON MATCH SET h.name = $name, h.endpoint = $endpoint, h.status = $status,
                                     h.criticality = $criticality, h.vulns = $vulns, h.alerts = $alerts,
                                     h.update_tag = $update_tag, h.last_seen = timestamp()
                    """, asset_id=str(a[0]), name=a[1], endpoint=a[2], status=a[3],
                        criticality=a[4] or "MEDIUM", vulns=a[5], alerts=a[6], update_tag=update_tag)

                cur.execute("""
                    SELECT DISTINCT v.asset_id, v.cve_id,
                           COALESCE(v.real_severity, v.severity) AS severity,
                           COALESCE(v.is_cisa_kev, FALSE) AS is_cisa_kev,
                           COALESCE(v.epss_score, 0.0) AS epss_score,
                           COALESCE(i.criticality, 'MEDIUM') AS criticality,
                           COALESCE(v.scan_engine, '') AS scan_engine,
                           COALESCE(v.reachability_status, 'UNKNOWN') AS reachability_status
                    FROM public.vulnerability_log v
                    JOIN public.infra_inventory i ON i.id = v.asset_id
                    WHERE v.asset_id IS NOT NULL
                      AND v.status NOT IN ('RESOLVED', 'SUPPRESSED')
                      AND LOWER(COALESCE(v.real_severity, v.severity)) IN ('critical', 'high')
                    LIMIT 300;
                """)
                vuln_rows = cur.fetchall()

                for v in vuln_rows:
                    ssvc = evaluate_ssvc(
                        is_cisa_kev=bool(v[3]),
                        epss_score=float(v[4] or 0.0),
                        effective_severity=str(v[2]),
                        cve_id=str(v[1]),
                        scan_engine=str(v[6] or ""),
                        asset_criticality=str(v[5] or "MEDIUM"),
                        reachability_status=str(v[7] or "UNKNOWN"),
                    )
                    session.run("""
                        MERGE (cve:CVE {cve_id: $cve_id})
                        ON CREATE SET cve.severity = $severity, cve.is_cisa_kev = $is_kev,
                                      cve.epss_score = $epss, cve.ssvc_decision = $ssvc,
                                      cve.update_tag = $update_tag, cve.created_at = timestamp()
                        ON MATCH SET cve.severity = $severity, cve.is_cisa_kev = $is_kev,
                                     cve.epss_score = $epss, cve.ssvc_decision = $ssvc,
                                     cve.update_tag = $update_tag, cve.last_seen = timestamp()
                        WITH cve
                        MATCH (h:Host {asset_id: $asset_id})
                        MERGE (h)-[r:AFECTADO_POR]->(cve)
                        ON CREATE SET r.created_at = timestamp(), r.update_tag = $update_tag
                        ON MATCH SET r.update_tag = $update_tag
                    """, asset_id=str(v[0]), cve_id=v[1], severity=v[2],
                        is_kev=bool(v[3]), epss=float(v[4] or 0.0),
                        ssvc=ssvc["decision"], update_tag=update_tag)

                # Purgar aristas AFECTADO_POR ya resueltas en esta corrida completa
                session.run("""
                    MATCH (:Host)-[r:AFECTADO_POR]->(:CVE)
                    WHERE r.update_tag IS NOT NULL AND r.update_tag <> $update_tag
                    DELETE r
                """, update_tag=update_tag)

                cur.execute("""
                    SELECT r.asset_id, r.rule_name, r.priority, r.output_fields->>'client_ip'
                    FROM public.runtime_alerts r
                    WHERE r.asset_id IS NOT NULL
                      AND r.output_fields->>'client_ip' IS NOT NULL
                      AND r.output_fields->>'client_ip' NOT IN ('0.0.0.0', '127.0.0.1')
                    ORDER BY r.detected_at DESC
                    LIMIT 100;
                """)
                alert_rows = cur.fetchall()

                for r in alert_rows:
                    session.run("""
                        MERGE (ip:IP {address: $ip})
                        ON CREATE SET ip.created_at = timestamp()
                        ON MATCH SET ip.last_seen = timestamp()
                        WITH ip
                        MATCH (h:Host {asset_id: $asset_id})
                        MERGE (ip)-[rel:IMPACTO_SOBRE]->(h)
                        ON CREATE SET rel.rule = $rule, rel.severity = $severity, rel.update_tag = $update_tag
                        ON MATCH SET rel.update_tag = $update_tag
                    """, asset_id=str(r[0]), ip=r[3], rule=r[1], severity=r[2], update_tag=update_tag)

            result = session.run("""
                MATCH (a)-[r]->(b)
                RETURN labels(a)[0] as a_type, COALESCE(a.name, a.cve_id, a.address, 'Nodo') as a_name,
                       a.severity as a_sev, a.is_cisa_kev as a_kev, a.ssvc_decision as a_ssvc,
                       type(r) as rel,
                       labels(b)[0] as b_type, COALESCE(b.name, b.cve_id, b.address, 'Nodo') as b_name,
                       b.severity as b_sev, b.is_cisa_kev as b_kev, b.ssvc_decision as b_ssvc
                LIMIT 200
            """)

            node_idx: Dict[str, Dict[str, Any]] = {}
            for record in result:
                aname = record["a_name"]
                bname = record["b_name"]
                node_idx[aname] = {
                    "id": aname, "type": record["a_type"],
                    "severity": record["a_sev"], "is_cisa_kev": bool(record["a_kev"]),
                    "ssvc_decision": record["a_ssvc"],
                }
                node_idx[bname] = {
                    "id": bname, "type": record["b_type"],
                    "severity": record["b_sev"], "is_cisa_kev": bool(record["b_kev"]),
                    "ssvc_decision": record["b_ssvc"],
                }
                relationships.append({"source": aname, "target": bname, "type": record["rel"]})
            nodes = list(node_idx.values())

            driver.close()
    except Exception:
        import traceback
        print("❌ [Attack-Graph] Error en actualización incremental:")
        traceback.print_exc()

    return {
        "nodes": nodes,
        "relationships": relationships,
        "attack_paths_count": len(relationships),
        "blast_radius": compute_blast_radius(nodes, relationships),
    }
