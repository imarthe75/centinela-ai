"""Búsqueda híbrida de hallazgos históricos resueltos (tsvector + pg_trgm + vector opcional, ADR-0028).

Revision ID: 0014
Revises: 0013
Create Date: 2026-12-10
"""
from alembic import op


revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            CREATE EXTENSION IF NOT EXISTS vector;
        EXCEPTION
            WHEN undefined_file OR feature_not_supported OR insufficient_privilege THEN
                NULL;
        END
        $$;

        DO $$
        BEGIN
            CREATE EXTENSION IF NOT EXISTS pg_trgm;
        EXCEPTION
            WHEN undefined_file OR feature_not_supported OR insufficient_privilege THEN
                NULL;
        END
        $$;

        ALTER TABLE public.vulnerability_log
            ADD COLUMN IF NOT EXISTS search_tsv tsvector GENERATED ALWAYS AS (
                to_tsvector(
                    'spanish',
                    left(COALESCE(cve_id, ''), 256) || ' ' ||
                    left(COALESCE(url_path, ''), 1000) || ' ' ||
                    left(COALESCE(description, ''), 8000) || ' ' ||
                    left(COALESCE(executive_summary, ''), 4000) || ' ' ||
                    left(COALESCE(business_impact, ''), 4000)
                )
            ) STORED;

        CREATE INDEX IF NOT EXISTS ix_vuln_log_search_tsv
            ON public.vulnerability_log USING gin (search_tsv);

        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm') THEN
                CREATE INDEX IF NOT EXISTS ix_vuln_log_desc_trgm
                    ON public.vulnerability_log USING gin (description gin_trgm_ops);
            END IF;
        END
        $$;

        COMMENT ON COLUMN public.vulnerability_log.search_tsv IS
            'Índice de texto completo en español sobre regla, ruta, descripción e impacto para RAG con aislamiento por proyecto.';
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP INDEX IF EXISTS public.ix_vuln_log_desc_trgm;
        DROP INDEX IF EXISTS public.ix_vuln_log_search_tsv;
        ALTER TABLE public.vulnerability_log
            DROP COLUMN IF EXISTS search_tsv;
        """
    )
