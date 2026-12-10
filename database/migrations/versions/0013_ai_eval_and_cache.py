"""Evaluación continua de veredictos IA, dataset dorado y caché determinística (ADR-0028).

Revision ID: 0013
Revises: 0012
Create Date: 2026-12-10
"""
from alembic import op


revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE public.ai_provider_usage
            ADD COLUMN IF NOT EXISTS prompt_version text,
            ADD COLUMN IF NOT EXISTS prompt_hash varchar(64),
            ADD COLUMN IF NOT EXISTS verdict text,
            ADD COLUMN IF NOT EXISTS cache_hit boolean NOT NULL DEFAULT false;

        CREATE INDEX IF NOT EXISTS ix_ai_usage_prompt_version
            ON public.ai_provider_usage (prompt_version, tier, ts DESC);

        COMMENT ON COLUMN public.ai_provider_usage.prompt_version IS 'Versión lógica del prompt utilizado para correlación/verificación.';
        COMMENT ON COLUMN public.ai_provider_usage.prompt_hash IS 'Hash SHA-256 del prompt base sin valores secretos para trazabilidad y caché.';
        COMMENT ON COLUMN public.ai_provider_usage.verdict IS 'Veredicto emitido (CONFIRMED/FALSE_POSITIVE/CONDITIONAL/OK/ERROR).';
        COMMENT ON COLUMN public.ai_provider_usage.cache_hit IS 'Indica si la respuesta provino de la caché determinística sin consumir cuota.';

        CREATE TABLE IF NOT EXISTS public.ai_gold_dataset (
            id                  uuid PRIMARY KEY DEFAULT uuidv7(),
            finding_fingerprint varchar(128) NOT NULL,
            vuln_id             uuid NULL,
            rule_id             text NOT NULL,
            asset_name          text NOT NULL,
            expected_verdict    text NOT NULL CHECK (expected_verdict IN ('CONFIRMED', 'FALSE_POSITIVE', 'CONDITIONAL')),
            expected_real_severity text NULL,
            prompt_version      text NULL,
            reviewed_by         text NOT NULL,
            notes               text NOT NULL DEFAULT '',
            active              boolean NOT NULL DEFAULT true,
            created_at          timestamptz NOT NULL DEFAULT now(),
            updated_at          timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_ai_gold_dataset_fingerprint UNIQUE (finding_fingerprint)
        );

        CREATE INDEX IF NOT EXISTS ix_ai_gold_dataset_active
            ON public.ai_gold_dataset (active, rule_id);

        COMMENT ON TABLE public.ai_gold_dataset IS 'Conjunto curado por humanos para evaluar precisión de proveedores y prompts (ADR-0028).';
        COMMENT ON COLUMN public.ai_gold_dataset.finding_fingerprint IS 'Huella estable del hallazgo (regla, activo, ruta/ubicación).';
        COMMENT ON COLUMN public.ai_gold_dataset.expected_verdict IS 'Veredicto humano de referencia: CONFIRMED, FALSE_POSITIVE o CONDITIONAL.';

        CREATE TABLE IF NOT EXISTS public.ai_verdict_cache (
            cache_key      varchar(128) PRIMARY KEY,
            prompt_version text NOT NULL,
            prompt_hash    varchar(64) NOT NULL,
            rule_id        text NOT NULL,
            provider_tier  text NULL,
            verdict_json   jsonb NOT NULL,
            hit_count      integer NOT NULL DEFAULT 0,
            created_at     timestamptz NOT NULL DEFAULT now(),
            expires_at     timestamptz NOT NULL
        );

        CREATE INDEX IF NOT EXISTS ix_ai_verdict_cache_expires
            ON public.ai_verdict_cache (expires_at);

        COMMENT ON TABLE public.ai_verdict_cache IS 'Caché determinística de análisis IA por huella del hallazgo y versión/hash de prompt (ADR-0028).';
        COMMENT ON COLUMN public.ai_verdict_cache.cache_key IS 'Clave SHA-256 de huella del hallazgo + hash del prompt.';
        COMMENT ON COLUMN public.ai_verdict_cache.verdict_json IS 'JSON validado del análisis y veredicto estructurado.';
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE IF EXISTS public.ai_verdict_cache;
        DROP TABLE IF EXISTS public.ai_gold_dataset;
        DROP INDEX IF EXISTS public.ix_ai_usage_prompt_version;
        ALTER TABLE public.ai_provider_usage
            DROP COLUMN IF EXISTS cache_hit,
            DROP COLUMN IF EXISTS verdict,
            DROP COLUMN IF EXISTS prompt_hash,
            DROP COLUMN IF EXISTS prompt_version;
        """
    )
