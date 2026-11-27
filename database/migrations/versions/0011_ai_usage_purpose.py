"""ai_provider_usage records what each LLM call was for and which finding it belonged to.

With only provider, tokens and latency per call there is no way to say what one analysed finding costs, nor how many attempts the
cascade needed (observability of the AI, rules/common/observability.md §7). `purpose` is the caller's job (correlation, verification,
mr_review, incident_summary, remediation_report, agent_review, investigation); `vuln_id` the finding when there is one. No foreign key:
a call stays measured after its finding is deleted, and the table is pruned to 30 days anyway.
"""
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        ALTER TABLE public.ai_provider_usage ADD COLUMN IF NOT EXISTS purpose TEXT;
        ALTER TABLE public.ai_provider_usage ADD COLUMN IF NOT EXISTS vuln_id UUID;
        CREATE INDEX IF NOT EXISTS idx_ai_provider_usage_purpose_ts ON public.ai_provider_usage (purpose, ts DESC);
        CREATE INDEX IF NOT EXISTS idx_ai_provider_usage_vuln ON public.ai_provider_usage (vuln_id) WHERE vuln_id IS NOT NULL;
        COMMENT ON COLUMN public.ai_provider_usage.purpose IS
            'Para qué fue la llamada: correlation, verification, mr_review, incident_summary, remediation_report, agent_review, investigation. NULL = llamada anterior a la migración 0011 o sin contexto.';
        COMMENT ON COLUMN public.ai_provider_usage.vuln_id IS
            'Hallazgo de vulnerability_log al que pertenece la llamada (sin llave foránea: la medición sobrevive al borrado del hallazgo).';
    """)


def downgrade():
    op.execute("""
        DROP INDEX IF EXISTS public.idx_ai_provider_usage_vuln;
        DROP INDEX IF EXISTS public.idx_ai_provider_usage_purpose_ts;
        ALTER TABLE public.ai_provider_usage DROP COLUMN IF EXISTS vuln_id;
        ALTER TABLE public.ai_provider_usage DROP COLUMN IF EXISTS purpose;
    """)
