"""Tabla public.dr_drill_evidence para registrar simulacros de restauración y validar RTO/RPO.

Revision ID: 0015
Revises: 0014
Create Date: 2026-12-16
"""
from alembic import op


revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS public.dr_drill_evidence (
            id uuid PRIMARY KEY DEFAULT uuidv7(),
            asset_id uuid REFERENCES public.infra_inventory(id) ON DELETE CASCADE,
            asset_name text NOT NULL,
            drill_type text NOT NULL CHECK (drill_type IN ('restore_test', 'pitr_drill', 'failover_drill')),
            rto_target_minutes integer NOT NULL CHECK (rto_target_minutes > 0),
            rto_measured_minutes integer NOT NULL CHECK (rto_measured_minutes >= 0),
            rpo_target_minutes integer NOT NULL CHECK (rpo_target_minutes >= 0),
            rpo_measured_minutes integer NOT NULL CHECK (rpo_measured_minutes >= 0),
            passed boolean NOT NULL,
            backup_source text,
            evidence_ref text,
            notes text,
            executed_by text,
            executed_at timestamptz NOT NULL DEFAULT now(),
            created_at timestamptz NOT NULL DEFAULT now()
        );

        CREATE INDEX IF NOT EXISTS ix_dr_drill_evidence_asset_exec
            ON public.dr_drill_evidence (asset_id, executed_at DESC);

        CREATE INDEX IF NOT EXISTS ix_dr_drill_evidence_asset_name_exec
            ON public.dr_drill_evidence (asset_name, executed_at DESC);

        COMMENT ON TABLE public.dr_drill_evidence IS
            'Registro auditable de simulacros reales de restauración, PITR y failover frente a objetivos RTO y RPO (ISO 27001 A.8.13/A.5.30).';
        COMMENT ON COLUMN public.dr_drill_evidence.drill_type IS
            'Tipo de simulacro ejecutado: restore_test, pitr_drill o failover_drill.';
        COMMENT ON COLUMN public.dr_drill_evidence.rto_target_minutes IS
            'Objetivo máximo acordado de tiempo de recuperación (RTO) en minutos.';
        COMMENT ON COLUMN public.dr_drill_evidence.rto_measured_minutes IS
            'Tiempo real medido durante el simulacro hasta disponibilidad verificada, en minutos.';
        COMMENT ON COLUMN public.dr_drill_evidence.rpo_target_minutes IS
            'Objetivo máximo de pérdida de datos aceptable (RPO) en minutos.';
        COMMENT ON COLUMN public.dr_drill_evidence.rpo_measured_minutes IS
            'Ventana real de datos no recuperados observada durante el simulacro, en minutos.';
        COMMENT ON COLUMN public.dr_drill_evidence.passed IS
            'True solo si rto_measured_minutes <= rto_target_minutes y rpo_measured_minutes <= rpo_target_minutes con integridad verificada.';
        COMMENT ON COLUMN public.dr_drill_evidence.executed_at IS
            'Fecha y hora UTC en que se ejecutó y verificó el simulacro de recuperación.';
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE IF EXISTS public.dr_drill_evidence;
        """
    )
