"""Tokens de API por persona (ADR-0026): reemplazan al único token de servicio para scripts y agentes.

Solo se guarda el hash SHA-256 del token (se muestra una vez al crearlo). El token actúa con el rol que su dueño tenía al crearlo
(nunca mayor) y con el alcance de datos del dueño; caduca, se revoca al instante y no puede crear ni revocar tokens.
"""
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        CREATE TABLE IF NOT EXISTS public.api_tokens (
            id uuid PRIMARY KEY DEFAULT uuidv7(),
            name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
            token_hash text NOT NULL UNIQUE,
            token_prefix text NOT NULL,
            owner text NOT NULL,
            role text NOT NULL CHECK (role IN ('Viewer', 'Auditor', 'Analyst', 'Admin')),
            created_by text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            expires_at timestamptz NOT NULL,
            last_used_at timestamptz,
            revoked_at timestamptz,
            revoked_by text,
            CHECK (expires_at > created_at)
        );
        COMMENT ON TABLE public.api_tokens IS
            'Tokens de API por persona para scripts y agentes (ADR-0026). Solo se guarda el hash; actúan con el rol (tope) y el alcance de su dueño.';
        COMMENT ON COLUMN public.api_tokens.token_hash IS 'SHA-256 hexadecimal del token completo; el token en claro no se guarda.';
        COMMENT ON COLUMN public.api_tokens.token_prefix IS 'Primeros caracteres del token, solo para reconocerlo en la lista.';
        COMMENT ON COLUMN public.api_tokens.owner IS 'preferred_username (o correo) de quien lo creó; su alcance de datos aplica al token.';
        COMMENT ON COLUMN public.api_tokens.role IS 'Rol con el que actúa: nunca mayor que el del dueño al crearlo.';
        COMMENT ON COLUMN public.api_tokens.last_used_at IS 'Último uso, con resolución de un minuto.';
        CREATE INDEX IF NOT EXISTS idx_api_tokens_owner ON public.api_tokens (lower(owner));
    """)


def downgrade():
    op.execute("DROP TABLE IF EXISTS public.api_tokens;")
