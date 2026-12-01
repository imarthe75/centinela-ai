"""Clasificación de columnas con datos personales, solo por metadatos (ADR-0026).

Idea tomada del detector de PII de auto-ontology: reglas primero, sobre el nombre de la columna y de su tabla, sin leer nunca valores. La
implementación y los patrones son propios: español de México (CURP, RFC, NSS, clave de elector, CLABE…) además de inglés, y las
categorías sensibles de la LFPDPPP (salud, origen étnico, creencias, preferencia sexual, afiliación, biométricos).

Decisión por columna:
  PII        la columna es un dato personal (`category`; `sensitive` si es dato sensible de la LFPDPPP)
  NOT_PII    la regla reconoce un campo de negocio que parece personal y no lo es (`nombre_archivo`)
  REVIEW     ninguna regla decide: NO se marca. (auto-ontology trata la duda como PII porque enmascara; aquí marcar de más inundaría los
             informes con falsos positivos, así que la duda queda como «sin evaluar», nunca como «sin datos personales»)

Una regla de nombre completo exige que el nombre ENTERO de la columna coincida (con prefijos de rol opcionales: `correo_contacto`), para
que `email_enviado` o `telefono_soporte_id` no se marquen por contener la palabra.
"""
import re
import unicodedata
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

PII, NOT_PII, REVIEW = "PII", "NOT_PII", "REVIEW"


@dataclass(frozen=True)
class Decision:
    status: str
    category: Optional[str]
    confidence: float
    reason: str
    sensitive: bool = False


def normalize(value: Optional[str]) -> str:
    """Identificador SQL → palabras en minúscula sin acentos: `Fecha_Nacimiento` → `fecha nacimiento`."""
    if not value:
        return ""
    text = re.sub(r"([a-z])([A-Z])", r"\1 \2", unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode())
    text = re.sub(r"(?<=[a-z])(?=\d)|(?<=\d)(?=[a-z])", " ", text.lower())      # telefono1 → telefono 1
    return " ".join(re.sub(r"[^a-z0-9]+", " ", text).split())


_ROLE_PREFIX = (r"(?:(?:personal|principal|secundari[oa]|alterno|alterna|particular|laboral|oficial|contacto|usuario|cliente|empleado|trabajador|"
                r"ciudadano|solicitante|beneficiario|paciente|titular|tutor|representante|persona|home|work|customer|employee|user|primary|billing)\s)*")


_ROLE_SUFFIX = r"(?:\s(?:personal|principal|secundari[oa]|alterno|alterna|particular|laboral|oficial|institucional|contacto|trabajo|casa|\\d))*"


def _full(words: str, prefixed: bool = True) -> "re.Pattern[str]":
    return re.compile(r"^" + (_ROLE_PREFIX if prefixed else "") + r"(?:" + words + r")" + (_ROLE_SUFFIX if prefixed else "") + r"$")


# (patrón, categoría, sensible)  — válidas en cualquier tabla
_DIRECT: List[Tuple["re.Pattern[str]", str, bool]] = [
    (_full(r"curp|clave unica registro poblacion"), "government_id", False),
    (_full(r"rfc|registro federal contribuyentes|tax id|taxpayer id"), "government_id", False),
    (_full(r"nss|numero seguro social|imss|social security( number)?|ssn"), "government_id", False),
    (_full(r"clave elector|credencial elector|ine|cic|ocr|folio ine"), "government_id", False),
    (_full(r"pasaporte|numero pasaporte|passport( number)?|licencia conducir|numero licencia|drivers? license|cedula profesional|national id|dni"), "government_id", False),
    (_full(r"correo|correo electronico|email|e mail|email address|mail"), "email_address", False),
    (_full(r"telefono|numero telefono|celular|movil|telefono celular|tel|fax|phone( number)?|mobile( phone| number)?|cell phone"), "phone_number", False),
    (_full(r"fecha nacimiento|fecha de nacimiento|fec nacimiento|nacimiento|dob|birth date|birthdate|date of birth"), "date_of_birth", False),
    (_full(r"numero tarjeta|tarjeta|tarjeta credito|tarjeta debito|numero de tarjeta|card number|credit card|debit card|pan|cvv|cvc"), "payment_card", False),
    (_full(r"clabe|clabe interbancaria|cuenta bancaria|numero cuenta bancaria|cuenta clabe|bank account( number)?|iban|swift( code)?"), "banking", False),
    (_full(r"contrasena|password|passwd|pwd|clave acceso|passcode|pin"), "credential", False),
    (_full(r"huella dactilar|biometrico|datos biometricos|iris|rostro|biometric|face print|retina scan|fingerprint scan"), "biometric", True),
    (_full(r"direccion ip|ip address|ip|mac address|mac"), "online_identifier", False),
    (_full(r"diagnostico|enfermedad|padecimiento|discapacidad|tipo sangre|alergias?|medicamentos?|historial clinico|expediente clinico|embarazo|"
           r"estado salud|condicion medica|health condition|diagnosis|disability|medical history"), "health", True),
    (_full(r"religion|origen etnico|etnia|raza|lengua indigena|pueblo indigena|preferencia sexual|orientacion sexual|afiliacion politica|"
           r"afiliacion sindical|ideologia|opinion politica|ethnicity|religion belief|sexual orientation|political affiliation"), "sensitive_belief_origin", True),
]

# solo cuando la tabla representa personas
_CONDITIONAL: List[Tuple["re.Pattern[str]", str, bool]] = [
    (_full(r"nombre|nombres|nombre completo|primer apellido|segundo apellido|apellido paterno|apellido materno|apellidos|apellido|"
           r"first name|last name|full name|middle name|maiden name", prefixed=False), "person_name", False),
    (_full(r"domicilio|direccion|calle|colonia|codigo postal|cp|numero exterior|numero interior|postal code|zip code|street|address"), "postal_address", False),
    (_full(r"edad|sexo|genero|estado civil|nacionalidad|age|gender|sex|marital status", prefixed=False), "personal_attribute", False),
    (_full(r"salario|sueldo|ingreso|ingresos|percepcion|percepciones|salary|income|credit score", prefixed=False), "financial", False),
]

# campos de negocio que contienen una palabra personal pero no son datos personales
_NOT_PII = re.compile(r"^(?:nombre (?:archivo|tabla|rol|perfil|estado|municipio|entidad|modulo|sistema|servidor|esquema|documento|catalogo|campo|reporte|programa|puesto|area)|"
                      r"(?:created|updated|creado|modificado) (?:at|by|por)|fecha (?:creacion|modificacion|actualizacion|alta|baja)|"
                      r"correo (?:enviado|notificacion|plantilla)|telefono soporte|tipo (?:correo|telefono|sangre|direccion)|"
                      r"estatus correo|ultimo cambio password|password (?:changed at|expires at|policy))$")

_PERSON_NOUNS = ("persona|personas|usuario|usuarios|cliente|clientes|empleado|empleados|trabajador|trabajadores|ciudadano|ciudadanos|solicitante|"
                 "solicitantes|beneficiario|beneficiarios|paciente|pacientes|alumno|alumnos|estudiante|estudiantes|contacto|contactos|contribuyente|"
                 "contribuyentes|servidor publico|servidores publicos|propietario|propietarios|titular|titulares|derechohabiente|derechohabientes|"
                 "tutor|tutores|representante|representantes|asesor|asesores|aspirante|aspirantes|candidato|candidatos|visitante|visitantes|"
                 "customer|customers|client|clients|employee|employees|patient|patients|person|people|user|users|member|members|applicant|applicants")
_PERSON_TABLE = re.compile(r"^(?:(?:ct|cat|tbl|tb|dim|mst|ms)\s)?(?:" + _PERSON_NOUNS + r")(?:\s(?:fisica|fisicas|datos|personales|perfil|detalle|info|informacion|generales))*$")


def is_person_table(table: Optional[str]) -> bool:
    name = normalize((table or "").split(".")[-1])
    return bool(_PERSON_TABLE.match(name))


def classify_column(table: Optional[str], column: str, comment: Optional[str] = None) -> Decision:
    """Decide una columna por su nombre y el de su tabla. `comment` (el COMMENT ON COLUMN) solo se usa para reconocer una clasificación
    ya declarada: `classification_declared(comment)`."""
    col = normalize(column)
    if not col:
        return Decision(REVIEW, None, 0.0, "nombre de columna vacío")
    if _NOT_PII.match(col):
        return Decision(NOT_PII, None, 0.95, "campo de negocio que no es dato personal")
    for rx, cat, sensitive in _DIRECT:
        if rx.match(col):
            return Decision(PII, cat, 0.97, f"el nombre de la columna corresponde a «{cat}»", sensitive)
    for rx, cat, sensitive in _CONDITIONAL:
        if rx.match(col):
            if is_person_table(table):
                return Decision(PII, cat, 0.92, f"«{cat}» en una tabla que representa personas", sensitive)
            return Decision(REVIEW, None, 0.0, f"«{cat}» en una tabla que no es claramente de personas: requiere revisión")
    return Decision(REVIEW, None, 0.0, "ninguna regla decide")


_DECLARED = re.compile(r"(dato[s]? personal(?:es)?|\bpii\b|sensible|clasificaci[oó]n|clasificad[oa]|confidencial|lfpdppp|privacidad|protecci[oó]n de datos)", re.IGNORECASE)


def classification_declared(comment: Optional[str]) -> bool:
    """True cuando el COMMENT ON COLUMN ya dice que es un dato personal o cómo se clasifica."""
    return bool(comment and _DECLARED.search(comment))


_PROTECTED_NAME = re.compile(r"(token|hash|cifrad|encrypt|enc\b|mask|enmascar|ultimos|last4|last 4|tokeniz)", re.IGNORECASE)


def looks_protected(column: str, sql_type: Optional[str]) -> bool:
    """Evidencia en el propio esquema de que el valor no se guarda en claro: tipo binario, o nombre que dice token/hash/cifrado."""
    t = (sql_type or "").lower()
    return t.startswith("bytea") or bool(_PROTECTED_NAME.search(normalize(column)))


def classify_many(columns: Iterable[Tuple[Optional[str], str, Optional[str]]]) -> List[Tuple[Tuple[Optional[str], str], Decision]]:
    return [((t, c), classify_column(t, c, cm)) for t, c, cm in columns]


def inventory_from_catalog(cur) -> List[dict]:
    """Inventario de columnas con datos personales de la base a la que apunta `cur`, leyendo SOLO `information_schema` y los comentarios
    (nunca valores). Cada elemento: esquema, tabla, columna, tipo, categoría, sensible, clasificada (hay COMMENT que lo declara)."""
    cur.execute("""
        SELECT c.table_schema, c.table_name, c.column_name, c.data_type,
               pg_catalog.col_description(format('%I.%I', c.table_schema, c.table_name)::regclass::oid, c.ordinal_position::int)
          FROM information_schema.columns c
          JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name AND t.table_type = 'BASE TABLE'
         WHERE c.table_schema NOT IN ('pg_catalog', 'information_schema') AND c.table_schema NOT LIKE 'pg_toast%'
         ORDER BY 1, 2, c.ordinal_position""")
    out = []
    for schema, table, column, dtype, comment in cur.fetchall():
        d = classify_column(table, column, comment)
        if d.status == PII:
            out.append({"schema": schema, "table": table, "column": column, "type": dtype, "category": d.category, "sensitive": d.sensitive,
                        "declared": classification_declared(comment), "protected": looks_protected(column, dtype)})
    return out
