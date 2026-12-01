CREATE TABLE solicitante (
    id serial PRIMARY KEY,
    curp varchar(18),
    nombre text,
    correo varchar(100),
    numero_tarjeta varchar(19),
    monto float,
    creado timestamp
);
CREATE TABLE sin_llave (clave text, valor text);
