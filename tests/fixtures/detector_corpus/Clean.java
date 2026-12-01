package corpus.clean;

import javax.persistence.Entity;
import javax.persistence.Id;
import javax.persistence.Version;

/** Entidad con control de concurrencia optimista: no debe producir hallazgos. */
@Entity
public class Clean {
    @Id
    private java.util.UUID id;
    @Version
    private Long version;
    private String descripcion;
}
