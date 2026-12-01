package corpus.model;

import javax.persistence.Entity;
import javax.persistence.Id;

@Entity
public class Tramite {
    @Id
    private Long id;
    private String estatus;
}
