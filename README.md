# CASM SOAR

**Laboratorio di monitoraggio dei servizi di rete e risposta automatizzata ad anomalie controllate.**

Ho sviluppato CASM SOAR per il corso di Reti di Calcolatori del Corso di Laurea in Informatica, Scienza e Tecnologia dell'Università di Urbino. L'obiettivo è verificare come rilevare cambiamenti nei servizi raggiungibili di una rete, confrontarli con una configurazione iniziale (*baseline*) e, solo per alcuni casi previsti, applicare una risposta automatica seguita da una nuova misura.

Il progetto è un **prototipo sperimentale per un ambiente isolato**, non un sistema SOAR pronto per l'impiego in una rete aziendale.

## Componenti

| Componente | Funzione |
| --- | --- |
| **Docker** | Cinque server di laboratorio con ruoli distinti |
| **Nmap** | Scoperta degli host e scansione TCP, identificazione dei servizi e `http-title` |
| **Python** | Orchestrazione, confronto con la baseline, regole per ruolo e playbook |
| **IVRE / MongoDB** | Conservazione e consultazione delle acquisizioni storiche |
| **Zeek** | Osservazione passiva delle comunicazioni su `docker0` |
| **IVRE Flow** | Consultazione dei flussi importati dai log Zeek |

La rete di laboratorio utilizza il bridge Docker, con scoperta nel prefisso `172.17.0.0/24`. I server della configurazione di riferimento sono `server_web` (80), `server_db` (3306), `server_redis` (6379), `server_ftp` (21) e `server_smtp` (1025, 8025).

## Screenshot del laboratorio

Le immagini seguenti sono acquisite durante gli esperimenti nel laboratorio virtuale. Le schermate IVRE possono mostrare informazioni provenienti da scansioni di momenti diversi: la vista aggregata non rappresenta necessariamente lo stato corrente dei container.

### Host, servizi e prodotti in IVRE

![Dashboard IVRE: host e prodotti rilevati nella rete di laboratorio](docs/images/01_ivre_prodotti.png)

*La dashboard riunisce le informazioni archiviate dalle scansioni Nmap, inclusi i risultati delle prove con host aggiuntivi.*

### Comunicazioni osservate con Zeek e IVRE Flow

![IVRE Flow: grafo delle comunicazioni tra client e server Docker](docs/images/02_ivre_flow.png)

*Grafo di IVRE Flow dopo l'importazione dei log Zeek: sette flussi aggregati, cinque server e un client. I flussi non coincidono con il numero delle connessioni individuali.*

### Scenario S05: intervento del playbook

![S05: terminale dell'orchestratore e risposta automatica sulla porta TCP 8888](docs/images/03_s05_playbook.png)

*Il monitor rileva il listener HTTP inatteso sulla TCP/8888 e registra l'intervento previsto dal playbook.*

### Scenario S05: verifica tramite acquisizioni IVRE

![S05: confronto tra acquisizione incidente e verifica della porta TCP 8888](docs/images/04_s05_verifica.png)

*Il confronto storico documenta la porta `open` nell'incidente e `closed` nella post-verifica. I record sono acquisizioni distinte.*

## Un risultato verificato: S05

Durante la prova S05 viene avviato un servizio HTTP non autorizzato sulla TCP/8888 del server Web. L'orchestratore rileva l'apertura rispetto alla baseline, identifica `SimpleHTTPServer 0.6`, termina il listener di prova e verifica nuovamente la porta.

| Acquisizione (21 novembre 2026, UTC) | Porta | Stato |
| --- | --- | --- |
| Scansione dell'incidente, 15:39:39 | TCP/8888 | `open` |
| Post-verifica mirata, 15:39:46 | TCP/8888 | `closed` |

I due stati appartengono a **scansioni IVRE distinte**. La scheda aggregata di un host può conservare osservazioni precedenti e non equivale allo stato attuale della rete. [Dettagli della prova](docs/s05.md).

Altri casi verificati includono l'arresto di un container Redis non autorizzato (S02), l'osservazione di traffico UDP/53 tramite Zeek e IVRE Flow (S03) e il rilevamento di un titolo HTTP modificato con escalation manuale (S09).

## Dove eseguire i comandi

Il codice è nella sottocartella `CASM_SOAR/` del repository. Dopo aver clonato il progetto, entrare nella cartella prima di eseguire test o script:

```bash
git clone https://github.com/EltiDyrmishi/CASM-SOAR.git
cd CASM-SOAR/CASM_SOAR
```

Il repository è inizialmente privato: il clone funziona soltanto per chi ha accesso.

## Eseguire i test offline

Richiede Python 3.10 o successivo; non servono container in esecuzione:

```bash
python3 -m unittest discover -s tests -v
```

La suite comprende **38 test**. Usa dati XML e log di esempio, simulando le dipendenze esterne dove necessario. Il superamento dei test offline non sostituisce una prova d'integrazione sul laboratorio Docker.

## Preparare il laboratorio

**Usare esclusivamente una VM dedicata e isolata**, preferibilmente Kali Linux, con Docker Engine, Docker Compose, Nmap e Python 3 installati. Gli script creano servizi pensati per simulazioni e non devono essere eseguiti su server di produzione o reti condivise.

Dalla cartella del progetto, predisporre le password locali senza scriverle nel codice sorgente:

```bash
read -rsp 'Password locale MariaDB: ' CASM_MARIADB_ROOT_PASSWORD
printf '\n'
read -rsp 'Password locale FTP: ' CASM_FTP_PASSWORD
printf '\n'
export CASM_MARIADB_ROOT_PASSWORD CASM_FTP_PASSWORD
sudo --preserve-env=CASM_MARIADB_ROOT_PASSWORD,CASM_FTP_PASSWORD bash setup_network.sh start
unset CASM_MARIADB_ROOT_PASSWORD CASM_FTP_PASSWORD

sudo docker compose -f docker-compose-ivre.yml up -d
```

Le credenziali vengono richieste soltanto se occorre creare i relativi container. La dashboard IVRE è raggiungibile **dalla VM** su `http://localhost:8081`. Prima di proseguire è necessario attendere che i servizi e il backend siano pronti.

Controllare il laboratorio:

```bash
sudo bash setup_network.sh --status
sudo python3 threat_simulator.py check
```

Se necessario, preparare gli strumenti dimostrativi nel container Web:

```bash
sudo python3 threat_simulator.py prep
```

**Solo al primo avvio del laboratorio**, dopo avere verificato la presenza dei cinque server e le porte attese, acquisire la baseline:

```bash
sudo python3 orchestrator.py --baseline
```

La baseline è il riferimento delle scansioni successive: **non ricrearla durante le prove**. Eseguire quindi un ciclo senza risposta automatica:

```bash
sudo python3 orchestrator.py --once --observe-only
```

## Simulare uno scenario

Il simulatore elenca i 14 scenari disponibili:

```bash
sudo python3 threat_simulator.py list
```

Esempio controllato con la prova S05, **soltanto nella VM di laboratorio**:

```bash
sudo python3 threat_simulator.py 5
sudo python3 orchestrator.py --once --observe-only
sudo python3 orchestrator.py --once
sudo python3 threat_simulator.py cleanup
```

La prima esecuzione dell'orchestratore osserva l'evento senza intervenire; la seconda può applicare il playbook previsto. Il comando `cleanup` ripristina gli artefatti della simulazione e non deve essere confuso con una risposta SOAR automatica. Le acquisizioni dei nuovi cicli vengono salvate in `runs/`.

## Limiti

Il monitoraggio attivo ordinario riguarda principalmente le porte TCP 1–10000 e alcune informazioni HTTP. I log Zeek sono usati per osservazione e consultazione, ma **non** alimentano direttamente le decisioni automatiche dei playbook. Le anomalie locali, come consumi CPU o file di prova, non rientrano nella stessa copertura.

## Struttura del repository

- `orchestrator.py`: ciclo di monitoraggio e gestione degli eventi
- `casm_analysis.py`: confronto tra acquisizioni
- `ivre_casm.py`: importazione e consultazione IVRE
- `zeek_observer.py`: lettura dei log Zeek
- `threat_simulator.py`: scenari controllati
- `setup_network.sh` e `docker-compose-ivre.yml`: ambiente Docker
- `tests/` e `zeek-logs/`: test offline e dati campione
- `docs/`: documentazione delle prove

Il repository non include i volumi MongoDB, le scansioni storiche complete, i file generati in `runs/` o le credenziali della VM.
