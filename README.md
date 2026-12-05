# Log Analyzer (v0.3.0)

Webapp di Group 39 per l'analisi del traffico di rete multi-host e network-level con motore di rilevamento ibrido (regole comportamentali + doppio modello Isolation Forest) e persistenza su PostgreSQL.

## Requisiti

- Docker Desktop installato e in esecuzione (oppure Docker Engine con plugin Docker Compose).
- Git.

## Primo avvio con Docker Compose

Dalla cartella principale del progetto, creare il file `.env` a partire da `.env.example` soltanto se non esiste già.

### Windows PowerShell

```powershell
Copy-Item .env.example .env
```

### Git Bash / macOS / Linux

```bash
cp .env.example .env
```

Prima del primo avvio, impostare le credenziali del database in `.env`, sostituendo la password di esempio con una password propria. Il file `.env` non deve essere tracciato su Git.

Avviare quindi i servizi (comando valido su tutti i sistemi):

```bash
docker compose up -d --build
```

## Servizi esposti

| Servizio | Tecnologia | Indirizzo |
| --- | --- | --- |
| Dashboard Web | Nginx + React build | http://localhost:5173 |
| Backend API | FastAPI + Zeek 9.0.2 | http://localhost:8000/api/health |
| Documentazione OpenAPI | Swagger UI | http://localhost:8000/docs |
| Database | PostgreSQL 17 | `db:5432` (rete Docker interna, senza porta pubblicata) |

La dashboard mostra lo stato della comunicazione tra frontend, backend e PostgreSQL.

## Architettura

- **Frontend:** React + Vite per lo sviluppo, build React servita da Nginx sulla porta 5173. Le richieste `/api` sono inoltrate al backend.
- **Backend:** FastAPI sulla porta 8000, con Zeek CLI per la conversione delle catture e Analysis Layer per il rilevamento delle anomalie.
- **Analysis Layer:** parsing, normalizzazione, estrazione delle feature, rilevamento comportamentale e statistico, correlazione ibrida.
- **Database:** PostgreSQL 17, accessibile dai servizi autorizzati all'interno della rete Docker.

## Formati supportati e flusso di analisi

- **Zeek `conn.log` JSON Lines (`.log`, `.json`):** un oggetto JSON per riga.
- **Catture Wireshark (`.pcap`, `.pcapng`):** convertite automaticamente lato backend tramite Zeek CLI in una directory temporanea isolata, prima della pipeline di analisi. Il comando di conversione è:

  ```bash
  zeek -C -r <file> LogAscii::use_json=T
  ```

- **Configurazione subnet locali:** l'utente dichiara una o più subnet monitorate in formato CIDR (ad esempio `192.168.1.0/24` oppure `192.0.2.0/24`). Il sistema separa il traffico host-outbound, host-inbound e network e aggrega le connessioni in finestre temporali di 60 secondi.

## Pipeline di rilevamento ibrido

### 1. Parser e normalizzazione

Il parser valida e normalizza indirizzi IPv4/IPv6, porte, protocolli (`tcp`, `udp`, `icmp`), byte e stati delle connessioni (`conn_state`). Gli eventi normalizzati vengono aggregati nelle finestre temporali per l'estrazione delle feature.

### 2. Regole comportamentali

| ID | Regola |
| --- | --- |
| BR-001 | Possibile Port Scan |
| BR-002 | Volume di connessioni elevato |

### 3. Modelli Isolation Forest

Il sistema utilizza due modelli distinti: uno per il traffico host-outbound e uno per il traffico network-level.

**Modelli attivi di default nell'endpoint `/api/analyze` (v1):**

- `backend/models/host_outbound_iforest.joblib`
- `backend/models/network_iforest.joblib`

**Modelli sperimentali (v2):**

- `backend/models/host_outbound_iforest_v2.joblib`
- `backend/models/network_iforest_v2.joblib`

I modelli v2 sono disponibili per benchmark e confronti offline tramite `backend/validation/compare_v1_v2.py` (`python -m backend.validation.compare_v1_v2`) e non sono attivi di default nell'endpoint `/api/analyze`.

### 4. Correlazione ibrida e persistenza

La correlazione ibrida unifica le evidenze prodotte dai detector nella stessa finestra temporale e nello stesso ambito di analisi. Il backend utilizza identificativi deterministici basati sul contenuto (SHA-1/SHA-256) e conserva le informazioni sulla versione del modello.

I log e gli alert selezionati vengono salvati in PostgreSQL nelle tabelle `saved_logs` e `saved_alerts`; le informazioni strutturate di dettaglio degli alert sono conservate nella colonna `details` di tipo JSONB.

Una segnalazione statistica o comportamentale indica un evento da approfondire e non costituisce, da sola, la conferma di un attacco.

## Limiti operativi e benchmark NFR

| Parametro | Valore | Configurazione |
| --- | --- | --- |
| Limite upload lato server | 150 MB per richiesta | `MAX_UPLOAD_SIZE_MB` |
| Timeout conversione Zeek | 90 s per cattura PCAP/PCAPNG | Timeout della conversione |
| Concorrenza analisi | Massimo 2 elaborazioni simultanee | `MAX_CONCURRENT_ANALYSES` |

Le elaborazioni vengono eseguite in thread separati per non bloccare l'event loop di FastAPI.

### Prestazioni HTTP end-to-end

Misurazioni effettuate lungo il percorso Nginx → FastAPI → Analysis Layer, con cinque ripetizioni e utilizzo di `validation_fixtures/test_conn.log` come riferimento per il benchmark.

| Eventi | Tempo mediano | Tempo massimo |
| ---: | ---: | ---: |
| 1.025 | 0,180 s | 0,191 s |
| 10.041 | 0,592 s | 0,659 s |

Le misurazioni si riferiscono alla configurazione sottoposta al benchmark HTTP. Non includono una verifica delle prestazioni di conversione PCAP/PCAPNG o della modalità real-time.

## Esecuzione dei test automatici

Con i container attivi (`docker compose up -d --build`), eseguire l'intera suite di test unitari, calibrazione, parser, metriche, PCAP e integrazione API/DB:

```bash
docker compose exec backend python -m unittest discover -s tests -t . -p "test_*.py" -v
```

La suite di riferimento della release v0.3.0 comprende 100 test. Il numero effettivo può aumentare nelle revisioni successive.

Per verificare la versione di Zeek installata nel container backend:

```bash
docker compose exec backend zeek --version
```

## Comandi utili Docker

```bash
# Stato dei container
docker compose ps

# Log in tempo reale del backend
docker compose logs -f backend

# Arresto dei container (mantiene i dati su PostgreSQL)
docker compose down
```

`docker compose down` ferma i container **senza eliminare i dati** del database. Invece `docker compose down -v` elimina anche il volume dei dati: usare solo quando si vuole cancellare il database locale.

## Collaborazione con GitHub

Il progetto utilizza un repository Git condiviso. Non eseguire nuovamente `git init` o `git remote add origin` se il repository è già configurato.

Gli altri membri del gruppo possono clonare il repository:

```bash
git clone https://github.com/MikeTheBoi666/Progetto_SADP.git
cd Progetto_SADP
git switch dev
```

Creare il file `.env`, configurare le credenziali e avviare Docker Compose seguendo le istruzioni della sezione **Primo avvio con Docker Compose**.

Per collaborare sulla branch `dev`, verificare lo stato del repository e aggiungere soltanto i file pertinenti alle modifiche effettuate. Ad esempio, per aggiornare il README:

```bash
git switch dev
git status
git add README.md
git commit -m "Update project documentation for v0.3.0"
git pull --rebase origin dev
git push origin dev
```

Condividere su GitHub **codice, Dockerfile, compose.yaml, README, .env.example, test e fixture autorizzate**, ma non `.env`, credenziali, catture o log reali contenenti dati sensibili. Evitare di caricare dataset grezzi e report locali non necessari. Ogni sviluppatore avrà il proprio database locale, perché il volume Docker non viene condiviso tramite Git.

## Stato attuale e sviluppi successivi

La versione v0.3.0 supporta l'analisi batch di log di connessione e catture di rete, il rilevamento ibrido, la consultazione dello storico e il salvataggio selettivo dei risultati.

L'acquisizione del traffico del computer host non avviene automaticamente solo perché Docker è attivo: per l'acquisizione real-time servirà un collector locale o una sorgente di eventi autorizzata. L'elaborazione real-time e il relativo benchmark N01 restano attività successive. Il supporto a log applicativi HTTP/DNS/TLS distinti da `conn.log` costituisce una possibile estensione.

## Sicurezza

**Solo esecuzione locale e didattica:** le impostazioni non sono pensate per un deployment pubblico. Mancano autenticazione utente, HTTPS/TLS, secret manager e hardening necessari per l'esposizione su una rete pubblica. Utilizzare esclusivamente log e catture raccolti con le opportune autorizzazioni.
