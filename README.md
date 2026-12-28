# Log Analyzer — v1.0.0 release candidate

**Group 39 — Software Architecture and Pattern Design**

Applicazione web per l'analisi del traffico di rete a livello di singolo host e di rete, in modalità batch e real-time. Il sistema combina regole comportamentali e modelli Isolation Forest per rilevare anomalie nelle connessioni, correlare le evidenze e consentire il salvataggio selettivo dei risultati in PostgreSQL.

## Indice

- [Requisiti e installazione](#1-requisiti-e-installazione)
- [Analisi batch](#2-analisi-batch)
- [Monitoraggio real-time](#3-monitoraggio-real-time)
- [Storico dei risultati](#4-storico-dei-risultati)
- [Architettura e rilevamento](#5-architettura-e-rilevamento)
- [Test e benchmark](#6-test-e-benchmark)
- [Risoluzione dei problemi](#7-risoluzione-dei-problemi)
- [Arresto e collaborazione](#8-arresto-e-collaborazione)
- [Limiti e sicurezza](#9-limiti-e-sicurezza)
- [Evidenze di validazione](#10-evidenze-di-validazione)
- [Evoluzione del progetto](#11-evoluzione-del-progetto)

## 1. Requisiti e installazione

### Requisiti software

| Software | Utilizzo |
| --- | --- |
| Docker Desktop (Windows/macOS) o Docker Engine con Compose (Linux) | Esecuzione di frontend, backend, Zeek e PostgreSQL |
| Git | Clonazione e aggiornamento del repository |
| Browser web | Accesso alla dashboard |
| Python 3.12 su Windows (consigliato) | Agente locale per l'acquisizione real-time |
| Wireshark con Dumpcap e Npcap | Acquisizione dei pacchetti dalla scheda di rete Windows |

Python, Wireshark e Npcap sul sistema host sono necessari per la cattura automatica Windows, ma non per l'analisi batch tramite Docker. Non occorre installare manualmente Zeek, PostgreSQL o Node.js sull'host per utilizzare i container.

### 1.1 Clonazione del repository

Se il progetto non è già presente sul computer:

```bash
git clone https://github.com/MikeTheBoi666/Progetto_SADP.git
cd Progetto_SADP
git switch dev
```

La branch `dev` contiene le modifiche in sviluppo. Utilizzare la revisione concordata dal gruppo per la consegna. Per un repository già clonato, non ripetere `git init` o la configurazione del remote.

### 1.2 Configurazione dell'ambiente

Tutti i comandi seguenti partono dalla cartella principale del repository.

Creare `.env` a partire da `.env.example` soltanto se non esiste già.

Windows PowerShell:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

Git Bash / macOS / Linux:

```bash
[ -f .env ] || cp .env.example .env
```

Impostare le credenziali del database (`POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`) nel file `.env`, sostituendo la password di esempio con una password propria. Non pubblicare il file su Git.

Per riprodurre la configurazione validata, impostare inoltre (anche in un `.env` già esistente):

```dotenv
LOG_ANALYZER_ML_MODE=v3
LOG_ANALYZER_V3_CONFIG=development
LOG_ANALYZER_BR004=1
```

Compose e `.env.example` selezionano v3, profili Extended e BR-004 abilitata. Il real-time usa v3 e la checkbox BR-004, inizialmente selezionata; i client API devono inviare esplicitamente `enable_br004=true` per riprodurre questa configurazione. Il profilo `baseline` e BR-004 disabilitata rimangono opzioni sperimentali di confronto. Gli script standalone possono avere default diversi.

Prima dell'avvio verificare che `backend/models/` contenga gli artefatti v3 autorizzati e coerenti tra loro:

```text
backend/models/
├── host_outbound_iforest_v3_extended.joblib
├── network_iforest_v3_extended.joblib
└── iforest_v3_development.json
```

Utilizzare gli artefatti forniti dal gruppo. La configurazione selezionata deve corrispondere agli hash dei modelli, senza rinominarli o sostituirli arbitrariamente. Il backend usa scikit-learn 1.7.2. Per l'eventuale modalità batch v1 occorrono anche i due modelli v1 indicati nella sezione 5.

### 1.3 Primo avvio dei container

Avviare Docker Desktop, se si utilizza Windows/macOS, ed eseguire:

```bash
docker compose up -d --build
docker compose ps
```

Su Windows, se necessario, creare prima la directory condivisa per i log in modalità spool:

```powershell
New-Item -ItemType Directory -Force realtime_spool
```

Aprire la dashboard all'indirizzo **http://localhost:5173**.

| Servizio | Tecnologia | Indirizzo |
| --- | --- | --- |
| Dashboard | React + Nginx | http://localhost:5173 |
| Backend API | FastAPI + Zeek | http://localhost:8000 |
| Verifica stato | API e database | http://localhost:8000/api/health |
| Documentazione API | Swagger UI | http://localhost:8000/docs |
| Database | PostgreSQL 17 | `db:5432` (rete Docker interna) |

Le porte web sono pubblicate su loopback. Il database non ha una porta pubblicata sull'host.

Per gli avvii successivi è sufficiente:

```bash
docker compose up -d
```

Usare `--build` dopo modifiche al codice, ai Dockerfile o alle dipendenze. Non è necessario ricostruire i container a ogni utilizzo.

### 1.4 Configurazione iniziale dell'agente Windows (solo real-time automatico)

Questa procedura si effettua una sola volta, oppure dopo lo spostamento del repository o la sostituzione dell'agente. Installare Wireshark con Dumpcap e Npcap, se non già presenti. Mantenere attive le protezioni di Windows.

Da PowerShell, creare un ambiente Python locale se non esiste già:

```powershell
if (-not (Test-Path .venv\Scripts\python.exe)) { py -3.12 -m venv .venv }
.\.venv\Scripts\python.exe collector/install_windows_agent.py
```

Se si usa già il proprio ambiente virtuale attivo, è equivalente:

```powershell
python collector/install_windows_agent.py
```

Lo script registra l'agente tra i programmi avviati all'accesso dell'utente Windows e lo avvia nella sessione corrente. L'agente resta inattivo fino alla richiesta di cattura dalla dashboard; non è necessario avviarlo manualmente a ogni sessione. Il collector usa Python standard library e i programmi Docker e Dumpcap già installati.

In caso di aggiornamento dell'agente, arrestare prima il monitoraggio e terminare la vecchia istanza di `collector/windows_agent.py` (anche se avviata con `pythonw.exe`), poi eseguire nuovamente l'installer. Non terminare indiscriminatamente altri processi Python.

## 2. Analisi batch

La modalità batch consente di analizzare un file esistente senza avviare alcuna cattura live.

1. Aprire http://localhost:5173 e selezionare **Nuova analisi (Batch)**.
2. Indicare una o più subnet locali in formato CIDR, separate da virgola o punto e virgola. Esempio: `192.168.1.0/24`.
3. Selezionare o trascinare un file supportato nell'area di upload.
4. Attendere l'elaborazione automatica e consultare il riepilogo, gli alert e la tabella delle connessioni.
5. Aprire il dettaglio delle evidenze per comprendere la regola o il modello che ha generato una segnalazione.
6. Selezionare i log da conservare. Attivare **Includi tutti gli alert disponibili** soltanto se si desidera salvarli; premere **Salva selezionati**. Nessun salvataggio automatico al semplice upload.

### Formati supportati

| Formato | Descrizione |
| --- | --- |
| `.log`, `.json` | Zeek `conn.log` JSON Lines: un oggetto JSON per riga |
| `.pcap`, `.pcapng` | Catture di rete convertite automaticamente da Zeek sul backend |

Non è richiesto convertire manualmente i file Wireshark. Per riferimento, la conversione interna utilizza un comando equivalente a `zeek -C -r <file> LogAscii::use_json=T` in una directory temporanea isolata. I log DNS/HTTP/TLS separati e i log applicativi generici non costituiscono input della pipeline corrente.

Per una prima prova senza dati personali, usare `validation_fixtures/test_conn.log` con subnet `192.0.2.0/24` (dataset sintetico di 10.041 connessioni).

## 3. Monitoraggio real-time

La modalità real-time acquisisce record di connessione, aggiorna progressivamente le statistiche e genera alert alla chiusura delle finestre temporali. Il collector automatico Windows avvia Dumpcap sulla scheda selezionata e un processo Zeek in Docker, trasmettendo i metadati delle connessioni a FastAPI. Non richiede il salvataggio manuale di PCAP o `conn.log`.

### 3.1 Individuare la subnet

Su Windows, eseguire `ipconfig` oppure consultare le proprietà della scheda di rete. Ad esempio:

| Parametro | Esempio |
| --- | --- |
| IPv4 del PC | `192.168.1.16` |
| Maschera | `255.255.255.0` |
| Subnet CIDR | `192.168.1.0/24` |

Adattare i valori alla rete realmente utilizzata; non assumere che tutte le reti abbiano un prefisso `/24`.

### 3.2 Cattura automatica del singolo PC o della rete locale

Dopo aver configurato l'agente (sezione 1.4):

1. Avviare Docker Compose e aprire http://localhost:5173.
2. Selezionare **Monitoraggio Real-Time**.
3. Inserire le subnet da monitorare.
4. Selezionare **PC Windows (cattura automatica)** come sorgente dati.
5. Selezionare l'ambito di monitoraggio: **Singolo PC** oppure **Rete locale (traffico visibile)**. Per la rete locale confermare di essere autorizzati a monitorare le subnet indicate.
6. Selezionare l'interfaccia di cattura Windows (ad esempio Wi-Fi o Ethernet), verificando nome e IPv4. L'inventario aggiornato usa numeri progressivi propri dell'applicazione e il GUID della scheda: i numeri possono non coincidere con quelli di `dumpcap -D`. Le interfacce senza IPv4 sono utilizzabili nella modalità rete, ad esempio per un adattatore dedicato al mirroring.
7. Lasciare **BR-004 sperimentale** selezionata per riprodurre la configurazione validata; disattivarla soltanto per confronti espliciti.
8. Premere **Avvia monitoraggio** e autorizzare Npcap se Windows richiede l'elevazione. Non occorre digitare comandi per avviare la singola acquisizione.
9. Utilizzare normalmente la rete e consultare le statistiche, le connessioni e gli alert.
10. Premere **Arresta monitoraggio** per terminare la sessione. Salvare i record e gli alert desiderati prima di avviare una nuova sessione.

| Ambito | Filtro e visibilità |
| --- | --- |
| Singolo PC | Traffico IPv4 con almeno un endpoint corrispondente all'IP locale scelto; cattura non promiscua |
| Rete locale | Traffico IPv4 visibile con almeno un endpoint appartenente alle subnet selezionate; richiesta di modalità promiscua |

Nessun filtro sulle porte TCP/UDP è previsto nella configurazione corrente. L'agente seleziona la scheda fisica o virtuale Windows; `eth0` del container non rappresenta automaticamente la scheda Wi-Fi del PC.

**Visibilità multi-host:** per osservare anche le connessioni degli altri dispositivi occorre che i loro pacchetti raggiungano il sensore. Una normale connessione Wi-Fi o Ethernet non garantisce tale visibilità, anche se tutti gli host appartengono alla stessa subnet. Per una copertura più ampia occorre un punto di osservazione autorizzato (porta mirror/SPAN, TAP o sensore sul gateway). Il gateway può osservare il traffico che lo attraversa, non necessariamente gli scambi interni alla stessa LAN. L'applicazione non modifica la topologia della rete e non esegue scansioni per scoprire tutti gli IP.

### 3.3 Interpretare la dashboard

| Indicatore | Significato |
| --- | --- |
| Byte acquisiti | Dati PCAP letti da Dumpcap e inoltrati verso Zeek |
| Connessioni emesse da Zeek | Record di connessione selezionati per il flusso verso il backend |
| Eventi validi ricevuti | Record normalizzati dal parser |
| Eventi accettati | Eventi ammessi nelle finestre temporali |
| Eventi elaborati | Eventi delle finestre analizzate |
| Eventi in buffer | Eventi ancora in attesa di analisi |
| Eventi tardivi / timestamp futuri | Record fuori dalle finestre ammesse e scartati |
| Righe non valide | Record non accettati dal parser |
| Finestre chiuse | Finestre già analizzate |
| Alert ibridi | Segnalazioni correlate del motore di detection |

La dashboard aggiorna lo stato tramite polling HTTP, circa ogni secondo. Le finestre sono di 60 secondi, allineate in UTC, con tolleranza iniziale di 1 secondo per gli eventi tardivi. Zeek può emettere un record alla conclusione di una connessione o dopo un timeout: un aumento dei byte catturati non comporta necessariamente un aumento immediato dei record. Connessioni lunghe possono essere scartate perché tardive. Gli alert sono prodotti sulle finestre chiuse; quelli relativi alla chiusura anticipata allo stop sono contrassegnati come parziali.

La tabella **Connessioni della sessione** permette di consultare tutti i record validi, compresi quelli tardivi, in pagine da 50. La prima pagina mostra gli arrivi più recenti. Sulle altre pagine le righe rimangono ferme durante la lettura. Il contatore segnala le nuove connessioni e **Più recenti** riprende l’aggiornamento. Per raggiungere direttamente la prima connessione acquisita si usa **Più vecchie**.

Un archivio SQLite temporaneo nel backend conserva la sessione anche dopo lo stop e il ricaricamento del browser. Lo spazio necessario cresce con i record e dipende dallo spazio temporaneo disponibile nel container. Una nuova sessione o il riavvio del backend elimina l’archivio. Per conservare i dati occorre salvarli esplicitamente in PostgreSQL. **Seleziona tutti** riguarda tutte le pagine consultabili. Gli arrivi segnalati mentre si leggono le pagine precedenti restano esclusi fino al ritorno alla prima pagina. Le scelte manuali valgono finché la vista è aperta.

Il backend conserva fino a 500 alert e 120 finestre per sessione. Per terminare la cattura usare **Arresta monitoraggio**. La chiusura del browser lascia attiva la cattura.

Per i client esistenti, `GET /api/realtime/status` senza parametri restituisce ancora una breve anteprima degli ultimi 100 record. La dashboard richiede `?events_page=1` e riceve `event_page` con le righe, la pagina e il totale. Nelle richieste successive usa `events_until` e `events_session` per mantenere lo stesso insieme di record.

### 3.4 Sorgenti real-time alternative

| Sorgente | Utilizzo |
| --- | --- |
| Collector locale / replay HTTP | Riceve record JSON Lines da un collector autorizzato tramite API; utile anche per test riproducibili |
| File Zeek condiviso (spool) | Legge progressivamente nuove righe da `realtime_spool/conn.log`; avviare prima la sessione e non ruotare il file durante la prova |
| Zeek live nel container | Cattura sulle interfacce visibili al container, ad esempio `eth0`; non garantisce la visibilità della rete fisica Windows |

Per verificare il flusso API e dashboard senza utilizzare Npcap, selezionare **Collector locale / replay HTTP**, impostare `192.0.2.0/24`, avviare il monitoraggio e lanciare dalla root:

```powershell
python collector/realtime_collector.py replay --input validation_fixtures/test_conn.log --rate 50 --seconds 70
```

Il replay invia 3.500 connessioni sintetiche, con timestamp aggiornati. Non è una cattura fisica né una valutazione dell'accuratezza del rilevamento. Arrestare la sessione al termine.

## 4. Storico dei risultati

In batch e real-time, selezionare i record di interesse, scegliere eventualmente **Includi tutti gli alert disponibili** (inizialmente deselezionata) e utilizzare **Salva selezionati**. Gli alert disponibili possono essere salvati anche senza selezionare connessioni.

La scheda **Storico salvati** mostra i dati persistiti in PostgreSQL. L'azione di eliminazione richiede conferma e cancella i record e gli alert salvati. L'arresto ordinario di Docker non cancella il volume del database.

## 5. Architettura e rilevamento

```mermaid
flowchart TD
    A[File Zeek o PCAP] --> B[FastAPI batch]
    C[Interfaccia Windows] --> D[Dumpcap / Npcap]
    D --> E[Zeek in Docker]
    E --> F[API real-time e gestore sessione]
    G[Collector HTTP o file spool] --> F
    B --> H[Parser e normalizzazione]
    F --> H
    H --> I[Finestre e feature multi-host]
    I --> J[Regole comportamentali]
    I --> K[Isolation Forest host e network]
    J --> L[Correlazione ibrida]
    K --> L
    L --> M[Dashboard React]
    M -->|Salvataggio esplicito via API| N[(PostgreSQL)]
```

Il frontend React/Vite è servito da Nginx; le richieste `/api` sono inoltrate a FastAPI. Il backend gestisce upload, conversione, sessioni real-time e persistenza. L'Analysis Layer separa parsing, estrazione delle feature, detection e correlazione; in real-time i modelli sono caricati una sola volta per sessione e vengono elaborati soltanto gli eventi delle finestre aperte.

### 5.1 Regole e modelli

Il parser normalizza indirizzi IP, porte, protocolli, durata, byte e stati delle connessioni (`conn_state`). Il motore distingue traffico network-level, host-outbound e host-inbound. L'analisi statistica host è limitata al profilo outbound; le regole considerano gli ambiti pertinenti.

| ID | Regola |
| --- | --- |
| BR-001 | Possibile Port Scan |
| BR-002 | Volume di connessioni elevato |
| BR-004 | Rapporto elevato di connessioni TCP fallite (sperimentale, opzionale) |

La configurazione v3 usa due profili calibrati separatamente:

| Profilo | Modello |
| --- | --- |
| Host-outbound | `host_outbound_iforest_v3_extended.joblib` — 15 feature candidate |
| Network | `network_iforest_v3_extended.joblib` — 15 feature candidate |

La configurazione `iforest_v3_development.json` conserva le soglie selezionate sui dataset di sviluppo IoT-23 Capture 20 e 34 e gli hash dei modelli. `iforest_v3_calibration.json` conserva la calibrazione originale (host Core, network Extended) per rollback e confronti. I profili v1 (`host_outbound_iforest.joblib`, `network_iforest.joblib`) rimangono disponibili per compatibilità batch; i v2 (`host_outbound_iforest_v2.joblib`, `network_iforest_v2.joblib`) sono utilizzabili per confronti offline tramite `python -m backend.validation.compare_v1_v2`.

Gli alert statistici e comportamentali della stessa finestra e dello stesso ambito vengono correlati in un evento ibrido. L'anomaly score v3 rappresenta il margine positivo rispetto alla soglia calibrata; non è una probabilità di attacco. Gli alert conservano evidenze e informazioni sulla versione del modello. PostgreSQL contiene le tabelle `saved_logs` e `saved_alerts`, con i dettagli degli alert in JSONB. Gli identificativi favoriscono la deduplicazione dei salvataggi.

### Design pattern implementati

- **Adapter:** `backend/app/input_adapter.py` uniforma file PCAP/PCAPNG e JSONL attraverso `LogInput.prepare()`. La conversione Zeek rimane isolata.
- **Strategy:** `backend/app/analysis/detection/strategies.py` espone `DetectionStrategy.detect()`, con implementazioni legacy e v3. `HybridDetector` applica la stessa correlazione e le stesse regole in batch e real-time.
- Il servizio batch costituisce una facade funzionale; il manager real-time è condiviso per processo, senza imporre un Singleton a livello di classe. Il frontend usa polling, non Observer push.

Le sezioni [Evidenze di validazione](#10-evidenze-di-validazione) ed [Evoluzione del progetto](#11-evoluzione-del-progetto) documentano questa revisione. Conservare separatamente i dataset privati autorizzati; gli script di training e valutazione sono mantenuti.

### 5.2 API principali

| Metodo | Endpoint | Funzione |
| --- | --- | --- |
| GET | `/api/health` | Stato API e database |
| GET | `/api/info` | Informazioni applicative |
| POST | `/api/analyze` | Analisi batch multipart |
| GET | `/api/realtime/status` | Stato della sessione, statistiche e connessioni paginabili |
| POST | `/api/realtime/start` | Avvio sessione |
| POST | `/api/realtime/ingest` | Ricezione stream JSON Lines |
| POST | `/api/realtime/stop` | Arresto sessione |
| GET / POST / DELETE | `/api/logs` | Consultazione, salvataggio ed eliminazione storico |

Gli endpoint interni `/api/realtime/interfaces` e `/api/realtime/collector` coordinano l'agente Windows. Il collector trasmette l'identificativo della sessione con i record; consultare Swagger e gli script del repository per il contratto effettivo.

## 6. Test e benchmark

### 6.1 Test automatici

Con i container avviati e aggiornati:

```bash
docker compose exec -e LOG_ANALYZER_V3_CONFIG=baseline backend python -m unittest discover -s tests -t . -p "test_*.py" -v
```

Test mirati per il motore e le API real-time:

```bash
docker compose exec backend python -m unittest discover -s tests -t . -p "test_realtime_pipeline.py" -v
docker compose exec backend python -m unittest discover -s tests -t . -p "test_realtime_api.py" -v
```

Test dell'agente (Python locale) e del client HTTP (Node.js disponibile sull'host):

```powershell
python -m unittest discover -s collector -p "test_windows_agent.py" -v
node --test frontend/tests/realtimeApi.test.js
```

Verifica Zeek:

```bash
docker compose exec backend zeek --version
```

Sulla v0.5.1 sono stati dichiarati superati 215 test backend, 12 collector e 6 frontend (233 distinti). La suite backend viene eseguita con la configurazione baseline per le fixture storiche; il benchmark HTTP verifica il profilo development effettivo. I risultati unitari non sostituiscono le verifiche di acquisizione Npcap, streaming Zeek, API, database e dashboard sul sistema di destinazione. Eseguire la suite sulla revisione effettiva prima della consegna.

### 6.2 NFR e prestazioni misurate

| Parametro | Valore |
| --- | --- |
| Limite upload batch lato server | 150 MB (`MAX_UPLOAD_SIZE_MB`) |
| Timeout conversione Zeek batch | 90 s |
| Concorrenza analisi batch | 2 (`MAX_CONCURRENT_ANALYSES`) |
| Durata finestre | 60 s |

**Benchmark HTTP batch storico**, percorso Nginx → FastAPI → Analysis Layer, cinque ripetizioni nella configurazione sottoposta al test:

| Eventi | Tempo mediano | Tempo massimo |
| ---: | ---: | ---: |
| 1.025 | 0,180 s | 0,191 s |
| 10.041 | 0,592 s | 0,659 s |

Non comprende conversione PCAP/PCAPNG o real-time e non va attribuito automaticamente a tutte le versioni successive del motore.

**N01 — replay del motore real-time:** esito `PASS_ENGINE_REPLAY`, ottenuto con Python 3.12.16 e scikit-learn 1.7.2 in Docker (WSL2), usando i profili v3 calibrati e la fixture sintetica.

| Indicatore | Risultato |
| --- | ---: |
| Carico | 50 eventi/s per 600 s |
| Eventi elaborati | 30.000 / 30.000 |
| Finestre chiuse | 10 |
| Eventi persi, tardivi o non validi | 0 |
| Alert consegnati entro 5 s | 20 / 20 (100%; soglia N01: 95%) |
| Latenza massima dalla chiusura nominale | 1,134 s |
| Picco buffer | 3.050 eventi |
| Equivalenza batch per conteggi e chiavi degli alert | Verificata |

Il benchmark usa replay a frequenza controllata, con timestamp riscritti e ripetizione dei record. Misura il motore di analisi; non misura la latenza della cattura fisica, delle API, del database o del browser. Non fornisce metriche di accuratezza rispetto ad attacchi reali.

Riproduzione N01 (PowerShell):

```powershell
docker compose exec backend python -c "import app; from validation.benchmark_n01 import main; main()" --input /validation_fixtures/test_conn.log --subnet 192.0.2.0/24 --model-dir /app/models --rate 50 --duration-seconds 600 --output /tmp/n01_replay.json
New-Item -ItemType Directory -Force validation_results
docker compose cp backend:/tmp/n01_replay.json validation_results/n01_replay.json
```

Per il benchmark integrato attraverso il proxy HTTP del frontend, arrestare prima eventuali sessioni e configurare il batch con v3, development e BR-004 abilitata:

```powershell
python collector/benchmark_realtime_http.py --input validation_fixtures/test_conn.log --subnet 192.0.2.0/24 --via-frontend --output validation_results/n01_http.json
```

Il benchmark v0.5.1 autenticato ha ottenuto PASS: 30.000 eventi, 20/20 alert entro 5 s dalla chiusura della finestra, massimo 1,817 s. N02 HTTP v0.5.0: mediana 1,124 s per 10.000 eventi; N04: 9.500 validi e 500 righe scartate. Consultare [evidenze e limiti](#10-evidenze-di-validazione). Ripetere i test sul tag finale. Non sono inclusi rendering, cattura fisica o persistenza.

## 7. Risoluzione dei problemi

| Problema | Controllo |
| --- | --- |
| Dashboard non raggiungibile | Docker Desktop attivo, `docker compose ps`, porte 5173/8000 disponibili |
| Errore API/database | Verificare `/api/health`, credenziali `.env` e log del backend |
| Modello non disponibile / errore 503 | Verificare artefatti v3, calibrazione e volume `backend/models` |
| Agente Windows non connesso | Verificare che l'agente sia attivo; riavviarlo con l'installer se necessario |
| Interfaccia assente | Verificare lo stato della scheda Windows, Npcap e l'inventario; una scheda elencata può non essere supportata da Npcap |
| Byte acquisiti ma nessun record Zeek | Verificare terminazione delle connessioni, log dell'agente e avvio del container Zeek |
| Record Zeek ma nessun evento elaborato | Controllare subnet, eventi accettati/tardivi e chiusura delle finestre |
| Solo connessioni del PC in modalità rete | Verificare la visibilità fisica della scheda; stessa subnet non significa visibilità di tutti i flussi |
| Nessun alert | Verificare che esistano finestre chiuse; una sessione può non produrre anomalie |

Diagnostica PowerShell:

```powershell
docker compose logs --tail 100 backend
python -c "from collector.benchmark_realtime_http import call; import json; print(json.dumps(call('http://127.0.0.1:8000','/api/realtime/status'),indent=2))"
Get-Content .\collector\.collector-agent.log -Tail 80
```

Il file `.collector-agent.log` è disponibile quando l'agente è avviato in background. Non pubblicare il suo contenuto senza verificare eventuali dati sensibili.

### Richieste ripetute di autorizzazione Npcap

L'inventario aggiornato usa `Get-NetAdapter` e `Get-NetIPAddress`, evitando l'invocazione periodica di `dumpcap -D`. Se continuano a comparire richieste UAC, verificare che non sia ancora attiva una versione precedente dell'agente. Identificare i processi associati al progetto tramite Gestione attività o:

```powershell
Get-CimInstance Win32_Process |
    Where-Object { $_.Name -in @('python.exe','pythonw.exe') -and $_.CommandLine -match 'collector[\\/](windows_agent|realtime_collector)\.py' } |
    Select-Object ProcessId, Name, CommandLine
```

Arrestare la sessione e chiudere solo le istanze del collector identificate. Se Npcap è installato in modalità Admin-only e le richieste persistono, si può provare ad avviare una singola istanza dell'agente da PowerShell aperto come amministratore, nella root del repository:

```powershell
.\.venv\Scripts\python.exe collector/windows_agent.py
```

Lasciare aperto il terminale durante l'utilizzo. Questa è una soluzione alternativa da verificare sul sistema locale; non è garantita una singola richiesta UAC con tutte le configurazioni Windows/Npcap. Non disabilitare UAC o le protezioni del driver. Se si usa questa modalità, non lasciare contemporaneamente in esecuzione l'agente registrato all'accesso.

## 8. Arresto e collaborazione

Arrestare prima la cattura dalla dashboard. Poi, dalla root:

```bash
docker compose ps
docker compose down
```

`docker compose down` mantiene il volume PostgreSQL; `docker compose down -v` elimina anche i dati persistenti ed è da usare solo se si desidera cancellarli.

L'agente Windows rimane inattivo in attesa del prossimo avvio dell'applicazione. Per rimuovere l'avvio automatico:

```powershell
python collector/install_windows_agent.py --remove
```

Questo rimuove il collegamento di avvio, ma non termina l'istanza corrente: chiuderla dopo aver arrestato la sessione.

Per contribuire al repository condiviso sulla branch `dev`, selezionare i file pertinenti, verificare le modifiche prima del commit e coordinarsi con gli altri membri. Esempio per questo README:

```bash
git switch dev
git status
git add README.md
git commit -m "Update main README with batch and real-time usage"
git pull --rebase origin dev
git push origin dev
```

Condividere codice, configurazioni di esempio, test, fixture autorizzate e artefatti dei modelli concordati dal gruppo. Escludere `.env`, credenziali, `.venv/`, `realtime_spool/`, catture private, report locali con dati personali, `collector/.collector-agent.log` e `collector/.collector.lock`. Caricare i modelli `.joblib` solo se provenienti da fonti fidate e autorizzati alla condivisione. Ogni sviluppatore ha il proprio database locale.

## 9. Limiti e sicurezza

- Applicazione destinata all'esecuzione locale e didattica: non esporre direttamente gli endpoint a Internet. Non richiede login o autenticazione API; qualsiasi processo locale in grado di raggiungere le porte può leggere o modificare lo storico. Non è predisposta per TLS, account multipli o hardening di produzione.
- Acquisire esclusivamente traffico e log per i quali si dispone delle necessarie autorizzazioni. La modalità rete richiede conferma esplicita nella dashboard.
- Il parser batch supporta IPv4/IPv6; la cattura automatica Windows descritta qui è limitata al traffico IPv4. Non è prevista gestione specifica delle VLAN taggate o del monitor mode Wi-Fi.
- La copertura dell'intera LAN dipende dal punto di cattura. L'assenza di log di un host non dimostra che l'host sia inattivo o privo di anomalie.
- Le finestre real-time si basano sui timestamp Zeek. La tolleranza di un secondo è stata verificata nel replay, ma non validata per tutte le condizioni di acquisizione fisica; controllare gli eventi tardivi.
- La selezione delle soglie è sperimentale. Su Capture 8, indipendente dalla selezione, F1 network 70,57%, F1 host 0%; il modello host non ha rilevato le finestre malevole. Una segnalazione indica un comportamento da approfondire e non dimostra un attacco; l’assenza di alert non garantisce sicurezza.
- N01 HTTP è superato sulla v0.5.1; restano separate le verifiche di acquisizione live multi-host, rendering e UAC. N02/N04 HTTP sono stati misurati anche dopo il blocco delle dipendenze nella precedente release candidate con autenticazione. Ripetere i benchmark e i test di regressione dopo la rimozione dell’autenticazione.

### Accesso locale e protezione degli endpoint

La dashboard si apre direttamente, senza credenziali applicative. Le porte pubblicate da Compose sono limitate a `127.0.0.1`; PostgreSQL rimane sulla rete interna Docker e richiede le proprie credenziali. Questa restrizione riduce l’esposizione dalla rete, ma non autentica i client locali (inclusi altri processi e richieste provenienti dal browser). Non pubblicare le porte su reti esterne. Il requisito N05 relativo agli endpoint autenticati non è soddisfatto in questa configurazione; resta verificabile il salvataggio selettivo dei log. Per un deployment condiviso serve un controllo di accesso adeguato.


## 10. Evidenze di validazione

I [report sperimentali](docs/validation/reports/) conservano le misure delle versioni v0.5.0, v0.5.1 e della release candidate con autenticazione. Sono evidenze storiche: non costituiscono nuove misure della versione senza token. Registrare ambiente, hardware e versioni delle dipendenze in occasione delle verifiche finali.

| Requisito | Evidenza | Esito e perimetro |
| --- | --- | --- |
| N01 | `benchmark_n01_http_v051.json` | PASS: 50 eventi/s per 600 s, 30.000 eventi senza perdite, 20/20 alert entro 5 s dalla chiusura nominale della finestra; massimo 1,817 s. Equivalenza delle chiavi degli alert batch e real-time. Proxy HTTP autenticato, esclusi cattura fisica, rendering e persistenza. |
| N02 | `benchmark_n02_v050.json`, `benchmark_batch_http_v050.json`, `batch_locked.json` | PASS: 10.000 eventi, cinque esecuzioni. Mediana Analysis Layer 0,468484 s; mediana HTTP v0.5.0 1,124106 s; massimo HTTP v0.5.0 2,593575 s. Con dipendenze bloccate e autenticazione: 5/5, mediana 1,151 s, massimo 3,144 s. |
| N03 | `benchmark_n03_v050.json` | PASS per un Adapter GZIP sperimentale: 10.041 eventi, 14 Hybrid Events, input decompresso e risultati identici senza modifiche all'Analysis Layer. GZIP non è un formato registrato nell'API; uno schema differente non è stato testato. |
| N04 | `benchmark_batch_http_v050.json`, `batch_locked.json` | PASS: 9.500 eventi validi e 500 righe malformate scartate, senza interrompere l'elaborazione. |
| N05 | `batch_locked.json`, Compose e verifica manuale della persistenza | PARZIALE: storico invariato durante l'analisi autenticata, persistenza al riavvio del backend riportata dal gruppo. Porte limitate a localhost; l'autenticazione API è stata rimossa. L'accesso degli altri client locali non è impedito. Verificare nuovamente assenza di salvataggi automatici e salvataggio dei soli record selezionati. |
| N06 | Prova manuale riportata dal gruppo | Superamento dichiarato dal gruppo; criterio almeno 4 utenti su 5 identificano l'origine dell'anomalia senza assistenza. Numero effettivo di successi, tempi e osservazioni anonime non ancora documentati. |

I report citati nella tabella sono nella directory `docs/validation/reports/`. I 233 test distinti (215 backend, 12 collector e 6 frontend) sono stati riportati come superati sulla v0.5.1 autenticata. Per la versione senza token sono attesi 229 test (211 backend, 12 collector e 6 frontend); registrare gli esiti effettivi. I test backend con fixture storiche utilizzano `LOG_ANALYZER_V3_CONFIG=baseline`, mentre il benchmark N01 usa la configurazione development.

### 10.1 Validazione dei modelli

Il manifest delle sessioni e dello split è `backend/training/dataset_manifest_v2.json`. I modelli in `backend/models/` e le configurazioni baseline e development rimangono separati. Capture 20 e Capture 34 di IoT-23 sono dati di sviluppo, utilizzati per selezionare le soglie massimizzando la media degli F1 per cattura con FPR non superiore al 5% su ciascuna. Lo script `backend/validation/sweep_v3_thresholds.py` si aspetta i dataset convertiti in `/tmp/iot20_v3` e `/tmp/iot34_v3`. La configurazione development utilizza entrambi i profili Extended, soglia network 0.012228052807477297 e host-outbound 0.0791135902386716, con BR-004 attiva. Non alterare gli artefatti per preservare le identità dei modelli.

| Dataset (hybrid union) | F1 network | F1 host-outbound | Ruolo |
| --- | ---: | ---: | --- |
| Fixture sintetica | 85,71% | 100% | Scenario costruito, non ground truth di attacchi reali |
| IoT-23 Capture 20 | 75,00% | 33,33% | Sviluppo |
| IoT-23 Capture 34 | 81,26% | 43,43% | Sviluppo |
| IoT-23 Capture 8-1 | 70,57% | 0,00% | Indipendente dalla selezione delle soglie |

Per Capture 8-1: network TP=748, FP=0, FN=624, TN=66 (recall 54,52%); host-outbound aggregato su tutti gli host locali TP=0, FP=0, FN=1372, TN=68 (recall 0%). Una finestra di 60 secondi è positiva se contiene almeno un flusso malevolo incluso. Le metriche sono state ricostruite dalle chiavi degli alert e dalle etichette esportate, senza verifica dell'allineamento per flusso sul conn.log originale né score delle finestre non segnalate; ROC-AUC non disponibile. Il report `docs/validation/reports/iot8_v050_evaluation.json` documenta provenienza, metodo e limiti.

I report `iot20_comparison.json` e `iot34_comparison.json` conservano i confronti dei modelli nativi, `iot*_v3_evaluation.json` gli esperimenti di calibrazione originaria e `v3_threshold_sweep.json` la selezione delle soglie. Il [manifest dei dati esclusi](docs/validation/excluded_data_manifest.json) elenca i dati esterni al pacchetto di revisione. Gli input pubblici sono disponibili dal [sito ufficiale IoT-23](https://www.stratosphereips.org/datasets-iot23); le sessioni private di training devono essere conservate separatamente dai membri autorizzati. Senza tali dati non è possibile riprodurre integralmente l'addestramento.

### 10.2 Riproduzione delle verifiche

Configurare `.env` con credenziali PostgreSQL locali e `LOG_ANALYZER_ML_MODE=v3`, `LOG_ANALYZER_V3_CONFIG=development`, `LOG_ANALYZER_BR004=1`. Avviare Docker Compose e arrestare le sessioni real-time attive prima dei benchmark.

```powershell
python collector/benchmark_realtime_http.py --input validation_fixtures/test_conn.log --subnet 192.0.2.0/24 --duration-seconds 600 --via-frontend --output validation_results/n01_final.json
python collector/benchmark_batch_http.py --output validation_results/batch_final.json

docker compose exec backend python -c "import tests; from validation.benchmark_n02 import main; main()" --input /validation_fixtures/test_conn.log --subnet 192.0.2.0/24 --records 10000 --runs 5 --warmups 1 --model-dir /app/models --output /tmp/n02_final.json
docker compose exec backend python -c "import tests; from validation.benchmark_n03 import main; main()" --output /tmp/n03_final.json
```

Il benchmark batch controlla che lo storico rimanga invariato, senza effettuare salvataggi o cancellazioni. Evitare modifiche concorrenti durante la prova. Per il salvataggio selettivo usare la dashboard con log sintetici e un database isolato oppure confrontare gli ID dei record prima e dopo l'operazione; non azzerare il database ordinario.

Prima del tag finale, verificare build da zero, test di regressione, benchmark senza token, salvataggio selettivo e cattura fisica Windows; documentare gli esiti N06 anonimi. Le dipendenze applicative sono bloccate, ma le immagini base Docker e i pacchetti di sistema non sono completamente fissati. Escludere credenziali e catture private da Git.

## 11. Evoluzione del progetto

| Versione | Modifiche principali |
| --- | --- |
| v0.4.0 | Refactoring architetturale: Strategy e `HybridDetector` condivisi tra batch e real-time, Adapter per JSONL/PCAP, facade batch, riuso degli eventi normalizzati, upload in streaming con hash incrementale, cache locale delle operazioni IP e selezione frontend tramite Set. Aggiunti test dei design pattern e di equivalenza; algoritmi, modelli e soglie preservati. |
| v0.5.0 | Configurazione development con profili Extended e soglie selezionate sui dataset di sviluppo; baseline preservata. Salvataggio opzionale degli alert batch; valutazione sintetica e indipendente Capture 8. |
| v0.5.1 | Introdotta autenticazione API locale e compatibilità di dashboard, collector e benchmark; 233 test riportati come superati e replay HTTP N01 superato. |
| v1.0.0 release candidate | Allineati default Compose e BR-004 alla configurazione validata, versioni API/frontend e lockfile. Conservati modelli, soglie, schema PostgreSQL, report e script di validazione. Rimossa l'autenticazione tramite token per semplificare l'uso locale; N05 parziale. Tag finale subordinato alle ultime verifiche. |

Il [confronto storico del refactoring](docs/validation/refactor_comparison.json) e il [benchmark N01 storico dell'engine](docs/validation/n01_engine_historical.json) rimangono disponibili. Non rappresentano misurazioni della release finale. I dettagli delle modifiche precedenti sono consultabili nella cronologia Git.
