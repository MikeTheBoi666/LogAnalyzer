# Log Analyzer — revisione v0.4.0-rc

**Group 39 | 9 dicembre 2026**

Base: `Progetto_SADP-dev.zip` fornito dall'utente. Questa è una revisione candidata alla release, non una release Git già pubblicata. Sono state privilegiate modifiche verificabili e compatibili con il funzionamento esistente, evitando una riscrittura indiscriminata degli algoritmi, dei modelli e della gestione dei privilegi Windows.

## 1. Modifiche al codice

| File / componente | Modifica | Beneficio |
|---|---|---|
| `backend/app/analysis/detection/strategies.py` (nuovo) | Interfaccia `DetectionStrategy`, `LegacyDetection`, `CalibratedDetection`, contesto `HybridDetector`, funzione di selezione | Strategy esplicito, eliminazione della duplicazione batch/live, stessa gestione di profili, regole, statistiche e correlazione |
| `backend/app/analysis/analysis_service.py` | Ridotto a facade batch; restituisce anche i log già normalizzati | Evita la seconda lettura/normalizzazione nell'API; contratto precedente mantenuto, campo `logs` additivo |
| `backend/app/analysis/realtime/realtime_service.py` | Riutilizza `HybridDetector`; callback opzionale dopo la normalizzazione | Una sola implementazione della detection, caricamento dei modelli una volta per sessione; inoltro degli eventi validi già normalizzati |
| `backend/app/realtime_manager.py` | Rimosso il secondo `StreamReader`; riutilizza gli eventi della pipeline con callback | Evita il doppio parsing e mantiene i record recenti, compresi quelli tardivi/futuri; non cambia la politica di chiusura |
| `backend/app/input_adapter.py` (nuovo) | `LogInput`, `JsonlInput`, `PcapInputAdapter` | Adapter esplicito: la pipeline riceve un percorso JSONL indipendentemente dal formato sorgente |
| `backend/app/main.py` | Usa l'Adapter; scrive l'upload a blocchi da 1 MiB e calcola SHA-256 incrementale | Elimina la lista di chunk e la copia integrale `join`; conserva ID, limite upload, errori HTTP e cleanup |
| `backend/app/pcap_converter.py` | Conta righe non vuote in streaming; verifica magic header prima della disponibilità Zeek | Meno memoria e distinzione 422 (header invalido) / 503 (Zeek assente) |
| `backend/app/analysis/features/network_features.py` | Cache LRU locale all'aggregazione (16.384 endpoint) | Riusa parsing IP e appartenenza alle subnet, senza cache globale o cambiamento del raggruppamento |
| `frontend/src/App.jsx`, `frontend/src/components/LogsTable.jsx` | Set per le verifiche di appartenenza delle selezioni | Riduce le scansioni lineari degli ID durante salvataggio e rendering |
| `backend/validation/compare_v1_v2.py` | Esplicita `ml_mode=v1`, BR-004 off quando usa il vero servizio | Evita che l'ambiente v3 alteri i confronti legacy |
| `backend/tests/__init__.py` | Inserisce il path prima dell'import `app` | Rende possibile la discovery anche dalla root |
| `backend/tests/test_analysis_service.py`, `test_realtime_pipeline.py` | Aggiornati i target delle mock; test aggiuntivo della callback con frammentazione, EOF e ritardo | Preserva le verifiche del motore e della sessione |
| `backend/tests/test_api_integration.py` | Modelli v1 temporanei con dati sintetici e configurazione esplicita | Test HTTP ripetibili senza dipendere dagli artefatti di produzione |
| `backend/tests/test_design_patterns.py` (nuovo) | Cinque test mirati ad Adapter, Strategy, profili e factory di selezione | Verifica del contratto e delle dipendenze |
| `.env.example`, `.gitignore`, `README.md`, `frontend/package.json` | Configurazione v3 raccomandata per nuovi ambienti, fixture tracciabile, istruzioni aggiornate, script `npm test` e versione frontend 0.4.0 | Installazione da clone più riproducibile |

Non è stato modificato l'algoritmo Isolation Forest, l'ordine delle feature, le soglie, le regole BR-001/BR-002/BR-004, la logica di correlazione, gli endpoint pubblici, lo schema PostgreSQL o la configurazione di rete. Il frontend real-time risultante dal merge è stato mantenuto. Il cambio di default è limitato al nuovo `.env.example`: senza variabile d'ambiente resta il default v1 del servizio/Compose, mentre il real-time usa v3. Non è stato ricalibrato alcun modello.

## 2. Pulizia e riproducibilità

- Rimossi `frontend/src/mockData.js` (nessun import nel codice corrente) e `backend/app/simulate_traffic.py` (demo standalone non referenziata, non necessaria al runtime).
- Esclusi dal pacchetto applicativo 47 file di `sample_logs/` e `validation_results/` (13.259.984 byte): dataset, sidecar, diari, risultati e copie dei modelli per valutazione. Non sono cancellati dall'archivio originale. Conservarli localmente per le analisi e la riproducibilità scientifica; il manifest degli esclusi è in `docs/validation/excluded_data_manifest.json`.
- Ripristinato `validation_fixtures/test_conn.log`, assente dall'archivio Git ricevuto. È la fixture sintetica già utilizzata nel benchmark N01; 10.041 eventi, SHA-256 `8be5c07c250e2d7d47d8bcad5082144be28ea2cd1121f949be11765664086c3b`. Le etichette già presenti coincidono con quelle fornite in precedenza. La regola `!validation_fixtures/test_conn.log` corregge l'esclusione globale `*.log`.
- Conservati tutti i modelli, gli script di training e valutazione e i test. Gli esperimenti v1/v2/v3 e gli strumenti storici hanno ancora valore documentale, anche se non necessari al runtime quotidiano. Non rimuovere i dati necessari al training dalla propria copia locale.
- Conservati soltanto report sintetici utili e manifest di pulizia nella cartella `docs/validation/`. Il report N01 storico non è una misura della nuova revisione.

## 3. Verifiche svolte

Ambiente di verifica: Linux, Python 3.13.5, scikit-learn 1.8.0, Node 22.16.0. Ambiente di destinazione: Docker Python 3.12, scikit-learn 1.7.2. Non è stata modificata la versione prescritta nei requirements. L'accesso alla rete per installare `psycopg` e scikit-learn 1.7.2 non era disponibile.

| Verifica | Esito |
|---|---|
| Backend, discovery standard | 182 test effettivamente superati; due moduli API non importabili per assenza del driver `psycopg` (184 risultati complessivi, inclusi due errori di import) |
| Moduli API separati, driver sostituito esclusivamente in memoria con uno stub di test | 27/27 superati, DB simulato e modelli temporanei; non è una verifica PostgreSQL reale |
| Collector Windows, test unitari senza cattura fisica | 12/12 |
| Client HTTP JavaScript | 5/5 |
| Compilazione sintattica Python | Superata |
| Modelli originali e calibrazione | Tutti byte-identici; 4 hash v3 verificati |
| Equivalenza prima/dopo su 10.041 eventi | Feature esattamente uguali; status, summary, ml_statistics e alert identici per v1/v3 con BR-004 on/off, con gli stessi modelli temporanei |

Per l'ultima verifica, il campo aggiunto `logs` è stato controllato separatamente rispetto agli eventi normalizzati. In un microbenchmark locale di sette ripetizioni, la mediana dell'aggregazione (eventi già parsati) è passata da 0,1812 s a 0,1378 s, circa -24%. Non misura l'intera richiesta, il consumo di RAM o il requisito N01/N02. I valori sono indicativi e dipendono dall'ambiente. Il report è `docs/validation/refactor_comparison.json`.

Non sono stati verificati build Vite completo, Docker, Zeek live, Npcap/UAC e PostgreSQL reali in questo ambiente. I precedenti risultati N01 engine (30.000 eventi, 100% degli alert entro 5 s, max 1,134 s) sono storici. Ripetere i benchmark sulla revisione finale.

## 4. Integrazione nel repository esistente

Non sostituire la directory `.git` e non sovrascrivere `.env` o i dati locali. Prima di applicare la patch, terminare eventuali rebase e controllare `git status`. La patch è costruita esattamente dallo ZIP originale, non dalla branch remota corrente. Se il controllo fallisce, non forzare l'applicazione.

```powershell
git switch dev
git status
git apply --check --ignore-space-change .\Log_Analyzer_v040_refactor.patch
git apply --ignore-space-change .\Log_Analyzer_v040_refactor.patch
```

Se `validation_fixtures/test_conn.log` esiste già con l'hash indicato, escludere soltanto quel percorso dalla patch usando `--exclude=validation_fixtures/test_conn.log` in entrambi i comandi. Aggiungere poi la fixture a Git. Se altri file sono cambiati dopo la creazione dello ZIP, risolvere le differenze prima di proseguire.

Per togliere dal repository Git i dati locali già tracciati **senza cancellarli dal disco** (coordinarsi con il collega, che deve conservare una copia):

```powershell
git rm -r --cached --ignore-unmatch sample_logs validation_results
```

Non eliminare l'archivio sorgente. Verificare che `.env` contenga `LOG_ANALYZER_ML_MODE=v3` e `LOG_ANALYZER_BR004=0` se si vuole il batch v3. Per aggiornare un'installazione esistente preservare la password e il volume PostgreSQL.

```powershell
docker compose up -d --build
docker compose exec backend python -m unittest discover -s tests -t . -p "test_*.py" -v
python -m unittest discover -s collector -p "test_*.py" -v
node --test frontend/tests/realtimeApi.test.js
```

Con l'ambiente completo e senza ulteriori modifiche ci si aspetta 209 test backend (182 + 27), 12 collector e 5 JavaScript. Verificare la dashboard, batch PCAP/JSONL, start/stop Windows e Docker, storico e acquisizione autorizzata. Eseguire N01 HTTP e N02 come da README. La reale copertura LAN dipende dal punto di cattura; non è risolta da un refactoring software. Le richieste Npcap non sono considerate definitivamente risolte.

Dopo collaudo e accordo con Gianmarco, controllare `git diff --check`, `git status` e `git diff --cached --stat`; aggiungere solo i file pertinenti, committare e pubblicare `dev`. Solo a seguito dei test finali fare merge in `main` e tag `v0.4.0`. Non usare push forzati.

## 5. Design pattern e assignment

Il PDF in inglese segue le slide della Prof.ssa Marina Mongiello, *Design Patterns: some examples*, A.A. 2026/2027. Documenta Adapter e Strategy espliciti, la facade funzionale batch e il manager condiviso per processo come applicazione limitata del principio Singleton. Non presenta il polling HTTP come Observer, la semplice funzione di selezione come Factory Method GoF o i decoratori FastAPI come Decorator strutturale. I diagrammi sono riferiti al codice incluso, non a funzionalità proposte ma assenti.
