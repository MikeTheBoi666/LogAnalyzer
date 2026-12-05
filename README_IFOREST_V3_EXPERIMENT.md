# Log Analyzer — Isolation Forest v3 (esperimento offline)

## Prerequisiti
Eseguire dalla root del repository con le dipendenze del backend installate.
Richiede Feature Extraction v3, training multi-sessione v2, calibrazione v2,
valutazione e diagnostica IoT-23 e audit delle regole estese già installati.
Usare esclusivamente artefatti joblib locali e fidati. Non caricare joblib da terzi.

## Scelte sperimentali
- Stessi tre file e stesse finestre eleggibili di v2 (quattro feature integer e
  osservazione completa delle porte). Ogni cattura è aggregata separatamente.
- V3-Core: quattro feature originali + max_unique_dst_ips_single_port +
  destination_concentration. Sei colonne.
- V3-Extended: tutte le quindici feature candidate + indicatori binari di
  missing solo per feature con missing nel training del profilo specifico.
- Mediana per feature e profilo, calcolata sui soli dati di training. Zero è
  un valore osservato; None è assente. Gli indicatori segnalano l'assenza,
  ma possono apprendere differenze di protocollo/sensore: confrontare Core.
  Un campo mai osservato nel training provoca un errore esplicito.
- 100 alberi, contamination 0.05, random_state 42, n_jobs -1: come v2.
  La contamination è un'ipotesi di training, non una stima del tasso di attacchi.
- Soglie native: anomaly_score = -decision_function; alert se > 0.
  Non confrontare magnitudini dello score fra modelli. Nessuna calibrazione v3
  in questa fase. Opzionale: confronto con la calibrazione v2 già congelata,
  solo se gli hash dei modelli corrispondono.
- BR-004 resta una regola sperimentale; confrontiamo anche l'unione degli alert
  per finestra con BR-001/BR-002/BR-004. Non è la correlazione con priorità e
  payload della webapp. BR-003 non entra nel confronto principale.
- Gli esperimenti con Mirai, Torii, Home02 e OtherHome04 sono di sviluppo.
  Non rappresentano una verifica finale indipendente. Non addestrare sui
  dataset etichettati o su queste acquisizioni durante questo confronto.
- I report senza etichette riportano frequenze di segnalazione, non FPR.
  I report etichettati confrontano le stesse finestre eleggibili, ignorano le
  etichette unknown e riportano le esclusioni positive/negative. AUC calcolata
  su tutti gli score delle finestre comuni. Non si può dedurre la qualità di
  una feature dal solo numero di alert. Il test non dimostra efficacia reale.

## Esecuzione

```powershell
python -m unittest discover -s backend/tests -p "test_experiment_iforest_v3.py" -v
python -m backend.validation.experiment_iforest_v3 train --manifest backend/training/dataset_manifest_v2.json --model-dir backend/models --output validation_results/iforest_v3_training.json
```

Il training produce quattro modelli separati, rifiutando di sovrascriverli.
I quattro modelli v1/v2 e le API non vengono modificati. Attesi 251 campioni
host-outbound e 141 network se il manifest e i dati coincidono con v2.

```powershell
python -m backend.validation.experiment_iforest_v3 evaluate --input sample_logs/new_sessions/home_02/conn.log --subnet 192.168.1.0/24 --model-dir backend/models --v2-config validation_results/iforest_v2_calibration.json --output validation_results/iforest_v3_home02.json
python -m backend.validation.experiment_iforest_v3 evaluate --input sample_logs/new_sessions/otherHome_04/conn.log --subnet 192.168.0.0/24 --model-dir backend/models --v2-config validation_results/iforest_v2_calibration.json --output validation_results/iforest_v3_otherhome04.json
python -m backend.validation.experiment_iforest_v3 evaluate --input sample_logs/public_datasets/iot23/capture_34/converted/conn.log --labels sample_logs/public_datasets/iot23/capture_34/converted/flow_labels.json --subnet 192.168.1.0/24 --model-dir backend/models --v2-config validation_results/iforest_v2_calibration.json --output validation_results/iforest_v3_capture34.json
python -m backend.validation.experiment_iforest_v3 evaluate --input sample_logs/public_datasets/iot23/capture_20/converted/conn.log --labels sample_logs/public_datasets/iot23/capture_20/converted/flow_labels.json --subnet 192.168.100.0/24 --model-dir backend/models --v2-config validation_results/iforest_v2_calibration.json --output validation_results/iforest_v3_capture20.json
```

Se il file di calibrazione v2 non è disponibile o non corrisponde agli hash,
omettere `--v2-config` e documentare che non è stato eseguito quel confronto.
Non rigenerare la calibrazione su IoT-23 per correggere un hash.

## Test e tracciabilità
Otto test, incluso smoke test di training/valutazione con il parser e
l'estrattore effettivi su piccole catture sintetiche temporanee. Eseguiti con
scikit-learn 1.8.0 nel container di sviluppo; ripetere sul progetto con la
versione installata (prevista 1.7.2). I modelli utente non erano disponibili.
Il report di training registra hash delle sessioni train e degli artefatti,
ordine delle colonne, mediane, campioni e versione scikit-learn. Gli artefatti
v3 hanno schema sperimentale, non sono compatibili con load_model di v1/v2.
Non rinominarli come modelli operativi. Nessuna modifica a main.py.
