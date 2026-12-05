# Log Analyzer — audit sperimentale delle feature e delle regole candidate

Prerequisiti: Feature Extraction v3, evaluate_iot23.py, diagnose_iot23.py e calibrate_iforest_v2.py già installati. Il pacchetto contiene solo due file Python nuovi. Nessun cambiamento ai modelli, all'API o ai detector operativi.

## Test

Dalla radice del repository:

```powershell
python -m unittest discover -s backend/tests -p "test_audit_extended_rules.py" -v
```

Attesi 9 test. I test sono stati eseguiti sul codice Analysis Layer fornito e sul pacchetto Feature Extraction v3; non nell'intero repository locale dell'utente.

## Audit con etichette

```powershell
python -m backend.validation.audit_extended_rules --input sample_logs/public_datasets/iot23/capture_34/converted/conn.log --labels sample_logs/public_datasets/iot23/capture_34/converted/flow_labels.json --subnet 192.168.1.0/24 --output validation_results/extended_rules_capture34.json
python -m backend.validation.audit_extended_rules --input sample_logs/public_datasets/iot23/capture_20/converted/conn.log --labels sample_logs/public_datasets/iot23/capture_20/converted/flow_labels.json --subnet 192.168.100.0/24 --output validation_results/extended_rules_capture20.json
```

## Audit senza etichette

```powershell
python -m backend.validation.audit_extended_rules --input sample_logs/new_sessions/home_02/conn.log --subnet 192.168.1.0/24 --output validation_results/extended_rules_home02.json
python -m backend.validation.audit_extended_rules --input sample_logs/new_sessions/otherHome_04/conn.log --subnet 192.168.0.0/24 --output validation_results/extended_rules_otherhome04.json
```

## Interpretazione

BR-003: almeno 15 IP destinatari distinti per una stessa sorgente, protocollo e porta in una finestra di 60 s (conteggio osservato, eventualmente parziale).
BR-004: rapporto di stati TCP classificati come tentativi falliti >= 80%, almeno 10 stati classificabili e copertura >= 80% delle connessioni TCP.
Sono ipotesi sperimentali, non regole operative o soglie ottimali. Non modificare le soglie in base a questi risultati per poi presentare gli stessi dati come test indipendenti.

Le feature sono descritte separatamente per benigno e malevolo (oppure aggregate per dati senza etichette). L'AUC di una singola feature è calcolata sui soli valori osservati: non equivale alle prestazioni di un modello. La copertura per classe è sempre riportata. Le finestre a etichetta ignota sono escluse dalle metriche. Per le regole le metriche all_labeled trattano i casi non valutabili come nessun segnale, mentre le metriche evaluable_only sono condizionate alla disponibilità; non vanno confuse. I dati senza etichette non consentono di stimare i falsi positivi.

Sul fixture sintetico preesistente (120 finestre, 8 anomalie costruite), BR-003 ha generato 66 falsi positivi sia in network sia in host-outbound; BR-004 ne ha generati zero e ha rilevato 2 delle 8 anomalie. La soglia BR-003 non è pronta per la produzione. Nessuna conclusione generale sui traffici reali può essere ricavata da questo solo fixture.

Non includere i report locali o le catture nel commit. Non modificare behavioral.py, isolation_forest.py, analysis_service.py o main.py con questo pacchetto.
