# Log Analyzer — Docker starter

Ambiente di sviluppo iniziale per il Log Analyzer di Group 39.

## Requisiti
- Docker Desktop installato e in esecuzione (oppure Docker Engine con plugin Compose)
- Git

## Primo avvio
Dalla cartella principale del progetto:

### Windows PowerShell
```powershell
Copy-Item .env.example .env
docker compose up --build
```

### Git Bash / macOS / Linux
```bash
cp .env.example .env
docker compose up --build
```

Prima di avviare, sostituire la password locale di esempio in `.env` con una password propria.

Aprire:
- Dashboard: http://localhost:5173
- Backend API: http://localhost:8000/api/health
- Documentazione FastAPI: http://localhost:8000/docs

La dashboard mostra lo stato della comunicazione tra frontend, backend e PostgreSQL.

## Comandi utili
```bash
docker compose ps
docker compose logs -f backend
docker compose down
```

`docker compose down` ferma i container **senza eliminare i dati** del database. Invece `docker compose down -v` elimina anche il volume dei dati: usare solo quando si vuole cancellare il database locale.

## Collaborazione con GitHub
Aggiungere questi file **alla cartella del repository Git già inizializzato** (non eseguire nuovamente `git init`).

```bash
git status
git add .
git commit -m "Initialize Docker development environment"
# Dopo aver creato un repository vuoto su GitHub:
git remote add origin https://github.com/USERNAME/Log-Analyzer.git
git push -u origin main
```

Se il branch si chiama `master` invece di `main`, usare il nome effettivo. Se `origin` è già presente, non eseguire nuovamente `git remote add`.

Gli altri membri del gruppo eseguono:
```bash
git clone https://github.com/USERNAME/Log-Analyzer.git
cd Log-Analyzer
cp .env.example .env
docker compose up --build
```

Su PowerShell, sostituire `cp` con `Copy-Item`.

Condividere su GitHub **codice, Dockerfile, compose.yaml, README ed .env.example**, ma non `.env`, file di log reali o credenziali. Ogni sviluppatore avrà il proprio database locale, perché il volume Docker non viene condiviso tramite Git.

## Architettura iniziale
- **frontend**: React + Vite, porta 5173
- **backend**: FastAPI, porta 8000
- **db**: PostgreSQL interno alla rete Docker, senza porta pubblicata
- **Vite proxy**: `/api` viene inoltrato internamente a `backend:8000`

## Cosa manca ancora
Il progetto **non cattura ancora traffico di rete** e non implementa il sistema di rilevamento. Saranno aggiunti in seguito:
1. acquisizione dei log da file e dal dispositivo autorizzato;
2. parser connessioni/HTTP/DNS/TLS e normalizzazione;
3. motore comportamentale e Isolation Forest;
4. salvataggio selettivo dei log, storico e alert.

L'acquisizione del traffico del computer host non avviene automaticamente solo perché Docker è attivo: servirà un collector locale o una sorgente di log già disponibile e autorizzata.

**Solo sviluppo locale:** le impostazioni non sono pensate per un deployment pubblico (mancano autenticazione, TLS, secret management e hardening).
