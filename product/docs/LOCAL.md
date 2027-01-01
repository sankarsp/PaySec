# Running PaySec Review on any computer

Works on Windows 10/11, macOS (Intel or Apple silicon) and Linux. Pick one route.

## Route 1: start script (simplest, used for demos)

**Needs:** Python 3.10 or newer. Check with `python3 --version` (Mac/Linux) or `py --version` (Windows). If it's missing, install it from python.org (on Windows, tick "Add python.exe to PATH").

- **Windows:** double-click `start-demo.bat`. If Windows shows "Windows protected your PC", that is because the file came from the internet: choose **More info**, then **Run anyway**
- **Mac / Linux:** open Terminal in the `product` folder and run `./start-demo.sh`

The first run installs PaySec Review into a private `.venv` folder (about a minute, needs internet once). Then it opens http://127.0.0.1:8090. After that it starts in a few seconds and works offline.

- Data is kept in your home folder (`.paysec-demo`). Run the script with `--reset` to start fresh.
- Port 8090 already taken? On Mac or Linux run `PAYSEC_PORT=9000 ./start-demo.sh`. On Windows, open Command Prompt in the `product` folder and run `set PAYSEC_PORT=9000`, then `start-demo.bat`.
- Press **Ctrl+C** in the window to stop it.
- Only this computer can reach it (it listens on 127.0.0.1).
- You can scan folders on this computer: **New scan → Drive or folder**, e.g. `C:\Projects` or `~/code`.

To run it for real use instead of the demo, start it without demo people:

```
.venv/bin/paysec serve            # Mac/Linux
.venv\Scripts\paysec serve        # Windows
```

The first start puts the admin sign-in details in `first-sign-in.txt` in the data folder. Only your user can read it. Change the password, then delete the file.

## Route 2: Docker Desktop (closest to a server install)

**Needs:** Docker Desktop (Windows/Mac) or Docker Engine + Compose (Linux).

```
cp .env.example .env        # Windows: copy .env.example .env
# edit .env: set POSTGRES_PASSWORD, PAYSEC_ADMIN_PASSWORD, and PAYSEC_SCAN_SOURCE (a folder to scan)
docker compose up -d --build
```

Open http://127.0.0.1:8080 and sign in as `admin`. This runs the full stack: PostgreSQL, the sealed scanner with no network, and nightly backups. Set `PAYSEC_DEMO=1` in `.env` for the demo people and SamplePay.

## Route 3: command line only (drive scanner)

No web app. Scan a folder and get a report file you can share:

```
.venv/bin/paysec scan ~/code --authorised-by "Jane Doe, Head of Payments IT" --ref CHG-1234 --out report.html --board board.html
```
