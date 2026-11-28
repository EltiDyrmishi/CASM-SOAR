#!/usr/bin/env python3
"""I quattordici scenari dimostrativi del bridge Docker."""

import random
import subprocess
import sys
import time
from pathlib import Path

from casm_analysis import REQUIRED

# Scenari dimostrativi per il proprio laboratorio Docker locale.
# Questi nomi identificano i componenti predisposti per le prove.
WEB = "server_web"
ARTIFACTS = Path(__file__).resolve().parent / "casm_artifacts"
NAMES = ("Shadow PC", "Redis rogue", "UDP 53", "Listener TCP 4444", "HTTP 8888",
         "FTP 21", "Telnet 23", "MySQL 3306", "Defacement", "Carico CPU", "File esca",
         "Cleanup", "Dump SQL esca", "Persistenza esca")
PORTS = {3: 53, 4: 4444, 5: 8888, 6: 21, 7: 23, 8: 3306}
ROGUES = {"casm_shadow_pc": "alpine:latest", "casm_rogue_redis": "redis:7-alpine"}
PAGE = "/usr/local/apache2/htdocs/index.html"
HTML = "<html><head><title>CASM DEFACEMENT TEST</title></head><body>CASM SIMULATION</body></html>\n"
# Contenuti fittizi delle esche: non sono credenziali o chiavi reali.
# La creazione di uno script esca non ne comporta l'esecuzione.
FILES = {
    9: {"defaced_index.html": HTML},
    11: {"config.php": "<?php $db_pass='CASM_FAKE'; ?>\n", ".env": "DB_PASSWORD=FAKE_LAB_ONLY\n",
         "id_rsa": "FAKE PRIVATE KEY - CASM LAB\n"},
    13: {"dump.sql": "-- CASM FAKE DUMP\nCREATE TABLE users (name TEXT);\n"},
    14: {"persist_decoy.sh": "#!/bin/sh\n# Esca locale\necho CASM_HEARTBEAT\n"},
}


# Esegue un comando del laboratorio e rende espliciti timeout ed errori.
def run(cmd, timeout=30):
    try:
        proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"{cmd[0]}: {exc}") from exc
    if proc.returncode:
        raise RuntimeError((proc.stderr or proc.stdout or f"{cmd[0]}: uscita {proc.returncode}").strip()[-500:])
    return proc.stdout.strip()


# Invia al container indicato uno script interno già definito dal simulatore.
def shell(container, script, *args, timeout=30):
    return run(["docker", "exec", "-u", "0", container, "sh", "-c", script, "casm", *args], timeout)


# Prima dell'arresto confronta i riferimenti del processo con quelli della prova.
# Il controllo evita di affidarsi soltanto a un identificativo che può essere riutilizzato.
def stop_listener(container, number, cleanup=False):
    # Il PID da solo può essere stato riutilizzato.
    return shell(container, r'''
f=/tmp/casm_$1.pid
[ -s "$f" ] || { echo "Marker assente" >&2; exit 2; }
read -r pid start < "$f" || exit 2
case "$pid" in ''|*[!0-9]*) exit 3;; esac
[ "$pid" -gt 1 ] || exit 3
if [ ! -d "/proc/$pid" ] && [ "$2" = clean ]; then rm -f "$f"; exit; fi
actual=$(cut -d' ' -f22 "/proc/$pid/stat") || exit 4
[ -z "$start" ] || [ "$start" = "$actual" ] || exit 4
[ "$(readlink "/proc/$pid/fd/1")" = "/tmp/casm_$1.log" ] || exit 5
args=$(tr '\000' '\n' < "/proc/$pid/cmdline") || exit 4
exe=$(printf '%s\n' "$args" | head -n 1)
arg=$(printf '%s\n' "$args" | sed -n '2p')
case "$1:$(basename "$exe"):$arg" in
    s03:socat:UDP-LISTEN:53,*|s04:socat:TCP-LISTEN:4444,*|s05:socat:TCP-LISTEN:8888,*) ;;
    s06:socat:TCP-LISTEN:21,*|s07:socat:TCP-LISTEN:23,*|s08:socat:TCP-LISTEN:3306,*) ;;
    s05:python3*:-m)
        [ "$(printf '%s\n' "$args" | sed -n '3,4p')" = "$(printf 'http.server\n8888')" ] || exit 5 ;;
    s10:timeout:15)
        [ "$(printf '%s\n' "$args" | sed -n '3,5p')" = "$(printf 'sh\n-c\nwhile :; do :; done')" ] || exit 5 ;;
    *) echo "Processo diverso dallo scenario" >&2; exit 5 ;;
esac
kill "$pid" && rm -f "$f"
''', f"s{number:02d}", "clean" if cleanup else "verifica")


# Prepara una variazione controllata per lo scenario scelto nel laboratorio.
# I riferimenti salvati consentono di riconoscere il processo durante il ripristino.
def start_process(number):
    if number == 10:
        command = "timeout 15 sh -c 'while :; do :; done'"
    elif number == 3:
        command = "socat UDP-LISTEN:53,reuseaddr,fork /dev/null"
    elif number == 5 and shell(WEB, "command -v python3 || true"):
        command = "python3 -m http.server 8888 --bind 0.0.0.0 --directory /usr/local/apache2/htdocs"
    else:
        banner = {4: "CASM_LAB_4444", 5: "HTTP_OK", 6: "220_CASM_FTP",
                  7: "CASM_TELNET", 8: "CASM_MYSQL"}[number]
        command = f"socat TCP-LISTEN:{PORTS[number]},reuseaddr,fork SYSTEM:'printf {banner}'"
    tag = f"/tmp/casm_s{number:02d}"
    # Riserva il marker prima di avviare il processo.
    shell(WEB, r'''
f=$1.pid
if [ -s "$f" ]; then
    read -r old stamp < "$f"
    case "$old" in ''|*[!0-9]*) exit 2;; esac
    if [ -d "/proc/$old" ]; then echo "Marker già in uso: $f" >&2; exit 2; fi
    rm -f "$f"
fi
(set -C; : > "$f") || exit 2
''' + f"nohup {command}" + r''' </dev/null >>"$1.log" 2>&1 &
pid=$!
sleep 0.3
if ! kill -0 "$pid" 2>/dev/null; then rm -f "$f"; tail -c 250 "$1.log" >&2; exit 1; fi
stamp=$(cut -d' ' -f22 "/proc/$pid/stat") || exit 1
printf '%s %s\n' "$pid" "$stamp" > "$f"
''', tag)
    print(f"S{number:02d}: processo avviato")


# Ripristino esplicito delle sole risorse riconosciute come parte delle prove.
# I risultati del monitor restano disponibili per la successiva consultazione.
def cleanup():
    running = set(run(["docker", "ps", "--format", "{{.Names}}"]).splitlines())
    # Il nome e l'immagine devono corrispondere al container dimostrativo previsto.
    for name, image in ROGUES.items():
        if name in running:
            ident, found = run(["docker", "inspect", "-f", "{{.Id}} {{.Config.Image}}", name]).split()
            if found == image:
                run(["docker", "stop", ident])
    # Controlla i riferimenti delle prove nel server Web prima di ripristinarle.
    if WEB in running:
        for number in (*PORTS, 10):
            tag = f"/tmp/casm_s{number:02d}.pid"
            if shell(WEB, 'if [ -s "$1" ]; then echo presente; fi', tag):
                try:
                    stop_listener(WEB, number, cleanup=True)
                except RuntimeError as exc:
                    print(f"S{number:02d}: controllare il marker ({exc})")
        shell(WEB, r'''
if grep -q 'CASM DEFACEMENT' "$1"; then
    for bak in "$1.casm.bak" "$1.bak"; do
        if [ -f "$bak" ]; then mv "$bak" "$1"; exit; fi
    done
    echo "Copia della pagina mancante" >&2; exit 1
fi
''', PAGE)
    # Conserva i file che nel frattempo hanno un contenuto diverso dall'esca originale.
    for group in FILES.values():
        for name, content in group.items():
            path = ARTIFACTS / name
            # Rimuovo il file di prova solo se il suo contenuto è ancora quello originale.
            if path.is_file() and path.read_bytes() == content.encode():
                path.unlink()
    print("Cleanup concluso. I tracciati del monitor restano consultabili.")


# Smista il numero scelto verso una modifica dimostrativa o il ripristino.
def scenario(number):
    # Le prove con un host aggiuntivo usano nomi riservati al simulatore.
    if number in (1, 2):
        name = "casm_shadow_pc" if number == 1 else "casm_rogue_redis"
        if run(["docker", "ps", "--filter", f"name=^/{name}$", "--format", "{{.Image}}"]) == ROGUES[name]:
            print(f"{name} già attivo")
            return
        args = ["sleep", "3600"] if number == 1 else ["redis-server", "--protected-mode", "no"]
        print(run(["docker", "run", "-d", "--rm", "--name", name, "--network", "bridge", ROGUES[name], *args]))
    # Affida le variazioni temporanee alla funzione che ne registra i riferimenti.
    elif number in PORTS or number == 10:
        start_process(number)
    # Il caso di ripristino richiama lo stesso controllo del comando cleanup.
    elif number == 12:
        cleanup()
    else:
        # Le esche su disco restano nella cartella del progetto.
        ARTIFACTS.mkdir(exist_ok=True)
        for name, content in FILES[number].items():
            path = ARTIFACTS / name
            # Un file già esistente non viene sovrascritto con contenuti diversi.
            if not path.exists():
                with path.open("x", encoding="utf-8") as out:
                    out.write(content)
            elif path.read_bytes() != content.encode():
                raise ValueError(f"File già presente con contenuto diverso: {path}")
            if number == 14:
                path.chmod(0o755)
        # La modifica dimostrativa della pagina conserva una copia per il ripristino.
        if number == 9:
            shell(WEB, 'if [ ! -f "$1.casm.bak" ]; then '
                  'if grep -q "CASM DEFACEMENT" "$1"; then test -f "$1.bak" || exit 2; '
                  'else cp -p "$1" "$1.casm.bak" || exit; fi; fi\n'
                  'printf "%s" "$2" > "$1"', PAGE, HTML)
        print(f"S{number:02d}: artefatti in {ARTIFACTS}")


# Legge una sola azione e ne controlla la validità prima di procedere.
def main():
    action = sys.argv[1].lower() if len(sys.argv) == 2 else None
    if len(sys.argv) > 2:
        raise ValueError("Usa un solo comando")
    # Elenca gli scenari senza avviarli.
    if action == "list":
        for number, name in enumerate(NAMES, 1):
            print(f"{number:2d} - {name}")
    # Riepiloga container e strumenti disponibili, senza creare uno scenario.
    elif action == "check":
        running = set(run(["docker", "ps", "--format", "{{.Names}}"]).splitlines())
        for name in REQUIRED:
            print(name, "attivo" if name in running else "spento")
        if WEB in running:
            print(shell(WEB, 'for t in socat python3 timeout; do command -v "$t" || echo "$t manca"; done'))
    # Prepara gli strumenti richiesti nel solo server Web del laboratorio.
    elif action == "prep":
        shell(WEB, "if command -v apt-get >/dev/null; then apt-get update -qq && "
              "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends socat python3 coreutils; "
              "elif command -v apk >/dev/null; then apk add --no-cache socat python3 coreutils; else exit 2; fi",
              timeout=240)
        print("Preparazione di server_web conclusa")
    # Il ripristino può essere richiesto direttamente dall'operatore.
    elif action in ("cleanup", "clean"):
        cleanup()
    # I valori ammessi corrispondono soltanto agli scenari elencati.
    elif action is not None:
        if not action.isdigit() or not 1 <= int(action) <= len(NAMES):
            raise ValueError("Uso: threat_simulator.py [1..14|list|check|prep|cleanup]")
        scenario(int(action))
    else:
        # Senza un'azione esplicita ripete alcune prove dimostrative con una pausa.
        while True:
            try:
                scenario(random.choice([1, 2, 4, 4, 5, 10]))
            except RuntimeError as exc:
                print(exc, file=sys.stderr)
            time.sleep(random.randint(30, 70))


# Avvia il programma solo quando il file viene richiamato direttamente.
# Gli errori e l'interruzione da tastiera vengono riportati all'operatore.
if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, OSError) as exc:
        sys.exit(str(exc))
    except KeyboardInterrupt:
        print("\nSimulazione interrotta")
