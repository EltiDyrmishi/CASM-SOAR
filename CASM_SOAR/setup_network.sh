#!/usr/bin/env bash
# I cinque server sul bridge predefinito.
# Gli errori interrompono la preparazione invece di lasciare passaggi incompleti.
set -euo pipefail
# Elenco dei soli cinque server previsti nel laboratorio locale.
targets=(server_web server_db server_redis server_ftp server_smtp)
# Il riepilogo legge gli indirizzi assegnati da Docker sul bridge.
ip_format='{{with index .NetworkSettings.Networks "bridge"}}{{.IPAddress}}{{end}}'

# Controlla se il container esiste, anche quando non è in esecuzione.
exists() { docker container inspect "$1" >/dev/null 2>&1; }
# Distingue un container attivo da uno soltanto presente.
running() { [[ "$(docker inspect -f '{{.State.Running}}' "$1")" == true ]]; }

# Mostra stato e indirizzo di ogni server senza modificarlo.
status() {
    local name
    for name in "${targets[@]}"; do
        if exists "$name"; then
            docker inspect -f "{{.Name}} {{.State.Status}} bridge=$ip_format" "$name"
        else
            echo "$name assente"
        fi
    done
}

# Richiede le credenziali solo per i servizi che devono ancora essere creati.
check_creation_passwords() {
    local missing=0
    if ! exists server_db && [[ -z "${CASM_MARIADB_ROOT_PASSWORD:-}" ]]; then
        echo "Impostare CASM_MARIADB_ROOT_PASSWORD per creare server_db" >&2
        missing=1
    fi
    if ! exists server_ftp && [[ -z "${CASM_FTP_PASSWORD:-}" ]]; then
        echo "Impostare CASM_FTP_PASSWORD per creare server_ftp" >&2
        missing=1
    fi
    return "$missing"
}

# Riutilizza il container esistente oppure crea quello mancante.
start() {
    local name="$1"
    shift
    if exists "$name"; then
        # Un container con lo stesso nome deve appartenere alla rete prevista.
        if [[ "$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$name")" != bridge ]]; then
            echo "$name appartiene a un'altra rete" >&2
            return 1
        fi
        if ! running "$name"; then docker start "$name" >/dev/null; fi
    else
        # Le impostazioni di creazione dipendono dal ruolo del server.
        case "$name" in
            server_db)
                MARIADB_ROOT_PASSWORD="$CASM_MARIADB_ROOT_PASSWORD" \
                    docker run -d --name "$name" --network bridge \
                    -e MARIADB_ROOT_PASSWORD "$@" >/dev/null ;;
            server_ftp)
                FTP_USER="${CASM_FTP_USER:-casm}" FTP_PASS="$CASM_FTP_PASSWORD" \
                    docker run -d --name "$name" --network bridge \
                    -e FTP_USER -e FTP_PASS "$@" >/dev/null ;;
            *) docker run -d --name "$name" --network bridge "$@" >/dev/null ;;
        esac
    fi
}

# Prima delle operazioni verifica che Docker sia disponibile.
docker info >/dev/null
# Senza argomenti prepara i cinque server. Le altre azioni si scelgono esplicitamente.
case "${1:-start}" in
    # La sola consultazione non avvia e non arresta container.
    --status|status) status ;;
    # Arresta soltanto i server elencati nel laboratorio.
    --stop)
        for name in "${targets[@]}"; do
            if exists "$name" && running "$name"; then docker stop "$name"; fi
        done ;;
    # Completa la configurazione prevista e ne stampa lo stato.
    start|--start)
        # Controllo che ci siano le password necessarie prima di creare i container.
        check_creation_passwords
        start server_web httpd:2.4
        start server_db mariadb:10.6
        start server_redis redis:7-alpine redis-server --protected-mode no
        start server_ftp fauria/vsftpd
        start server_smtp mailhog/mailhog
        status ;;
    *) echo "Uso: bash setup_network.sh [start|--status|--stop]" >&2; exit 2 ;;
esac
