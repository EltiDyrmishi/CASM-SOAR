#!/usr/bin/env python3
"""Riepilogo passivo di conn.log e http.log in TSV Zeek o JSON per riga."""

import argparse
from collections import Counter
import ipaddress
import json
import math
from pathlib import Path
import time

from casm_analysis import SUBNET


# Leggo un record alla volta, controllando i campi necessari al tipo di log richiesto.
def records(path, kind, skipped):
    # Nel TSV uso l'intestazione #fields. Nel JSON i nomi sono già in ogni riga.
    columns = []
    required = {"ts", "id.orig_h", "id.resp_h", "id.resp_p",
                "proto" if kind == "conn" else "method"}
    with Path(path).open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            line = line.rstrip("\r\n")
            if not line:
                continue
            # Un segmento di tipo diverso viene respinto prima del riepilogo.
            if line.startswith("#path\t") and line.split("\t")[1] != kind:
                raise ValueError(f"{path}: atteso un log {kind}")
            if line.startswith("#fields\t"):
                columns = line.split("\t")[1:]
                if not required.issubset(columns):
                    raise ValueError(f"{path}: campi {kind} mancanti")
            if line.startswith("#"):
                continue
            try:
                if line.startswith("{"):
                    row = json.loads(line)
                else:
                    values = line.split("\t")
                    if len(columns) != len(values):
                        raise ValueError
                    row = dict(zip(columns, values))
                if not required.issubset(row):
                    raise ValueError
                # Valido timestamp, indirizzi e porta prima di consegnare il record ai contatori.
                ts = float(row["ts"])
                src = ipaddress.ip_address(row["id.orig_h"])
                dst = ipaddress.ip_address(row["id.resp_h"])
                port = int(row["id.resp_p"])
                if not math.isfinite(ts) or not 0 <= port <= 65535:
                    raise ValueError
            # Le righe non valide vengono contate a parte e non fermano la lettura delle successive.
            except (ValueError, TypeError, OverflowError):
                skipped[kind] += 1
                continue
            yield ts, src, dst, port, row


# Costruisco un riepilogo delle osservazioni nel periodo e nella rete selezionati.
def summarize_conn_log(path, *, network=SUBNET, allowed_ports=None, since=None, until=None,
                       http_log=None):
    subnet = ipaddress.ip_network(network)
    allowed = allowed_ports or {}
    totals, pairs, unexpected, attempts, udp53, http, skipped = (Counter() for _ in range(7))

    def in_window(file, kind):
        # Includo anche gli estremi della finestra. Basta un endpoint nella rete osservata.
        for ts, src, dst, port, row in records(file, kind, skipped):
            if (since is None or ts >= since) and (until is None or ts <= until):
                if src in subnet or dst in subnet:
                    yield str(src), str(dst), port, row

    for src, dst, port, row in in_window(path, "conn"):
        proto, state = str(row["proto"]).lower(), row.get("conn_state")
        # Conto i singoli record e li raggruppo per endpoint, protocollo e porta.
        totals[proto] += 1
        pairs[src, dst, proto, port] += 1
        # Il contatore UDP/53 descrive traffico diretto alla porta, senza provare una risposta DNS.
        if proto == "udp" and port == 53 and ipaddress.ip_address(dst) in subnet:
            udp53[src, dst] += 1
        # Separo i tentativi senza risposta dagli stati usati per le connessioni stabilite.
        if proto == "tcp" and state == "S0":
            attempts[src, dst, port] += 1
        established = state in ("SF", "S1", "S2", "S3", "RSTO")
        if proto == "tcp" and established and dst in allowed and port not in allowed[dst]:
            unexpected[src, dst, port] += 1

    # Nel JSON riporto al massimo dieci gruppi, con il numero delle loro occorrenze.
    def top(counter, keys):
        return [dict(zip(keys, key), occorrenze=n) for key, n in counter.most_common(10)]

    endpoints = ("origine", "destinazione", "porta")
    result = {
        "origine": str(path), "dal_timestamp": since, "al_timestamp": until,
        "flussi_esaminati": sum(totals.values()), "protocolli": dict(totals),
        "conversazioni_principali": top(pairs, ("origine", "destinazione", "protocollo", "porta")),
        "connessioni_su_porte_non_previste": top(unexpected, endpoints),
        "tentativi_tcp_senza_risposta_principali": top(attempts, endpoints),
        "traffico_udp_53": top(udp53, ("origine", "destinazione")),
        # Il riepilogo descrive il traffico osservato e non avvia interventi.
        "attiva_playbook": False,
    }
    # I dettagli HTTP vengono dal log applicativo facoltativo, non dalla sola porta.
    if http_log:
        try:
            for _, dst, port, row in in_window(http_log, "http"):
                http[dst, port, str(row["method"]), str(row.get("status_code", "-"))] += 1
            result["http"] = {"origine": str(http_log), "richieste": sum(http.values()),
                              "principali": top(http, ("destinazione", "porta", "metodo", "stato"))}
        # Un log HTTP non leggibile non elimina il riepilogo delle connessioni.
        except (OSError, ValueError) as exc:
            result["http"] = {"origine": str(http_log), "errore": str(exc)}
    result["righe_scartate"] = dict(skipped)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--http-log", type=Path)
    parser.add_argument("--network", default=SUBNET)
    parser.add_argument("--minutes", type=float, default=0, help="0 legge tutto il file")
    parser.add_argument("--output", type=Path, help="scrive un nuovo file JSON")
    args = parser.parse_args()
    if not math.isfinite(args.minutes) or args.minutes < 0:
        parser.error("--minutes deve essere finito e >= 0")
    # Con zero minuti leggo tutto il file. Altrimenti calcolo la finestra a partire dall'ora corrente.
    end = time.time() if args.minutes else None
    try:
        result = summarize_conn_log(args.log, network=args.network, http_log=args.http_log,
                                    since=end - 60 * args.minutes if end else None, until=end)
        output = json.dumps(result, ensure_ascii=False, indent=2)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            # Creo un nuovo risultato senza sovrascrivere un file già presente.
            with args.output.open("x", encoding="utf-8") as stream:
                print(output, file=stream)
        print(output)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Errore: {exc}\n")
