#!/usr/bin/env python3
"""Inventario dei servizi e risposta agli scenari CASM sul bridge di laboratorio."""

import argparse
from contextlib import contextmanager
import copy
from datetime import datetime, timezone
import fcntl
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

from casm_analysis import (GATEWAY, REQUIRED, SUBNET, WHITELIST, compare_snapshots,
                           host_ip, read_scan, snapshot)
from threat_simulator import ROGUES, run, stop_listener
from zeek_observer import records, summarize_conn_log

# Tengo i report accanto al progetto anche se lancio il monitor da un'altra cartella.
RUNS = Path(__file__).resolve().parent / "runs"
BACKEND = "ivre_backend"
NET = ipaddress.ip_network(SUBNET)
# Questi container fanno parte dello stack IVRE, quindi li escludo dall'inventario dei server.
INFRA = re.compile(r"(?:[0-9a-f]{12}_)?(?:ivre_backend|ivre_dashboard|ivre_db|ivredoku|ivreuwsgi)")


def now():
    # Uso UTC per leggere misure e report con lo stesso riferimento temporale.
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def write_json(path, value):
    # Passo da un file temporaneo per evitare che il report resti scritto a metà.
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def inventory():
    # Prima della scansione verifico che il bridge sia quello previsto dal laboratorio.
    bridge, = json.loads(run(["docker", "network", "inspect", "bridge"], 20))
    if not any(cfg.get("Gateway") == GATEWAY and NET.subnet_of(ipaddress.ip_network(cfg["Subnet"]))
               for cfg in bridge["IPAM"]["Config"] if ":" not in cfg.get("Subnet", ":")):
        raise RuntimeError(f"Bridge incompatibile con {SUBNET}, gateway {GATEWAY}")
    interface = (bridge.get("Options") or {}).get("com.docker.network.bridge.name", "docker0")
    if interface != "docker0":
        raise RuntimeError(f"Interfaccia del bridge inattesa: {interface}")
    # Per ogni IP tengo il nome per il confronto e l'ID Docker per i controlli prima di intervenire.
    names, ids, excluded = {}, {}, {GATEWAY}
    for ident, item in (bridge["Containers"] or {}).items():
        name = item["Name"]
        ip = item["IPv4Address"].split("/")[0]
        if not ip or ipaddress.ip_address(ip) not in NET:
            # Se manca un server atteso, fermo il ciclo invece di confrontare una rete incompleta.
            if name in REQUIRED:
                raise RuntimeError(f"{name} fuori dall'ambito {SUBNET}: {ip}")
            continue
        if INFRA.fullmatch(name):
            excluded.add(ip)
        else:
            names[ip], ids[ip] = name, ident
    return names, ids, excluded


def scan(path, options, timeout):
    # Ogni scansione ha il suo XML. Un file già presente va conservato come evidenza.
    if path.exists():
        raise RuntimeError(f"XML già presente: {path}")
    run(["nmap", "-n", "-e", "docker0", *options, "-oX", str(path)], timeout)
    return read_scan(path)


@contextmanager
def backend_file(path):
    # Uso una cartella separata per ogni copia passata al container IVRE.
    folder = run(["docker", "exec", BACKEND, "mktemp", "-d", "/tmp/casm.XXXXXXXX"], 15)
    if not re.fullmatch(r"/tmp/casm\.[a-zA-Z0-9]+", folder):
        raise RuntimeError("Directory temporanea IVRE inattesa")
    remote = f"{folder}/{path.name}"
    try:
        run(["docker", "cp", str(path), f"{BACKEND}:{remote}"], 40)
        yield remote
    finally:
        # Pulisco solo i file temporanei del backend. L'originale resta nella cartella del ciclo.
        try:
            run(["docker", "exec", BACKEND, "rm", "-f", remote], 15)
            run(["docker", "exec", BACKEND, "rmdir", folder], 15)
        except RuntimeError as exc:
            print(f"[IVRE] File temporaneo da controllare: {folder} ({exc})", file=sys.stderr)


def archive(path, phase, roles, expected):
    # Le categorie legano ogni acquisizione al ciclo e alla fase che l'ha prodotta.
    cycle = path.parent.name
    categories = [cycle, *roles]
    if phase.startswith("verify-"):
        # Un host può avere più post-verifiche nello stesso ciclo. Le distinguo per porta.
        categories.append("Post-TCP-" + phase.rsplit("-", 1)[1])
    with backend_file(path) as remote:
        run(["docker", "exec", BACKEND, "ivre", "scan2db", "-s", "CASM-Lab",
             "-c", ",".join(categories), remote], 150)
    # La sorgente e i ruoli distinguono le misure dello stesso ciclo.
    query = """from ivre.db import db
import sys
store = db.nmap
required = set(sys.argv[2:])
checks = [store.searchsource("CASM-Lab"), *(store.searchcategory(t) for t in required - {"Server-Remediated"})]
if sys.argv[1] == "services":
    checks.append(store.searchcategory("Server-COMPROMISED", neg=True))
for host in store.get(store.flt_and(*checks)):
    if not required.issubset(host.get("categories", [])):
        raise ValueError("Categorie archiviate incomplete")
    print(host["addr"])
"""
    result = run(["docker", "exec", BACKEND, "python3", "-c", query, phase, *categories], 40)
    # Dopo l'importazione rileggo gli host per controllare che le evidenze ci siano davvero.
    if sorted(result.splitlines()) != sorted(expected):
        raise RuntimeError(f"IVRE: host archiviati diversi da quelli attesi ({cycle}, {phase})")
    print(f"[IVRE] {cycle} {phase}: {len(expected)} host")


def policy(hosts, names):
    # Un host sconosciuto e una porta inattesa possono produrre due segnalazioni distinte.
    events = []
    for ip, ports in hosts.items():
        name = names.get(ip)
        if name not in WHITELIST:
            events.append({"ip": ip, "container": name, "motivo": "host non autorizzato"})
        for port in sorted(ports.keys() - WHITELIST.get(name, set())):
            events.append({"ip": ip, "container": name, "porta": port, "motivo": "porta non autorizzata"})
    return events


def clean_baseline(hosts, names):
    # Accetto il riferimento solo se ritrovo tutti i server e i servizi richiesti.
    errors = [f"{e['ip']} {e['motivo']} {e.get('porta', '')}" for e in policy(hosts, names)]
    by_name = {names.get(ip): ports for ip, ports in hosts.items()}
    for name, required in REQUIRED.items():
        if name not in by_name:
            errors.append(f"{name} assente")
        elif missing := required - by_name[name].keys():
            errors.append(f"{name} senza TCP {sorted(missing)}")
    # La pagina di prova rimasta nel lab non deve diventare il nuovo stato normale.
    web = by_name.get("server_web", {}).get(80, {})
    if web.get("titolo_http") in ("CASM DEFACEMENT", "CASM DEFACEMENT TEST"):
        errors.append("pagina dimostrativa S09 presente")
    if errors:
        raise ValueError("Baseline respinta: " + ", ".join(errors))


def archive_services(path, root, hosts, events, baseline, profile):
    # Separo gli host segnalati dagli altri senza perdere l'XML completo della scansione.
    flagged = {event["ip"] for event in events}
    mode = "deep" if profile["deep"] else "light"
    roles = ["Server-SecCheck", f"profilo-tcp-{profile['porte']}-{mode}"] + (["baseline"] if baseline else [])
    for ips, phase, extra in ((hosts.keys() - flagged, "services", []),
                              (flagged, "incident", ["Server-COMPROMISED"])):
        if not ips:
            continue
        file = path
        if len(ips) < len(hosts):
            # L'XML integrale resta come evidenza. Ogni host entra in IVRE una volta.
            subset = copy.deepcopy(root)
            for host in subset.findall("host"):
                if host_ip(host) not in ips:
                    subset.remove(host)
            # Nei file parziali il conteggio deve corrispondere agli host rimasti.
            counts = subset.find("runstats/hosts")
            if counts is not None:
                counts.attrib.update(up=str(len(ips)), down="0", total=str(len(ips)))
            subset.find("runstats/finished").attrib.pop("summary", None)
            file = path.with_name("regolari.xml" if phase == "services" else "segnalati.xml")
            ET.ElementTree(subset).write(file, encoding="utf-8", xml_declaration=True)
        archive(file, phase, roles + extra, ips)


def same_container(ident, ip, name):
    # Prima della risposta controllo che l'ID punti al container attivo con il nome e l'IP attesi.
    fmt = '{{.Name}}|{{.State.Running}}|{{with index .NetworkSettings.Networks "bridge"}}{{.IPAddress}}{{end}}|{{.Config.Image}}'
    data = run(["docker", "inspect", "-f", fmt, ident], 15).split("|")
    if len(data) != 4 or data[:3] != ["/" + name, "true", ip]:
        raise RuntimeError("Identità o IP del container cambiati")
    return data[3]


def verify_listener(folder, ident, ip, name, port, event):
    # La post-verifica ha un XML a parte, così si può confrontare con la misura iniziale.
    path = folder / f"verify-{ip}-{port}.xml"
    root = scan(path, ["-sT", "-Pn", "--max-retries", "1", "-p", str(port), ip], 45)
    if set(snapshot(root, expected_ports=str(port))) != {ip}:
        raise ValueError("Post-verifica su un host inatteso")
    host = next(h for h in root.findall("host") if host_ip(h) == ip)
    node = host.find(f"ports/port[@protocol='tcp'][@portid='{port}']/state")
    if node is None:
        # Qui ho scansionato una sola porta, quindi posso usare anche lo stato raggruppato.
        node = host.find("ports/extraports[@count='1']")
    state = node.get("state", "unknown") if node is not None else "unknown"
    event.update(verifica=state, xml_verifica=path.name, verifica_in_ivre=False)
    roles = ["Server-PostCheck"]
    try:
        # Associo la chiusura al container giusto prima di aggiungere l'etichetta di risoluzione.
        same_container(ident, ip, name)
        if state == "closed":
            roles.append("Server-Remediated")
    finally:
        archive(path, f"verify-{ip}-{port}", roles, {ip})
        event["verifica_in_ivre"] = True
    # Per segnare la porta come risolta mi serve una misura esplicita di chiusura.
    event["esito"] = {"closed": "risolto", "open": "ancora aperta"}.get(state, "da verificare")


def respond(event, ident, folder):
    # I playbook valgono solo per i servizi di prova riconosciuti e associati a un ID Docker.
    name, ip, port = event["container"], event["ip"], event.get("porta")
    listener = name == "server_web" and port in (4444, 8888)
    redis = name == "casm_rogue_redis" and port == 6379
    if not ident or not (listener or redis):
        return
    event["id_docker"] = ident
    event["azione"] = "termina listener" if listener else "arresta Redis di prova"
    event["esito"] = "da verificare"
    try:
        # Ricontrollo l'identità del container perché l'IP potrebbe essere stato riassegnato.
        img = same_container(ident, ip, name)
        if listener:
            stop_listener(ident, 4 if port == 4444 else 5)
            time.sleep(0.5)
            verify_listener(folder, ident, ip, name, port, event)
        else:
            if img != ROGUES[name]:
                raise ValueError("Immagine diversa da quella del simulatore")
            run(["docker", "stop", "--time", "5", ident], 30)
            # Per Redis verifico che l'ID non sia più in esecuzione dopo il comando di arresto.
            running = run(["docker", "ps", "-q", "--no-trunc", "--filter", f"id={ident}"], 15)
            event.update(verifica="ancora attivo" if running else "ID non in esecuzione",
                         esito="da verificare" if running else "arrestato verificato")
    except (RuntimeError, ValueError, OSError, ET.ParseError) as exc:
        event["dettaglio"] = str(exc)


def baseline_for(profile):
    # Il puntatore individua l'ultima baseline accettata e il suo XML originale.
    pointer = RUNS / "baseline.json"
    if not pointer.is_file():
        raise ValueError("Baseline assente: acquisirla con --baseline")
    ref = json.loads(pointer.read_text(encoding="utf-8"))
    if not isinstance(ref, dict) or not isinstance(ref.get("nomi"), dict):
        raise ValueError("Indice della baseline illeggibile")
    # Confronto misure con lo stesso profilo per evitare differenze dovute alle opzioni di scansione.
    if ref.get("profilo") != profile:
        raise ValueError("Profilo diverso dalla baseline (porte o --deep)")
    # Riapro solo una directory con il nome di una baseline generata dal monitor.
    category = ref.get("categoria")
    if not isinstance(category, str) or not re.fullmatch(r"baseline-[0-9TZ-]+", category):
        raise ValueError("Riferimento baseline non valido")
    old = snapshot(read_scan(RUNS / category / "services.xml"), expected_ports=profile["porte"])
    clean_baseline(old, ref["nomi"])
    return ref, old


def scan_services(path, targets, profile, args):
    # Misuro i servizi solo sugli host trovati nella discovery dello stesso ciclo.
    options = ["-Pn", "-sS", "-sV", "-T4", "-p", profile["porte"], "--script", "http-title"]
    options += ["-O", "--traceroute"] if args.deep else ["--version-light"]
    root = scan(path, options + sorted(targets), 1800 if args.all_ports else 900)
    hosts = snapshot(root, expected_ports=profile["porte"])
    if hosts.keys() != targets.keys():
        raise ValueError("Scansione servizi parziale rispetto alla discovery")
    return root, hosts


def check_inventory(hosts, names, ids):
    # Se Docker ha cambiato l'associazione tra IP e container durante la scansione, scarto la misura.
    new_names, new_ids, new_excluded = inventory()
    if any((names.get(ip), ids.get(ip)) != (new_names.get(ip), new_ids.get(ip))
           or ip in new_excluded for ip in hosts):
        raise ValueError("Inventario Docker cambiato durante la scansione")


def cycle(args):
    # Tengo assieme discovery, servizi, verifiche e report sotto lo stesso identificativo.
    category = ("baseline-" if args.baseline else "run-") + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    folder = RUNS / category
    folder.mkdir()
    profile = {"rete": SUBNET, "porte": "1-65535" if args.all_ports else "1-10000", "deep": args.deep}
    report = {"categoria": category, "inizio": now(), "profilo": profile, "eventi": [],
              "solo_osservazione": args.observe_only, "stato": "in corso"}
    path = folder / "report.json"
    write_json(path, report)
    print(f"[CICLO] {category}", flush=True)
    try:
        # Un ciclo ordinario parte da una baseline già validata con lo stesso profilo.
        if not args.baseline:
            ref, old = baseline_for(profile)
            report["baseline"] = ref["categoria"]
        names, ids, excluded = inventory()
        # Prima rilevo gli host del laboratorio. Poi misuro le porte sui soli indirizzi ottenuti.
        discovery = folder / "discovery.xml"
        targets = snapshot(scan(discovery, ["-sn", "--exclude", ",".join(sorted(excluded)), SUBNET], 120))
        if not targets or set(targets) & excluded:
            raise RuntimeError("Discovery vuota o contenente infrastruttura esclusa")
        report["nomi"] = {ip: names.get(ip) for ip in targets}
        archive(discovery, "discovery", ["Rete-Discovery"], targets)
        file = folder / "services.xml"
        root, hosts = scan_services(file, targets, profile, args)
        check_inventory(hosts, names, ids)
        events = report["eventi"] = policy(hosts, names)
        if args.baseline:
            clean_baseline(hosts, names)
        else:
            report["delta"] = compare_snapshots(old, hosts, ref["nomi"], names)
            # Un cambio del titolo sul server Web è una segnalazione anche con la stessa porta aperta.
            for change in report["delta"]["servizi_variati"]:
                ip = change["ip"]
                title = change["differenze"].get("titolo_http")
                if title and names.get(ip) == "server_web" and change["porta"] == 80:
                    events.append({"ip": ip, "container": "server_web", "porta": 80,
                                   "motivo": "titolo HTTP variato", **title})
            print("[DELTA]", json.dumps(report["delta"], ensure_ascii=False))
        # La segnalazione parte come manuale. Solo un playbook applicabile cambia l'esito.
        for event in events:
            event.update(azione="escalation manuale", esito="manuale")
        if args.zeek_log:
            # Allego le osservazioni passive al report senza usarle per avviare i playbook.
            end = time.time()
            allowed = {ip: WHITELIST[name] for ip, name in names.items() if name in WHITELIST}
            try:
                report["zeek"] = summarize_conn_log(args.zeek_log, allowed_ports=allowed, http_log=args.zeek_http,
                                                    since=end - 60 * args.zeek_minutes, until=end)
            except (OSError, ValueError) as exc:
                report["zeek"] = {"errore": str(exc)}
            print("[ZEEK]", report["zeek"].get("errore", f"{report['zeek'].get('flussi_esaminati', 0)} flussi"))
        write_json(path, report)
        # Prima di intervenire conservo la misura che ha fatto scattare la segnalazione.
        archive_services(file, root, hosts, events, args.baseline, profile)
        # Nella baseline e in sola osservazione raccolgo evidenze senza cambiare i servizi.
        if not args.baseline and not args.observe_only:
            for event in events:
                respond(event, ids.get(event["ip"]), folder)
                write_json(path, report)
        # Aggiorno la scheda IVRE dopo aver registrato anche le eventuali misure di verifica.
        with backend_file(Path(__file__).with_name("ivre_casm.py")) as helper:
            run(["docker", "exec", BACKEND, "python3", helper, "pubblica", category, *sorted(hosts)], 180)
        pending = any(e["esito"] in ("da verificare", "ancora aperta") for e in events)
        report["stato"] = "verifiche pendenti" if pending else "completato"
        report["fine"] = now()
        write_json(path, report)
        if args.baseline:
            # Aggiorno il riferimento solo quando la nuova misura è stata archiviata.
            write_json(RUNS / "baseline.json", {k: report[k] for k in ("categoria", "profilo", "nomi")})
        for e in events:
            print("[SOAR]", e["ip"], e.get("porta", ""), e["motivo"], "→", e["esito"])
    except (ValueError, RuntimeError, OSError, ET.ParseError, KeyError, KeyboardInterrupt) as exc:
        # Lascio un report consultabile anche se un controllo interrompe il ciclo.
        report.update(stato="incompleto", errore=str(exc) or "interrotto", fine=now())
        write_json(path, report)
        raise
    finally:
        print(f"[REGISTRO] {path}", flush=True)


def import_flow(file):
    # Dall'area dei cicli tengo separate le ricevute degli invii a IVRE Flow.
    out = RUNS / "flow"
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temp:
        local = Path(temp) / "conn.log"
        # Uso la stessa copia del log per il controllo, l'impronta e l'invio a IVRE.
        shutil.copyfile(file, local)
        digest = hashlib.sha256()
        last = b""
        paths, closes, rows = 0, 0, 0
        with local.open("rb") as stream:
            for line in stream:
                digest.update(line)
                if line.strip():
                    last = line.rstrip()
                    if last.startswith(b"#path\t") and last != b"#path\tconn":
                        raise ValueError("Il segmento contiene un log diverso da conn")
                    paths += last == b"#path\tconn"
                    closes += last.startswith(b"#close\t")
                    rows += not last.startswith(b"#")
        # Accetto solo un segmento terminato e verifico che il parser legga tutte le righe dati.
        if paths != 1 or closes != 1 or not rows or not last.startswith(b"#close\t"):
            raise ValueError("Flow richiede un singolo conn.log TSV Zeek chiuso e con dati")
        if sum(1 for _ in records(local, "conn", {"conn": 0})) != rows:
            raise ValueError("Righe conn.log non valide: importazione sospesa")
        sha = digest.hexdigest()
        receipt = out / f"{sha}.json"
        # La ricevuta evita di importare due volte lo stesso log, anche se viene rinominato.
        if receipt.exists():
            data = json.loads(receipt.read_text(encoding="utf-8"))
            if data["stato"] == "comando completato":
                print("[FLOW] Già inviato:", receipt)
                return
            raise RuntimeError(f"Invio precedente incerto: consultare IVRE e {receipt}")
        help_text = run(["docker", "exec", BACKEND, "ivre", "zeek2db", "--help"])
        options = ["--no-cleanup"] if "--no-cleanup" in help_text else []
        with backend_file(local) as remote:
            # Se il comando si interrompe, la ricevuta resta incerta e l'invio va controllato in IVRE.
            data = {"sha256": sha, "file": str(file), "righe": rows, "data": now(), "stato": "incerto"}
            with receipt.open("x", encoding="utf-8") as stream:
                json.dump(data, stream)
            run(["docker", "exec", BACKEND, "ivre", "zeek2db", *options, remote], 180)
            data["stato"] = "comando completato"
            write_json(receipt, data)
        print(f"[FLOW] Comando concluso per {rows} righe. Verificare la conversazione in IVRE. {receipt}")


def main():
    # Acquisizione della baseline e importazione di un log sono operazioni separate.
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--baseline", action="store_true", help="acquisisce il riferimento dei cinque server")
    mode.add_argument("--import-flow", type=Path, metavar="CONN.LOG", help="invia un segmento TSV chiuso a IVRE Flow")
    p.add_argument("--once", action="store_true", help="un solo ciclo")
    p.add_argument("--deep", "--full", action="store_true", help="aggiunge OS e traceroute al profilo servizi")
    p.add_argument("--all-ports", action="store_true", help="TCP 1–65535 (predefinito 1–10000)")
    p.add_argument("--observe-only", action="store_true", help="registra gli eventi senza eseguire i playbook")
    p.add_argument("--zeek-log", type=Path, help="conn.log per il registro del ciclo")
    p.add_argument("--zeek-http", type=Path, help="http.log dello stesso sensore")
    p.add_argument("--zeek-minutes", type=float, default=10)
    p.add_argument("--interval", type=int, default=35)
    args = p.parse_args()
    if args.zeek_http and not args.zeek_log:
        p.error("--zeek-http richiede --zeek-log")
    if args.interval < 1 or not math.isfinite(args.zeek_minutes) or args.zeek_minutes <= 0:
        p.error("Intervallo e finestra temporale devono essere positivi")
    if args.import_flow:
        # L'importazione usa un file già raccolto e non avvia il monitor.
        import_flow(args.import_flow)
        return
    if os.geteuid() != 0:
        p.error("La scansione sul bridge richiede sudo")
    RUNS.mkdir(exist_ok=True)
    # Una sola istanza alla volta può scrivere report e baseline in questa copia.
    with (RUNS / "monitor.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Monitor già attivo in questa copia") from None
        while True:
            try:
                cycle(args)
            except (ValueError, RuntimeError, OSError, ET.ParseError, KeyError) as exc:
                # In un ciclo singolo restituisco subito l'errore. Il monitor continuo può riprovare.
                if args.baseline or args.once:
                    raise
                print(f"[ERRORE] {exc}", file=sys.stderr)
            if args.baseline or args.once:
                return
            time.sleep(args.interval)


if __name__ == "__main__":
    # Conservo un codice di uscita diverso da zero in caso di errore o interruzione.
    try:
        main()
    except (RuntimeError, OSError, ValueError, ET.ParseError, KeyError) as exc:
        sys.exit(str(exc))
    except KeyboardInterrupt:
        sys.exit(130)
