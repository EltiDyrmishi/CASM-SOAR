#!/usr/bin/env python3
"""Confronta due inventari di servizi, da XML Nmap o da categorie IVRE."""

import argparse
import ipaddress
import json
import sys
import xml.etree.ElementTree as ET

SUBNET = "172.17.0.0/24"
GATEWAY = "172.17.0.1"
# Le porte richieste servono alla baseline. La whitelist ammette anche la 443 del Web.
REQUIRED = {
    "server_web": {80}, "server_db": {3306}, "server_redis": {6379},
    "server_ftp": {21}, "server_smtp": {1025, 8025},
}
WHITELIST = {**REQUIRED, "server_web": {80, 443}}


# Accetto soltanto XML conclusi con successo e senza host andati in timeout.
def read_scan(path):
    root = ET.parse(path).getroot()
    if root.tag != "nmaprun" or root.find("./runstats/finished[@exit='success']") is None:
        raise ValueError(f"Scansione Nmap incompleta: {path}")
    if root.find("./host[@timedout='true']") is not None:
        raise ValueError(f"Tempo di scansione esaurito per un host: {path}")
    return root


# Per il confronto uso il solo indirizzo IPv4 del record Nmap.
def host_ip(host):
    address = host.find("address[@addrtype='ipv4']")
    return address.get("addr") if address is not None else None


# Il profilo dichiarato permette di confrontare scansioni dello stesso intervallo TCP.
def tcp_range(root):
    info = root.find("scaninfo[@protocol='tcp']")
    return info.get("services") if info is not None else None


# Preferisco il titolo strutturato da NSE e uso la sua uscita testuale come alternativa.
def http_title(output, title=None):
    if title:
        return title.strip()
    output = (output or "").strip().splitlines()
    # Un errore dello script non diventa un titolo da confrontare.
    if not output or output[0].startswith(("ERROR", "Failed", "Did not follow redirect")):
        return ""
    if output[0].startswith("Site doesn't have a title"):
        return "(senza titolo)"
    return output[0]


# Riduco ogni host a porte aperte e campi applicativi, nello stesso formato usato per IVRE.
def snapshot(root, network=SUBNET, expected_ports=None):
    subnet = ipaddress.ip_network(network)
    hosts = {}
    # Se è indicato un profilo atteso, controllo sia il range sia il numero di porte.
    if expected_ports and tcp_range(root) != expected_ports:
        raise ValueError("Intervallo TCP inatteso nell'XML")
    if expected_ports:
        size = 0
        for group in expected_ports.split(","):
            bounds = group.split("-")
            size += int(bounds[-1]) - int(bounds[0]) + 1
        if int(root.find("scaninfo[@protocol='tcp']").get("numservices", "0")) != size:
            raise ValueError("Numero di porte incoerente nell'XML")
    for host in root.findall("host"):
        ip = host_ip(host)
        # Escludo il gateway e gli host non attivi o senza IPv4.
        if host.find("status[@state='up']") is None or not ip or ip == GATEWAY:
            continue
        if ipaddress.ip_address(ip) not in subnet:
            continue
        ports = {}
        nodes = host.findall("./ports/port[@protocol='tcp']")
        if expected_ports:
            # Le porte riassunte in extraports partecipano al controllo di completezza.
            count = len(nodes) + sum(int(p.get("count", "0")) for p in host.findall("./ports/extraports"))
            if count != size:
                raise ValueError(f"Risultati porte incompleti per {ip}")
        # Nell'inventario entrano solo le porte esplicitamente aperte.
        for node in nodes:
            if node.find("state[@state='open']") is None:
                continue
            port = int(node.get("portid", "0"))
            if not 1 <= port <= 65535:
                raise ValueError(f"Porta fuori intervallo per {ip}")
            svc = node.find("service")
            fields = dict(svc.attrib) if svc is not None else {}
            ports[port] = {k: fields.get(k, "") for k in ("name", "product", "version")}
            # Il nome associato alla porta non prova quale applicazione stia rispondendo.
            if fields.get("method") == "table":
                ports[port]["name"] = ""
            script = node.find("script[@id='http-title']")
            if script is not None:
                ports[port]["titolo_http"] = http_title(script.get("output"), script.findtext("elem[@key='title']"))
        # Conservo anche un host attivo che non espone porte TCP aperte.
        hosts[ip] = ports
    return hosts


def compare_snapshots(before, after, old_names=None, new_names=None):
    # Il nome Docker permette di seguire lo stesso server anche se cambia indirizzo.
    def identities(hosts, names):
        return {("nome", names[ip]) if names and names.get(ip) else ("ip", ip): ip for ip in hosts}
    old, new = identities(before, old_names), identities(after, new_names)
    diff = {
        "host_nuovi": sorted((new[k] for k in new.keys() - old), key=ipaddress.ip_address),
        "host_non_rilevati": sorted((old[k] for k in old.keys() - new), key=ipaddress.ip_address),
        "indirizzi_cambiati": [], "porte_nuove": [], "porte_non_piu_aperte": [], "servizi_variati": [],
    }
    # Confronto porte e servizi solo fra identità presenti in entrambe le misure.
    for key in sorted(old.keys() & new):
        ip, prev = new[key], old[key]
        if ip != prev:
            diff["indirizzi_cambiati"].append({"container": key[1], "prima": prev, "dopo": ip})
        a, b = before[prev], after[ip]
        for port in sorted(b.keys() - a):
            diff["porte_nuove"].append({"ip": ip, "porta": port, "servizio": b[port]})
        # Una porta non più aperta non è necessariamente una porta misurata come closed.
        for port in sorted(a.keys() - b):
            diff["porte_non_piu_aperte"].append({"ip": ip, "porta": port, "servizio": a[port]})
        for port in sorted(a.keys() & b):
            # Un campo mancante in una misura non basta a dimostrare una variazione.
            changes = {f: {"prima": x, "dopo": b[port][f]} for f, x in a[port].items()
                       if x and b[port].get(f) and x != b[port][f]}
            if changes:
                diff["servizi_variati"].append({"ip": ip, "porta": port, "differenze": changes})
    return diff


# Gli XML devono avere lo stesso range TCP prima di calcolare le differenze.
def compare_nmap_files(first, second, network=SUBNET):
    a, b = read_scan(first), read_scan(second)
    ports = tcp_range(a)
    if not ports or ports != tcp_range(b):
        raise ValueError("Servono due scansioni servizi con lo stesso intervallo TCP")
    return compare_snapshots(snapshot(a, network, ports), snapshot(b, network, ports))


# Leggo le acquisizioni della sorgente CASM, non la vista aggregata per host.
def ivre_snapshot(category, network):
    from ivre.db import db
    store = db.nmap
    query = store.flt_and(store.searchcategory(category), store.searchcategory("Server-SecCheck"),
                          store.searchsource("CASM-Lab"))
    result = {}
    profiles = set()
    subnet = ipaddress.ip_network(network)
    for rec in store.get(query):
        ip = str(rec["addr"])
        if rec.get("state", "up") != "up" or ip == GATEWAY or ipaddress.ip_address(ip) not in subnet:
            continue
        # Una categoria con più misure dello stesso IP renderebbe ambiguo il confronto.
        if ip in result:
            raise ValueError(f"Più scansioni per {ip}: scegli una categoria di un solo ciclo")
        # Raccolgo il profilo registrato nelle categorie per controllarne la coerenza.
        profiles.update(tag for tag in rec.get("categories", []) if tag.startswith("profilo-tcp-"))
        ports = result[ip] = {}
        # Normalizzo i campi IVRE nello stesso formato delle misure XML.
        for p in rec.get("ports", []):
            if p.get("protocol") == "tcp" and p.get("state_state") == "open" and p["port"] > 0:
                fields = {k: p.get("service_" + k, "") for k in ("name", "product", "version")}
                if p.get("service_method") == "table":
                    fields["name"] = ""
                for script in p.get("scripts", []):
                    if script.get("id") == "http-title":
                        fields["titolo_http"] = http_title(script.get("output"))
                ports[p["port"]] = fields
    if not result:
        raise ValueError(f"Nessun record servizi per la categoria {category}")
    if len(profiles) > 1:
        raise ValueError("La categoria contiene profili di scansione diversi")
    return result, next(iter(profiles), None)


# Profili diversi fermano il confronto. Se manca un profilo storico segnalo il limite.
def compare_ivre(first, second, network):
    a, old_profile = ivre_snapshot(first, network)
    b, new_profile = ivre_snapshot(second, network)
    if old_profile and new_profile and old_profile != new_profile:
        raise ValueError("Profili IVRE diversi")
    if not old_profile or not new_profile:
        print("Profilo storico non registrato: controllare gli intervalli negli XML.", file=sys.stderr)
    return compare_snapshots(a, b)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prima")
    parser.add_argument("dopo")
    parser.add_argument("--network", default=SUBNET)
    parser.add_argument("--ivre", action="store_true", help="legge due categorie con l'API del backend")
    args = parser.parse_args()
    # La struttura del risultato resta la stessa sia per gli XML sia per IVRE.
    try:
        if args.ivre:
            result = compare_ivre(args.prima, args.dopo, args.network)
        else:
            result = compare_nmap_files(args.prima, args.dopo, args.network)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    except (OSError, ValueError, ET.ParseError, ImportError) as exc:
        parser.exit(1, f"Errore: {exc}\n")
