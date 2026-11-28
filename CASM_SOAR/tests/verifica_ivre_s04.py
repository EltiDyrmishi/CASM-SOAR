"""Rilegge una prova S04 già conclusa. Non scrive nel database."""
import argparse
from copy import deepcopy
import hashlib


# Uno stato raggruppato è utilizzabile solo se appartiene all’unica porta della verifica.
def port_state(row, number, single=False):
    for p in row.get("ports", []):
        if (p.get("protocol"), p.get("port")) == ("tcp", number):
            return p.get("state_state", "indeterminata")
    extra = row.get("extraports", {})
    if single and len(extra) == 1 and not any(p.get("port", -1) > 0 for p in row.get("ports", [])):
        state, counts = next(iter(extra.items()))
        if counts.get("total") == 1:
            return state
    return "non esplicita"


# Confronta le acquisizioni della stessa prova, tenendo separata la scheda aggregata.
def check(cycle, addr):
    from bson.json_util import dumps
    from ivre.db import db
    from ivre.view import merge_host_docs, nmap_record_to_view

    scans = db.nmap
    # Sorgente, ciclo e host limitano la lettura alle acquisizioni della prova richiesta.
    query = scans.flt_and(scans.searchsource("CASM-Lab"), scans.searchcategory(cycle), scans.searchhost(addr))
    records = list(scans.get(query))
    incident = [r for r in records if "Server-COMPROMISED" in r.get("categories", [])
                and port_state(r, 4444) == "open"]
    keys = {"Post-TCP-4444", f"{cycle}-verify-{addr}-4444"}
    post = [r for r in records if "Server-PostCheck" in r.get("categories", [])
            and keys.intersection(r["categories"])]
    # Record mancanti o ambigui impediscono di attribuire con certezza l’esito alla prova.
    if len(incident) != 1 or len(post) != 1:
        raise ValueError("Attesi un incidente e una post-verifica univoca per TCP/4444 nello stesso ciclo")
    before, after = incident[0], post[0]
    # La chiusura richiede un esito attribuibile alla porta e tempi coerenti.
    if (port_state(after, 4444, single=True) != "closed" or "Server-Remediated" not in after["categories"]
            or before["endtime"] > after["endtime"]):
        raise ValueError("Cronologia S04 o chiusura verificata non confermata")
    # L’impronta permette di riconoscere i record letti senza modificarli.
    for name, rec in (("Incidente", before), ("Post-verifica", after)):
        digest = hashlib.sha256(dumps(rec, sort_keys=True).encode()).hexdigest()
        print(name, rec["_id"], rec["endtime"], port_state(rec, 4444, single=name == "Post-verifica"), digest)
    # Riproduce la fusione di queste due misure usando il codice dell'immagine installata.
    merged = merge_host_docs(nmap_record_to_view(deepcopy(before)), nmap_record_to_view(deepcopy(after)))
    print("Fusione in memoria della coppia, TCP/4444:", port_state(merged, 4444))
    # L’ultima scansione dei servizi è una misura distinta dalla verifica mirata appena esaminata.
    recent = scans.flt_and(scans.searchhost(addr), scans.searchsource("CASM-Lab"), scans.searchcategory("Server-SecCheck"))
    latest, = scans.get(recent, sort=[("endtime", -1), ("_id", -1)], limit=1)
    print("Ultima scansione servizi", latest["endtime"], "TCP aperte:",
          sorted(p["port"] for p in latest.get("ports", []) if p.get("protocol") == "tcp" and p.get("state_state") == "open"))
    # Il confronto con la vista mostra perché una scheda storica non equivale allo stato attuale.
    q = db.view.flt_and(db.view.searchhost(addr), db.view.searchsource("CASM-Lab"))
    view, = db.view.get(q)
    print("Scheda aggregata attuale, TCP/4444:", port_state(view, 4444), "| TCP/8888:", port_state(view, 8888))
    print("Categorie della scheda:", ", ".join(view.get("categories", [])))


# Da riga di comando si indicano il ciclo concluso e l’IP da rileggere nel backend.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ciclo")
    parser.add_argument("ip")
    args = parser.parse_args()
    check(args.ciclo, args.ip)
