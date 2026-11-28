"""Pubblica le misure CASM nella vista IVRE. Si esegue nel backend."""
import argparse
import re

SOURCE = "CASM-Lab"
VISIBLE = {"baseline", "Server-SecCheck", "Server-COMPROMISED", "Server-PostCheck", "Server-Remediated"}
# Formati presenti negli orchestratori del progetto.
EXPERIMENT = r"[0-9]{8}-[0-9]{6}-[0-9]+_c[0-9]{3,}"
CYCLE = rf"(?:run|baseline)-(?:[0-9]{{8}}T[0-9]{{12}}Z|[0-9]{{8}}-[0-9]{{6}}(?:-c[0-9]{{3,}})?|{EXPERIMENT})"
TECHNICAL = re.compile(
    rf"{CYCLE}(?:-(?:discovery|services|incident|verify-172\.17\.0\.[0-9]{{1,3}}-(?:4444|8888)))?"
    rf"|verify-{EXPERIMENT}"
    r"|profilo-tcp-1-(?:10000|65535)-(?:light|deep)|Rete-Discovery|Post-TCP-(?:4444|8888)"
)


# Il ciclo e gli IP attesi arrivano dal report. Il parametro write abilita la pubblicazione.
def publish(db, cycle, expected, write):
    from ivre.view import nmap_to_view, to_view

    if not re.fullmatch(CYCLE, cycle) or not expected:
        raise ValueError("Servono il ciclo e gli indirizzi del suo report")
    # Limito la lettura alla sorgente CASM e al ciclo richiesto.
    query = db.nmap.flt_and(db.nmap.searchsource(SOURCE), db.nmap.searchcategory(cycle))
    # Per ogni IP raccolgo le fasi che devono sopravvivere nella vista.
    roles = {}
    for host in db.nmap.get(query):
        roles.setdefault(str(host["addr"]), set()).update(VISIBLE.intersection(host.get("categories", [])))
    # La conversione e la fusione di porte e servizi restano quelle di IVRE.
    rows = list(to_view([nmap_to_view(query)], db.data))
    # La vista va aggiornata solo quando copre tutti gli host previsti dal report.
    if (sorted(str(row["addr"]) for row in rows) != sorted(expected) or set(roles) != set(expected)
            or any("Server-SecCheck" not in tags for tags in roles.values())):
        raise ValueError("Host o misure servizi diversi dal report: pubblicazione sospesa")
    # Conservo il tempo della misura per controllare poi la scheda riletta.
    times = {}
    for row in rows:
        addr = str(row["addr"])
        times[addr] = row["endtime"]
        # Pubblico le categorie leggibili, lasciando quelle tecniche nelle acquisizioni originali.
        row["categories"] = sorted(VISIBLE.intersection(row.get("categories", [])))
        if set(row["categories"]) != roles[addr]:
            raise ValueError(f"Fasi mancanti nella conversione IVRE per {addr}")
        print(addr, *row["categories"])
    store = db.view.store_or_merge_host
    # In anteprima stampo soltanto. La scrittura richiede il sottocomando pubblica.
    if write:
        for row in rows:
            store(row)
        # Dopo la scrittura rileggo la vista e verifico fasi e timestamp.
        for addr, tags in roles.items():
            flt = db.view.flt_and(db.view.searchhost(addr), db.view.searchsource(SOURCE))
            saved = list(db.view.get(flt))
            if (len(saved) != 1 or not tags.issubset(saved[0].get("categories", []))
                    or not saved[0].get("endtime") or saved[0]["endtime"] < times[addr]):
                raise ValueError(f"Vista non confermata per {addr}")


# La pulizia riguarda solo le categorie tecniche delle schede CASM nel laboratorio.
def tidy(view, collection, write):
    query = view.flt_and(view.searchnet("172.17.0.0/24"), view.searchsource(SOURCE))
    for row in view.get(query):
        old = row.get("categories", [])
        # Rimuovo soltanto nomi che corrispondono interamente ai formati noti.
        remove = [name for name in old if TECHNICAL.fullmatch(name)]
        if not remove:
            continue
        # Una scheda condivisa può contenere etichette che appartengono ad altre sorgenti.
        if row.get("source") not in ([SOURCE], SOURCE):
            print(row["addr"], "più sorgenti, categorie conservate")
            continue
        # Verifica identità e versione della scheda prima di toccare le sole etichette.
        guard = {"_id": row["_id"], "categories": old, "source": row["source"]}
        if collection.find_one(guard, {"_id": 1}) is None:
            raise ValueError("La raccolta views non corrisponde alla lettura IVRE o la scheda è cambiata")
        print(row["addr"], "categorie tecniche:", ", ".join(remove))
        # L'aggiornamento usa la stessa guardia e non modifica porte o servizi.
        if write and collection.update_one(guard, {"$pull": {"categories": {"$in": remove}}}).matched_count != 1:
            raise ValueError("Scheda modificata durante l'aggiornamento: ripetere l'anteprima")


# I comandi di anteprima e categorie non scrivono senza la richiesta esplicita prevista.
def main():
    from ivre.db import db
    import os
    from pymongo import MongoClient

    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    for mode in ("anteprima", "pubblica"):
        cmd = sub.add_parser(mode)
        cmd.add_argument("ciclo")
        cmd.add_argument("ip", nargs="+")
    sub.add_parser("categorie").add_argument("--applica", action="store_true")
    args = parser.parse_args()
    # La pulizia usa la raccolta views dello stesso database letto dal backend IVRE.
    if args.mode == "categorie":
        # Nello stack fornito backend e dashboard usano il database ivre.
        with MongoClient(os.environ["IVRE_DB_URL"], serverSelectionTimeoutMS=5000) as client:
            tidy(db.view, client.get_default_database(default="ivre")["views"], args.applica)
    else:
        publish(db, args.ciclo, args.ip, args.mode == "pubblica")


if __name__ == "__main__":
    main()
