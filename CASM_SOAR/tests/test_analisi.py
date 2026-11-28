import copy
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET

import casm_analysis as a
import orchestrator as monitor

# Gli XML di esempio restano invariati e rendono ripetibili le differenze attese.
DATI = Path(__file__).parent / "dati"


# Questi casi verificano il confronto usando XML e inventari locali.
class Analisi(unittest.TestCase):
    # Le due fixture contengono differenze note, da ritrovare senza aggiungere altri eventi.
    def test_delta_fra_due_xml(self):
        delta = a.compare_nmap_files(DATI / "baseline.xml", DATI / "scenario.xml")
        self.assertEqual(delta["host_nuovi"], ["172.17.0.7"])
        self.assertEqual([r["porta"] for r in delta["porte_nuove"]], [4444])
        titolo = delta["servizi_variati"][0]["differenze"]["titolo_http"]
        self.assertEqual(titolo, {"prima": "(senza titolo)", "dopo": "CASM DEFACEMENT TEST"})

    # Uno scambio di indirizzi non deve far sembrare nuovi i due server già conosciuti.
    def test_spostamento_e_riuso_ip(self):
        old = {"172.17.0.2": {80: {}}, "172.17.0.3": {3306: {}}}
        new = {"172.17.0.3": {80: {}}, "172.17.0.2": {3306: {}}}
        names = {"172.17.0.2": "web", "172.17.0.3": "db"}
        result = a.compare_snapshots(old, new, names, {ip: ("db" if v == "web" else "web")
                                                       for ip, v in names.items()})
        self.assertEqual(len(result["indirizzi_cambiati"]), 2)
        self.assertFalse(result["porte_nuove"] or result["host_non_rilevati"])

    # Distingue ciò che non è più osservato da una chiusura accertata o da un dato di versione assente.
    def test_assenza_non_equivale_a_chiusura(self):
        before = {"172.17.0.2": {80: {"version": "2.4"}, 8888: {}}, "172.17.0.9": {}}
        current = {"172.17.0.2": {80: {"version": ""}}}
        delta = a.compare_snapshots(before, current)
        self.assertEqual(delta["host_non_rilevati"], ["172.17.0.9"])
        self.assertEqual(delta["porte_non_piu_aperte"][0]["porta"], 8888)
        self.assertEqual(delta["servizi_variati"], [])

    # Gateway, host esterni e host inattivi non devono entrare nel confronto dei servizi aperti.
    def test_filtri_ambito_e_stato(self):
        root = a.read_scan(DATI / "baseline.xml")
        for ip, state in [(a.GATEWAY, "up"), ("192.0.2.9", "up"), ("172.17.0.14", "down")]:
            node = ET.SubElement(root, "host")
            ET.SubElement(node, "status", state=state)
            ET.SubElement(node, "address", addrtype="ipv4", addr=ip)
        self.assertEqual(len(a.snapshot(root)), 5)
        p = root.find("host/ports/port")
        for state in ("filtered", "open|filtered", "closed"):
            p.find("state").set("state", state)
            self.assertFalse(a.snapshot(root)["172.17.0.2"])

    # Una misura parziale o con un altro intervallo non è confrontabile con il riferimento.
    def test_porte_mancanti_e_range(self):
        root = a.read_scan(DATI / "baseline.xml")
        root.find("host/ports/extraports").set("count", "9998")
        with self.assertRaisesRegex(ValueError, "incompleti"):
            a.snapshot(root, expected_ports="1-10000")
        with self.assertRaisesRegex(ValueError, "Intervallo"):
            a.snapshot(root, expected_ports="1-65535")

    # Accetta la porta facoltativa, ma respinge riferimenti incompleti o alterati dal test.
    def test_controllo_baseline_e_443_facoltativa(self):
        base = a.snapshot(a.read_scan(DATI / "baseline.xml"))
        names = dict(zip(base, a.REQUIRED))
        base["172.17.0.2"][443] = {}
        monitor.clean_baseline(base, names)
        for reason in ("host", "obbligatoria", "vietata", "titolo"):
            with self.subTest(reason=reason):
                # Ogni sottocaso riparte dalla stessa baseline per non dipendere dai controlli precedenti.
                current = copy.deepcopy(base)
                if reason == "host":
                    del current["172.17.0.5"]
                elif reason == "obbligatoria":
                    del current["172.17.0.6"][1025]
                elif reason == "vietata":
                    current["172.17.0.2"][23] = {}
                else:
                    current["172.17.0.2"][80]["titolo_http"] = "CASM DEFACEMENT"
                with self.assertRaisesRegex(ValueError, "Baseline respinta"):
                    monitor.clean_baseline(current, names)

    # La policy deve segnalare anche un host senza servizi e valutare le porte in base al ruolo.
    def test_host_senza_porte_e_servizi_sul_ruolo_sbagliato(self):
        events = monitor.policy({"172.17.0.7": {}, "172.17.0.2": {21: {}, 23: {}, 3306: {}}},
                                {"172.17.0.2": "server_web"})
        self.assertEqual([e.get("porta") for e in events], [None, 21, 23, 3306])

    # Un nome convenzionale o un errore dello script non devono diventare informazioni applicative certe.
    def test_fingerprint_da_tabella_o_titolo_assente(self):
        root = a.read_scan(DATI / "baseline.xml")
        svc = root.find("host/ports/port/service")
        svc.set("method", "table")
        self.assertEqual(a.snapshot(root)["172.17.0.2"][80]["name"], "")
        self.assertEqual(a.http_title(None), "")
        self.assertEqual(a.http_title('ERROR: timeout'), "")


# Letture IVRE simulate: qui si controllano filtri e compatibilità dei profili.
class ArchivioIVRE(unittest.TestCase):
    # Il confronto deve isolare la sorgente e i servizi del ciclo, poi rifiutare profili diversi.
    def test_categorie_servizi_e_profilo(self):
        import sys
        from types import SimpleNamespace
        from unittest.mock import MagicMock, patch
        # Il database finto permette di controllare la query senza una connessione a MongoDB.
        db = MagicMock()
        db.searchcategory.side_effect = lambda tag: {"category": tag}
        db.searchsource.side_effect = lambda source: {"source": source}
        row = {"addr": "172.17.0.2", "categories": ["profilo-tcp-1-10000-light"],
               "ports": [{"protocol": "tcp", "port": 80, "state_state": "open", "service_name": "http"}]}
        db.get.side_effect = [[row], [{**row, "categories": ["profilo-tcp-1-65535-light"]}]]
        with patch.dict(sys.modules, {"ivre.db": SimpleNamespace(db=SimpleNamespace(nmap=db))}):
            with self.assertRaisesRegex(ValueError, "Profili IVRE diversi"):
                a.compare_ivre("baseline-1", "run-2", a.SUBNET)
        db.flt_and.assert_called_with({"category": "run-2"}, {"category": "Server-SecCheck"},
                                      {"source": "CASM-Lab"})
