from contextlib import ExitStack, nullcontext, redirect_stdout
import io
import json
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

import orchestrator as m
from casm_analysis import REQUIRED, read_scan, snapshot

# Le scansioni di esempio forniscono misure note senza dipendere dalla rete del laboratorio.
DATI = Path(__file__).parent / "dati"
WEB = "172.17.0.2"


# Costruisce una risposta Nmap minima, anche con lo stato raggruppato di una sola porta.
def single_port(ip, port, state, grouped=False):
    root = ET.Element("nmaprun")
    ET.SubElement(root, "scaninfo", protocol="tcp", services=str(port), numservices="1")
    host = ET.SubElement(root, "host")
    ET.SubElement(host, "status", state="up")
    ET.SubElement(host, "address", addrtype="ipv4", addr=ip)
    ports = ET.SubElement(host, "ports")
    if grouped:
        ET.SubElement(ports, "extraports", state=state, count="1")
    else:
        node = ET.SubElement(ports, "port", protocol="tcp", portid=str(port))
        ET.SubElement(node, "state", state=state)
    ET.SubElement(ET.SubElement(root, "runstats"), "finished", exit="success")
    return root


# Prove del ciclo completo con scansioni e comandi del laboratorio sostituiti da risposte locali.
class Monitor(unittest.TestCase):
    # Ogni test usa registri temporanei e sostituisce gli accessi al laboratorio per restare indipendente.
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.enter = stack.enter_context
        self.enter(patch.object(m, "RUNS", self.root))
        self.enter(redirect_stdout(io.StringIO()))
        self.options = SimpleNamespace(baseline=True, all_ports=False, deep=False, observe_only=False,
                                       zeek_log=None, zeek_http=None, zeek_minutes=10)
        self.fixture = "baseline"
        names = dict(zip(snapshot(read_scan(DATI / "baseline.xml")), REQUIRED))
        names["172.17.0.7"] = "casm_rogue_redis"
        ids = {ip: f"id-{name}" for ip, name in names.items()}
        # Inventario, scansione e comandi sono simulati. Il test scrive il registro in una cartella temporanea.
        self.network = self.enter(patch.object(m, "inventory", return_value=(names, ids, {m.GATEWAY})))
        self.nmap = self.enter(patch.object(m, "scan", side_effect=self.fake_scan))
        self.archive = self.enter(patch.object(m, "archive"))
        self.enter(patch.object(m, "backend_file", side_effect=lambda path: nullcontext("/tmp/" + path.name)))
        self.cli = self.enter(patch.object(m, "run", return_value=""))
        self.pause = self.enter(patch.object(m.time, "sleep"))

    # Usa gli XML di esempio e una verifica mirata fittizia senza inviare sonde di rete.
    def fake_scan(self, path, options, timeout):
        if path.name.startswith("verify"):
            root = single_port(WEB, 4444, "closed")
            ET.ElementTree(root).write(path)
        else:
            shutil.copyfile(DATI / f"{self.fixture}.xml", path)
        return read_scan(path)

    # Crea prima un riferimento valido, poi prepara la fixture con le variazioni da esaminare.
    def baseline(self):
        m.cycle(self.options)
        self.options.baseline = False
        self.fixture = "scenario"
        return json.loads((self.root / "baseline.json").read_text())

    # Segue il registro dall’acquisizione al controllo finale, mantenendo distinti esiti manuali e verificati.
    def test_ciclo_baseline_risposta_e_postverifica(self):
        ref = self.baseline()
        self.cli.side_effect = lambda cmd, *args: ("/server_web|true|172.17.0.2|httpd:2.4" if "id-server_web" in cmd
                                                  else "/casm_rogue_redis|true|172.17.0.7|redis:7-alpine"
                                                  if "inspect" in cmd else "")
        with patch.object(m, "stop_listener") as stop:
            m.cycle(self.options)
        report_file, = self.root.glob("run-*/report.json")
        data = json.loads(report_file.read_text())
        self.assertEqual((data["baseline"], data["stato"]), (ref["categoria"], "completato"))
        stop.assert_called_once_with("id-server_web", 4)
        events = {e.get("porta"): e for e in data["eventi"]}
        self.assertEqual(events[4444]["esito"], "risolto")
        self.assertEqual(events[4444]["verifica"], "closed")
        self.assertEqual(events[80]["esito"], "manuale")
        self.assertEqual(events[6379]["esito"], "arrestato verificato")
        self.assertTrue((report_file.parent / events[4444]["xml_verifica"]).is_file())
        # I due sottoinsiemi devono essere disgiunti e coprire tutti gli host della misura completa.
        normal = snapshot(read_scan(report_file.parent / "regolari.xml"))
        flagged = snapshot(read_scan(report_file.parent / "segnalati.xml"))
        self.assertFalse(normal.keys() & flagged.keys())
        self.assertEqual(set(flagged), {WEB, "172.17.0.7"})
        self.assertEqual(len(normal) + len(flagged), 6)
        self.assertIn("Server-Remediated", self.archive.call_args.args[2])
        self.assertNotIn("--init", str(self.cli.call_args_list))
        self.assertEqual(self.cli.call_args.args[0][4:],
                         ["/tmp/ivre_casm.py", "pubblica", data["categoria"], *sorted(data["nomi"])])

    # Il ciclo deve fermarsi prima della scansione se manca un riferimento compatibile.
    def test_baseline_assente_o_profilo_diverso(self):
        self.options.baseline = False
        with self.assertRaisesRegex(ValueError, "assente"):
            m.cycle(self.options)
        self.nmap.assert_not_called()
        self.options.baseline = True
        self.baseline()
        for option in ("all_ports", "deep"):
            setattr(self.options, option, True)
            with self.assertRaisesRegex(ValueError, "Profilo"):
                m.cycle(self.options)
            setattr(self.options, option, False)

    # Un tentativo di baseline non riuscito non deve sostituire il riferimento già accettato.
    def test_baseline_sporca_o_vista_fallita_conserva_riferimento(self):
        old = self.baseline()
        self.options.baseline = True
        with self.assertRaisesRegex(ValueError, "Baseline respinta"):
            m.cycle(self.options)
        self.fixture = "baseline"
        self.cli.side_effect = RuntimeError("vista non aggiornata")
        with self.assertRaisesRegex(RuntimeError, "vista"):
            m.cycle(self.options)
        self.assertEqual(json.loads((self.root / "baseline.json").read_text()), old)

    # Un log facoltativo mancante viene registrato, mentre la modalità osservazione continua a impedire azioni.
    def test_solo_osservazione_con_zeek_assente(self):
        self.baseline()
        self.options.observe_only, self.options.zeek_log = True, self.root / "manca.log"
        with patch.object(m, "respond") as responder:
            m.cycle(self.options)
        responder.assert_not_called()
        report = json.loads(next(self.root.glob("run-*/report.json")).read_text())
        self.assertIn("errore", report["zeek"])
        self.assertTrue(report["solo_osservazione"])
        self.assertTrue(report["eventi"])

    # Se le misure non sono archiviate correttamente, il ciclo conserva gli eventi ma non interviene.
    def test_errore_archivio_sospende_risposta(self):
        self.baseline()
        self.archive.side_effect = [None, None, RuntimeError("import incompleto")]
        with patch.object(m, "respond") as responder, self.assertRaisesRegex(RuntimeError, "incompleto"):
            m.cycle(self.options)
        responder.assert_not_called()
        data = json.loads(next(self.root.glob("run-*/report.json")).read_text())
        self.assertTrue(data["eventi"])
        self.assertEqual(data["stato"], "incompleto")

    # Misure incomplete e identità cambiate durante la scansione devono interrompere il ciclo.
    def test_scansione_parziale_o_ip_riassegnato(self):
        self.baseline()
        self.nmap.side_effect = [read_scan(DATI / "scenario.xml"), read_scan(DATI / "baseline.xml")]
        with self.assertRaisesRegex(ValueError, "parziale"):
            m.cycle(self.options)
        self.nmap.side_effect = self.fake_scan
        names, ids, exc = self.network.return_value
        self.network.side_effect = [(names, ids, exc), (names, {**ids, WEB: "nuovo-id"}, exc)]
        with self.assertRaisesRegex(ValueError, "Inventario"):
            m.cycle(self.options)

    # Solo una chiusura accertata vale come risoluzione. Gli altri esiti restano da verificare.
    def test_verifica_filtered_open_o_mancante(self):
        with patch.object(m, "same_container"), patch.object(m, "stop_listener") as stop:
            for state, expected in (("filtered", "da verificare"), ("open", "ancora aperta"), ("closed", "risolto")):
                self.nmap.side_effect = None
                self.nmap.return_value = single_port(WEB, 8888, state, grouped=True)
                event = {"ip": WEB, "porta": 8888, "container": "server_web"}
                m.respond(event, "id-web", self.root)
                self.assertEqual(event["esito"], expected)
                self.assertEqual(event["verifica"], state)
                self.assertEqual("Server-Remediated" in self.archive.call_args.args[2], state == "closed")
            self.nmap.side_effect = RuntimeError("timeout Nmap")
            m.respond(event := {"ip": WEB, "porta": 8888, "container": "server_web"}, "id-web", self.root)
            self.assertEqual(event["esito"], "da verificare")
            self.assertIn("timeout", event["dettaglio"])
            stop.assert_called_with("id-web", 5)

    # Un indirizzo errato o una verifica non archiviata non possono confermare la risoluzione.
    def test_verifica_su_ip_errato_o_archivio_fallito(self):
        with patch.object(m, "same_container"), patch.object(m, "stop_listener"):
            self.nmap.side_effect = None
            self.nmap.return_value = single_port("172.17.0.42", 4444, "closed")
            event = {"ip": WEB, "porta": 4444, "container": "server_web"}
            m.respond(event, "id-web", self.root)
            self.assertEqual(event["esito"], "da verificare")
            self.archive.assert_not_called()
            self.nmap.return_value = single_port(WEB, 4444, "closed")
            self.archive.side_effect = RuntimeError("IVRE offline")
            m.respond(event, "id-web", self.root)
            self.assertFalse(event["verifica_in_ivre"])
            self.assertEqual((event["esito"], event["verifica"]), ("da verificare", "closed"))

    # Controlla che identità e marker proteggano i processi estranei e il Redis autorizzato.
    def test_identita_marker_e_redis_legittimo(self):
        self.cli.return_value = "/server_altro|true|172.17.0.2|httpd:2.4"
        event = {"ip": WEB, "porta": 4444, "container": "server_web"}
        with patch.object(m, "stop_listener", side_effect=RuntimeError("Marker assente")) as stop:
            m.respond(event, "id-web", self.root)
            stop.assert_not_called()
            self.cli.return_value = "/server_web|true|172.17.0.2|httpd:2.4"
            m.respond(event, "id-web", self.root)
            self.assertIn("Marker", event["dettaglio"])
            self.nmap.assert_not_called()
        self.cli.reset_mock()
        for name in ("server_redis", "casm_rogue_altro", None):
            event = {"ip": WEB, "porta": 6379, "container": name, "esito": "manuale"}
            m.respond(event, "id", self.root)
            self.assertEqual(event["esito"], "manuale")
        self.cli.assert_not_called()


# Prove dei comandi e dei dati scambiati, senza consultare Docker o IVRE reali.
class Comandi(unittest.TestCase):
    # Esclude lo stack noto, senza scartare altri container soltanto perché hanno un nome simile.
    def test_inventario_bridge_e_infrastruttura(self):
        data = {"IPAM": {"Config": [{"Subnet": "172.17.0.0/16", "Gateway": m.GATEWAY}]},
                "Containers": {str(i): {"Name": n, "IPv4Address": f"172.17.0.{i}/16"}
                               for i, n in [(2, "server_web"), (3, "26947b755e24_ivreuwsgi"), (4, "falso_ivre")]}}
        with patch.object(m, "run", return_value=json.dumps([data])):
            names, ids, excluded = m.inventory()
        self.assertEqual(names, {WEB: "server_web", "172.17.0.4": "falso_ivre"})
        self.assertEqual(excluded, {m.GATEWAY, "172.17.0.3"})
        self.assertEqual(ids[WEB], "2")

    # L’importazione va confermata rileggendo gli host attesi nella categoria corretta.
    def test_archive_rilegge_host_e_controlla_categoria(self):
        path = Path("run-esempio/services.xml")
        with (patch.object(m, "backend_file", return_value=nullcontext("/tmp/casm.test/services.xml")),
              patch.object(m, "run", side_effect=["", "", "", WEB]) as cli):
            with self.assertRaisesRegex(RuntimeError, "host archiviati"):
                m.archive(path, "services", ["Server-SecCheck"], {WEB})
            m.archive(path, "services", ["Server-SecCheck"], {WEB})
            self.assertIn("run-esempio,Server-SecCheck", cli.call_args_list[0].args[0])

    # Un file troncato, senza esito o con scansione fallita non deve fornire un inventario valido.
    def test_xml_parziale_non_e_utilizzabile(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "scan.xml"
            for sample, error in (("<nmaprun>", ET.ParseError), ("<nmaprun/>", ValueError),
                                  ('<nmaprun><runstats><finished exit="error"/></runstats></nmaprun>', ValueError)):
                path.write_text(sample)
                with self.assertRaises(error):
                    read_scan(path)


# Controlli difensivi sui marker e sulla rimozione selettiva dei soli artefatti di prova.
class MarkerSimulatore(unittest.TestCase):
    # Un marker non valido deve lasciare intatto un processo locale estraneo allo scenario.
    def test_pid_estraneo_o_riutilizzato(self):
        import subprocess
        import sys
        import threat_simulator as sim
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            marker = folder / "casm_s04.pid"
            # Sposta i controlli nella cartella temporanea, senza eseguire comandi in un container.
            def local(_, script, *args):
                return sim.run(["sh", "-c", script.replace("/tmp/casm_", f"{folder}/casm_"), "casm", *args])

            with (patch.object(sim, "shell", side_effect=local),
                  (folder / "casm_s04.log").open("w") as log,
                  # Il processo in attesa serve soltanto a controllare che i marker errati non lo tocchino.
                  subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"], stdout=log) as other):
                try:
                    for pid in ("0", "1", "-1", "x", str(other.pid), f"{other.pid} 123"):
                        marker.write_text(pid + "\n")
                        with self.subTest(pid=pid), self.assertRaises(RuntimeError):
                            sim.stop_listener("web", 4)
                        self.assertIsNone(other.poll())
                # La prova chiude sempre il processo temporaneo, anche se un controllo fallisce.
                finally:
                    other.terminate()

    # La pulizia deve conservare un file modificato dall’utente dopo la creazione dell’esca.
    def test_artefatti_locali_e_cleanup_selettivo(self):
        import threat_simulator as sim
        with (tempfile.TemporaryDirectory() as name,
              patch.object(sim, "ARTIFACTS", Path(name)),
              patch.object(sim, "run", return_value=""), redirect_stdout(io.StringIO())):
            for number in (11, 13, 14):
                sim.scenario(number)
            config = Path(name) / "config.php"
            # Un contenuto diverso dall’esca originale non deve essere rimosso dal cleanup.
            config.write_text("contenuto da conservare")
            sim.cleanup()
            self.assertEqual(list(Path(name).iterdir()), [config])
