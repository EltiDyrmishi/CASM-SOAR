from contextlib import nullcontext
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import orchestrator as monitor
from zeek_observer import summarize_conn_log

# Questi sono i log di esempio, distinti dalle catture della campagna sperimentale.
SAMPLES = Path(__file__).resolve().parents[1] / "zeek-logs"


# Lettura dei log e controlli sull’importazione Flow, usando solo file locali.
class Zeek(unittest.TestCase):
    # Isola ogni prova in una directory temporanea per non modificare i log allegati.
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.log = self.root / "conn.log"

    # Confronta conteggi noti e finestra temporale, verificando che il riepilogo non attivi playbook.
    def test_log_allegati_e_finestra(self):
        data = summarize_conn_log(SAMPLES / "conn.log", http_log=SAMPLES / "http.log")
        self.assertEqual((data["flussi_esaminati"], data["http"]["richieste"]), (6, 3))
        self.assertEqual(data["http"]["principali"][0]["stato"], "200")
        self.assertFalse(data["attiva_playbook"])
        data = summarize_conn_log(SAMPLES / "conn.log", http_log=SAMPLES / "http.log", since=1794857500)
        self.assertEqual((data["flussi_esaminati"], data["http"]["richieste"]), (6, 0))

    # Mescola record validi, fuori finestra e malformati per controllare filtri e conteggio degli scarti.
    def test_json_finestra_stati_e_udp(self):
        base = {"ts": 20, "id.orig_h": "172.17.0.1", "id.resp_h": "172.17.0.2",
                "id.resp_p": 4444, "proto": "tcp", "conn_state": "SF"}
        changes = [{}, {"conn_state": "S0"}, {"conn_state": "REJ"}, {"conn_state": "RSTO"},
                   {"ts": 11}, {"ts": 500}, {"ts": "NaN"}, {"id.resp_h": "x"},
                   {"proto": "udp", "id.resp_p": 53}, {"id.orig_h": "192.0.2.1", "id.resp_h": "192.0.2.2"}]
        self.log.write_text("\n".join(json.dumps({**base, **change}) for change in changes) + "\n{")
        data = summarize_conn_log(self.log, since=12, until=30, allowed_ports={"172.17.0.2": {80}})
        self.assertEqual(data["flussi_esaminati"], 5)
        self.assertEqual(data["connessioni_su_porte_non_previste"][0]["occorrenze"], 2)
        self.assertEqual(data["tentativi_tcp_senza_risposta_principali"][0]["occorrenze"], 1)
        self.assertEqual(data["traffico_udp_53"][0]["occorrenze"], 1)
        self.assertEqual(data["righe_scartate"], {"conn": 3})

    # Distingue un file del tipo sbagliato da un log HTTP facoltativo non disponibile.
    def test_http_facoltativo_e_tipo_errato(self):
        with self.assertRaisesRegex(ValueError, "atteso"):
            summarize_conn_log(SAMPLES / "http.log")
        data = summarize_conn_log(SAMPLES / "conn.log", http_log=self.root / "assente")
        self.assertEqual(data["flussi_esaminati"], 6)
        self.assertIn("errore", data["http"])

    # I dati non chiusi o incoerenti devono essere respinti prima di invocare l’importazione.
    def test_flow_rifiuta_segmenti_aperti_misti_o_danneggiati(self):
        body = (SAMPLES / "conn.log").read_bytes()
        # Il comando esterno è sostituito: si verifica il rifiuto del file senza inviarlo a Flow.
        with patch.object(monitor, "RUNS", self.root), patch.object(monitor, "run") as cli:
            for data in (body.split(b"#close")[0], body + body, body.replace(b"#path\tconn", b"#path\thttp"),
                         body.replace(b"1794857552.579450", b"non-un-timestamp")):
                self.log.write_bytes(data)
                with self.assertRaises(ValueError):
                    monitor.import_flow(self.log)
            cli.assert_not_called()

    # La ricevuta deve riconoscere gli stessi byte anche quando arrivano da percorsi diversi.
    def test_flow_stesso_contenuto_inviato_una_volta(self):
        self.log.write_bytes((SAMPLES / "conn.log").read_bytes())
        with (patch.object(monitor, "RUNS", self.root),
              patch.object(monitor, "backend_file", return_value=nullcontext("/tmp/casm.test/conn.log")),
              patch.object(monitor, "run", return_value="--no-cleanup") as cli):
            monitor.import_flow(self.log)
            monitor.import_flow(SAMPLES / "conn.log")
        sends = [c for c in cli.call_args_list if "--help" not in c.args[0]]
        self.assertEqual(len(sends), 1)
        self.assertIn("--no-cleanup", sends[0].args[0])
        # La ricevuta temporanea deve descrivere il contenuto effettivamente accettato.
        receipt, = (self.root / "flow").glob("*.json")
        self.assertEqual(json.loads(receipt.read_text())["righe"], 6)

    # Dopo un timeout non si ripete l’importazione finché l’esito del primo invio resta incerto.
    def test_flow_non_ripete_un_invio_incerto(self):
        with (patch.object(monitor, "RUNS", self.root),
              patch.object(monitor, "backend_file", return_value=nullcontext("/tmp/casm.test/conn.log")),
              patch.object(monitor, "run", side_effect=["help", RuntimeError("timeout")]) as cli):
            with self.assertRaisesRegex(RuntimeError, "timeout"):
                monitor.import_flow(SAMPLES / "conn.log")
            with self.assertRaisesRegex(RuntimeError, "incerto"):
                monitor.import_flow(SAMPLES / "conn.log")
            self.assertEqual(cli.call_count, 2)
