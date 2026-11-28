from contextlib import ExitStack, nullcontext, redirect_stdout
from copy import deepcopy
from io import StringIO
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import ivre_casm as ui
import orchestrator as monitor

RUN = "run-20261119T100623996828Z"
IP = "172.17.0.2"


# Controlli sull’archiviazione delle diverse fasi dello stesso ciclo.
class Archivio(unittest.TestCase):
    # Verifica che sorgente, fase e porta impediscano di confondere record sullo stesso host.
    def test_rilettura_di_fasi_e_due_postcheck_sullo_stesso_ip(self):
        calls, rows = [], []
        store = Mock()
        # I filtri finti valutano gli stessi vincoli sui record costruiti per questa prova.
        store.searchsource.side_effect = lambda source: lambda r: r["source"] == source
        store.searchcategory.side_effect = lambda tag, neg=False: lambda r: (tag in r["categories"]) != neg
        store.flt_and.side_effect = lambda *preds: lambda r: all(p(r) for p in preds)
        store.get.side_effect = lambda pred: filter(pred, rows)
        # Simula importazione e rilettura del backend conservando i record soltanto in memoria.
        def cli(cmd, timeout):
            if "scan2db" in cmd:
                labels = cmd[cmd.index("-c") + 1].split(",")
                calls.append(labels)
                record = {"addr": IP, "source": ui.SOURCE, "categories": labels}
                rows.extend([record, {**record, "source": "Altro"}, {**record, "categories": labels[1:]}])
                return ""
            i = cmd.index("-c")
            # La query del monitor viene eseguita sui record finti, non su un backend reale.
            with patch.object(sys, "argv", ["-c", *cmd[i + 2:]]), redirect_stdout(StringIO()) as out:
                exec(cmd[i + 1], {})
            return out.getvalue().strip()
        with (patch.dict(sys.modules, {"ivre.db": SimpleNamespace(db=SimpleNamespace(nmap=store))}),
              patch.object(monitor, "backend_file", return_value=nullcontext("file.xml")),
              patch.object(monitor, "run", side_effect=cli), redirect_stdout(StringIO())):
            for phase, roles in (("discovery", ["Rete-Discovery"]),
                                 ("incident", ["Server-SecCheck", "Server-COMPROMISED"]),
                                 ("services", ["Server-SecCheck"]),
                                 (f"verify-{IP}-4444", ["Server-PostCheck", "Server-Remediated"]),
                                 (f"verify-{IP}-8888", ["Server-PostCheck", "Server-Remediated"])):
                monitor.archive(Path(RUN, "test.xml"), phase, roles, {IP})
            with self.assertRaisesRegex(RuntimeError, "host archiviati"):
                monitor.archive(Path(RUN, "test.xml"), f"verify-{IP}-4444", ["Server-PostCheck"], {IP})
        self.assertTrue(all(c[0] == RUN and sum(t.startswith("run-") for t in c) == 1 for c in calls))
        self.assertIn("Post-TCP-4444", calls[3])
        self.assertIn("Post-TCP-8888", calls[4])


# La vista deve conservare i dati di misura e mostrare le sole categorie previste.
class Pubblicazione(unittest.TestCase):
    # Prepara una scheda ricca di campi per accorgersi di eventuali perdite durante la pubblicazione.
    def setUp(self):
        self.db = SimpleNamespace(nmap=Mock(), view=Mock(), data=object())
        self.labels = sorted(ui.VISIBLE)
        self.raw = {"addr": IP, "endtime": 20, "categories": [RUN, RUN + "-services", "Rete-Discovery",
                    "profilo-tcp-1-10000-light", "Post-TCP-4444", *self.labels],
                    "ports": [{"protocol": "tcp", "port": 80, "state_state": "open",
                               "service_product": "Apache", "scripts": [{"id": "http-title", "output": "Home"}]}],
                    "extraports": {"closed": {"total": 9999}}, "source": [ui.SOURCE]}
        self.db.nmap.get.return_value = [self.raw]
        self.db.view.get.return_value = [{"endtime": 21, "categories": self.labels + ["etichetta-esterna"]}]
        self.iv = SimpleNamespace(nmap_to_view=Mock(), to_view=Mock())
        # La copia evita che una modifica della vista nasconda una mutazione del record di partenza.
        self.iv.to_view.side_effect = lambda *args: [deepcopy(self.raw)]
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.dict(sys.modules, {"ivre.view": self.iv}))
        stack.enter_context(redirect_stdout(StringIO()))

    # Controlla che cambino solo le categorie pubblicate e che il record originale resti intatto.
    def test_cinque_badge_e_fedelta_del_record(self):
        before = deepcopy(self.raw)
        ui.publish(self.db, RUN, [IP], True)
        sent, = self.db.view.store_or_merge_host.call_args.args
        self.assertEqual(sent, {**before, "categories": self.labels})
        self.assertEqual(self.raw, before)
        self.db.nmap.searchcategory.assert_called_once_with(RUN)
        self.db.nmap.searchsource.assert_called_once_with(ui.SOURCE)
        self.iv.nmap_to_view.assert_called_once_with(self.db.nmap.flt_and.return_value)
        self.iv.to_view.assert_called_once_with([self.iv.nmap_to_view.return_value], self.db.data)

    # Anteprima, indirizzi incoerenti e fasi mancanti devono lasciare la vista senza scritture.
    def test_anteprima_e_ciclo_incompleto_non_scrivono(self):
        ui.publish(self.db, RUN, [IP], False)
        for cycle, hosts in (("tutti", [IP]), (RUN, [IP, "172.17.0.3"]), (RUN, [IP, IP])):
            with self.assertRaises(ValueError):
                ui.publish(self.db, cycle, hosts, True)
        self.iv.to_view.side_effect = lambda *args: [{**self.raw, "categories": ["Server-SecCheck"]}]
        with self.assertRaisesRegex(ValueError, "Fasi mancanti"):
            ui.publish(self.db, RUN, [IP], True)
        self.db.view.store_or_merge_host.assert_not_called()

    # Una rilettura incompleta o più vecchia non conferma l’aggiornamento appena richiesto.
    def test_scrittura_vista_non_confermata(self):
        for row in ({"endtime": 20, "categories": ["Server-SecCheck"]}, {"endtime": 19, "categories": self.labels}):
            self.db.view.get.return_value = [row]
            with self.assertRaisesRegex(ValueError, "non confermata"):
                ui.publish(self.db, RUN, [IP], True)


# La pulizia deve riconoscere le etichette del progetto senza cancellare quelle esterne.
class EtichetteStoriche(unittest.TestCase):
    # Prova formati storici noti e nomi simili che non appartengono alle categorie tecniche.
    def test_formati_reali_e_nomi_da_conservare(self):
        for name in (RUN, RUN + "-incident", RUN + "-discovery", RUN + "-services",
                     RUN + "-verify-172.17.0.2-4444", "baseline-20261116-133255",
                     "run-20261116-133255-c001", "run-20261116-133255-2048_c001-incident",
                     "verify-20261116-133255-2048_c001", "Rete-Discovery", "profilo-tcp-1-65535-deep"):
            self.assertIsNotNone(ui.TECHNICAL.fullmatch(name), name)
        for name in (*ui.VISIBLE, "run-corso", "baseline-docente", RUN + "-note", "mia-categoria"):
            self.assertIsNone(ui.TECHNICAL.fullmatch(name), name)

    # Ripetere la pulizia non deve cambiare altro né toccare le schede condivise con altre sorgenti.
    def test_anteprima_applicazione_idempotente_e_sorgenti_miste(self):
        doc = {"_id": 21, "addr": IP, "source": [ui.SOURCE], "categories": [RUN, "baseline", "del-docente"]}
        # La seconda scheda serve a verificare la tutela delle categorie condivise.
        mixed = {**deepcopy(doc), "_id": 22, "source": [ui.SOURCE, "Altro"]}
        view, collection = Mock(), Mock()
        view.get.side_effect = lambda q: [deepcopy(doc), deepcopy(mixed)]
        # Riproduce la sola rimozione prevista e controlla il vincolo sulla versione della scheda.
        def apply(guard, change):
            self.assertEqual(guard, {k: doc[k] for k in ("_id", "source", "categories")})
            self.assertEqual(change, {"$pull": {"categories": {"$in": [RUN]}}})
            doc["categories"].remove(RUN)
            return SimpleNamespace(matched_count=1)
        collection.update_one.side_effect = apply
        with redirect_stdout(StringIO()):
            ui.tidy(view, collection, False)
            collection.update_one.assert_not_called()
            ui.tidy(view, collection, True)
            ui.tidy(view, collection, True)
        self.assertEqual(collection.update_one.call_count, 1)
        self.assertEqual(doc["categories"], ["baseline", "del-docente"])
        self.assertIn(RUN, mixed["categories"])

    # Interrompe la pulizia se la raccolta non corrisponde o il record cambia nel frattempo.
    def test_raccolta_errata_o_aggiornamento_concorrente(self):
        view, coll = Mock(), Mock()
        view.get.return_value = [{"_id": 3, "addr": IP, "source": [ui.SOURCE], "categories": [RUN]}]
        coll.find_one.return_value = None
        with self.assertRaisesRegex(ValueError, "raccolta"):
            ui.tidy(view, coll, True)
        coll.update_one.assert_not_called()
        coll.find_one.return_value = {"_id": 3}
        coll.update_one.return_value.matched_count = 0
        with redirect_stdout(StringIO()), self.assertRaisesRegex(ValueError, "modificata"):
            ui.tidy(view, coll, True)


# Questi casi tengono distinti gli stati delle singole acquisizioni.
class MisureNelTempo(unittest.TestCase):
    # Lo stato raggruppato è attribuibile alla porta solo quando la verifica riguarda proprio quella porta.
    def test_postcheck_raggruppato_e_assenza_in_una_scansione_completa(self):
        from verifica_ivre_s04 import port_state
        grouped = {"extraports": {"closed": {"total": 1}}}
        self.assertEqual(port_state(grouped, 4444, single=True), "closed")
        self.assertEqual(port_state(grouped, 4444), "non esplicita")
        self.assertEqual(port_state({"extraports": {"closed": {"total": 9998}}}, 4444, single=True), "non esplicita")
        another = {**grouped, "ports": [{"protocol": "tcp", "port": 8888, "state_state": "open"}]}
        self.assertEqual(port_state(another, 4444, single=True), "non esplicita")
        self.assertEqual(port_state(another, 8888), "open")

    # Una misura successiva può cambiare stato: lo storico non va ridotto a un esito definitivo.
    def test_chiusura_riapertura_e_filtered_restano_misure_distinte(self):
        from verifica_ivre_s04 import port_state
        snapshots = [{"ports": [{"protocol": "tcp", "port": 4444, "state_state": state}]}
                     for state in ("open", "closed", "filtered", "open")]
        self.assertEqual([port_state(r, 4444) for r in snapshots], ["open", "closed", "filtered", "open"])
