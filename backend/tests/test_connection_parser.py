
import json
import tempfile
import unittest

from pathlib import Path

from backend.app.analysis.parsers.connection_parser import (
    normalize_connection,
    parse_connection_log
)


class ConnectionParserTests(unittest.TestCase):

    def setUp(self):
        """
        Questo metodo viene eseguito automaticamente
        prima di ogni test.

        Definiamo un record valido da utilizzare
        come punto di partenza.
        """

        self.valid_record = {
            "ts": 1591367999.305988,
            "uid": "CMdzit1AMNsmfAIiQc",
            "id.orig_h": "192.168.4.76",
            "id.orig_p": 36844,
            "id.resp_h": "192.168.4.1",
            "id.resp_p": 53,
            "proto": "udp",
            "duration": 0.06685,
            "orig_bytes": 62,
            "resp_bytes": 141
        }

    def test_valid_connection(self):
        """
        Verifica la normalizzazione di un record valido.
        """

        event = normalize_connection(
            self.valid_record
        )

        # assertEqual controlla che due valori
        # siano uguali.
        self.assertEqual(event["dst_port"], 53)
        self.assertEqual(event["protocol"], "udp")
        self.assertEqual(event["bytes_sent"], 62)
        self.assertEqual(
            event["source_type"],
            "connection"
        )

    def test_missing_optional_fields(self):
        """
        Verifica che i campi opzionali mancanti
        non provochino un errore.
        """

        # copy() crea una copia del record,
        # evitando di modificare quello originale.
        record = self.valid_record.copy()

        del record["duration"]
        del record["resp_bytes"]

        event = normalize_connection(record)

        # I campi devono essere presenti nel risultato,
        # ma con valore None.
        self.assertIsNone(event["duration"])
        self.assertIsNone(event["bytes_received"])

    def test_invalid_ip(self):
        """
        Verifica che un indirizzo IP errato
        venga rifiutato.
        """

        record = self.valid_record.copy()
        record["id.resp_h"] = "999.1.1.1"

        # assertRaises verifica che la funzione
        # generi l'eccezione prevista.
        with self.assertRaises(ValueError):
            normalize_connection(record)

    def test_invalid_port(self):
        """
        Verifica il rifiuto di una porta
        superiore al massimo consentito.
        """

        record = self.valid_record.copy()
        record["id.resp_p"] = 70000

        with self.assertRaises(ValueError):
            normalize_connection(record)

    def test_negative_bytes(self):
        """
        Verifica che non siano accettati
        conteggi di byte negativi.
        """

        record = self.valid_record.copy()
        record["orig_bytes"] = -10

        with self.assertRaises(ValueError):
            normalize_connection(record)

    def test_ipv6(self):
        """
        Verifica il supporto agli indirizzi IPv6.
        """

        record = self.valid_record.copy()
        record["id.orig_h"] = "2001:db8::1"

        event = normalize_connection(record)

        self.assertEqual(
            event["src_ip"],
            "2001:db8::1"
        )

    def test_malformed_line_does_not_block_valid_entries(self):
        """
        Verifica che una riga malformata non
        impedisca di leggere quelle successive.
        """

        # TemporaryDirectory crea una cartella
        # temporanea che viene eliminata al termine
        # del test.
        with tempfile.TemporaryDirectory() as tmp:

            path = Path(tmp) / "conn.log"

            # Creiamo un file contenente:
            # 1. un record valido
            # 2. una riga non valida
            # 3. un altro record valido
            path.write_text(
                json.dumps(self.valid_record) + "\n"
                + "this is not JSON\n"
                + json.dumps(self.valid_record) + "\n",
                encoding="utf-8"
            )

            events, errors = parse_connection_log(path)

            # Ci aspettiamo due record validi
            # e un solo errore alla seconda riga.
            self.assertEqual(len(events), 2)
            self.assertEqual(len(errors), 1)
            self.assertIn("Line 2", errors[0])

    def test_tsv_format_rejected(self):
        """
        Verifica che il parser riconosca un file
        Zeek in formato TSV invece di JSON.
        """

        with tempfile.TemporaryDirectory() as tmp:

            path = Path(tmp) / "conn.log"

            path.write_text(
                "#separator \\x09\n",
                encoding="utf-8"
            )

            # Controlliamo che venga generato
            # un errore contenente la parola TSV.
            with self.assertRaisesRegex(ValueError, "TSV"):
                parse_connection_log(path)


if __name__ == "__main__":
    unittest.main()
