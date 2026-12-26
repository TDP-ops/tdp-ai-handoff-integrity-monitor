import unittest
from unittest.mock import patch
from handoff_monitor import transformation_dispatch as dispatch


class TransformationDispatchTests(unittest.TestCase):
    def evidence(self, fmt, operation):
        params = {"format":fmt, "transform_id":"T"}
        if operation == "replace":
            params["replacements"] = {"X":"value"}
        return dict(status="CAPTURED", before={"data":b"before"},
                    after={"data":b"after"}, instruction=dict(
                        operation=operation, parameters=params, limits={},
                        required=["X"], permitted=[], protected=[]))

    def test_all_routes(self):
        routes = {
            "csv":("remove","compare_csv_removals"),
            "json":("remove","compare_json_removals"),
            "txt":("remove","compare_text_removals"),
            "sqlite":("remove","compare_sqlite_removals"),
            "png":("replace","compare_png_replacements"),
            "wav":("replace","compare_wav_replacements"),
            "xlsx":("replace","compare_xlsx_replacements"),
            "docx":("replace","compare_docx_replacements"),
            "pdf":("replace","compare_pdf_replacements"),
        }
        for fmt, (op, name) in routes.items():
            with self.subTest(fmt=fmt):
                self.assertIs(getattr(dispatch, name), dispatch._COMPARATORS[(fmt,op)])
                with patch.dict(dispatch._COMPARATORS, {(fmt,op): lambda **kw: kw}):
                    evidence = self.evidence(fmt,op)
                    result = dispatch.compare_captured_transformation(evidence)
                    expected = dict(before=b"before", after=b"after",
                                    required=["X"], permitted=[])
                    if op == "replace":
                        expected["replacements"] = {"X":"value"}
                    self.assertEqual({**expected, "findings": []}, result)

    def test_unsupported_scope(self):
        for field, value in (("limits", {"max":1}),):
            evidence = self.evidence("pdf","replace")
            evidence["instruction"][field] = value
            self.assertEqual("UNKNOWN", dispatch.compare_captured_transformation(evidence)["status"])
        self.assertEqual("UNKNOWN", dispatch.compare_captured_transformation(
            self.evidence("pdf","remove"))["status"])

    def test_missing_capture_preserved(self):
        for status in ("ERROR","ALERT","UNKNOWN"):
            evidence = {"status":status,"code":"TEST"}
            self.assertEqual(evidence, dispatch.compare_captured_transformation(evidence))


    def test_csv_protection(self):
        evidence = self.evidence("csv", "remove")
        evidence["instruction"]["protected"] = ["Y"]
        evidence["before"]["data"] = b"X,Y\n1,2\n"
        for output, status in ((b"Y\n2\n", "PASS_SCOPED"),
                               (b"Y\n3\n", "ALERT"),
                               (b"Z\n2\n", "ALERT")):
            evidence["after"]["data"] = output
            self.assertEqual(status, dispatch.compare_captured_transformation(evidence)["status"])

    def test_json_protected_descendant(self):
        evidence = self.evidence("json", "remove")
        evidence["instruction"]["required"] = ["/X"]
        evidence["instruction"]["protected"] = ["/X/Y"]
        evidence["before"]["data"] = b'{"X":{"Y":2},"Z":3}'
        evidence["after"]["data"] = b'{"Z":3}'
        result = dispatch.compare_captured_transformation(evidence)
        self.assertEqual("ALERT", result["status"])
        self.assertEqual(["/X/Y"], result["protected_changed"])


    def test_txt_protection(self):
        evidence = self.evidence("txt", "remove")
        evidence["instruction"]["required"] = ["line:2"]
        evidence["instruction"]["protected"] = ["line:3"]
        evidence["before"]["data"] = b"A\nB\nC\n"
        evidence["after"]["data"] = b"A\nC\n"
        self.assertEqual("PASS_SCOPED", dispatch.compare_captured_transformation(evidence)["status"])
        evidence["after"]["data"] = b"A\n"
        result = dispatch.compare_captured_transformation(evidence)
        self.assertEqual("ALERT", result["status"])
        self.assertEqual(["line:3"], result["protected_changed"])
        evidence["instruction"]["protected"] = ["line:4"]
        result = dispatch.compare_captured_transformation(evidence)
        self.assertEqual("ALERT", result["status"])
        self.assertEqual(["line:4"], result["protected_missing_source"])

    def test_txt_protection_ambiguous(self):
        evidence = self.evidence("txt", "remove")
        evidence["instruction"]["required"] = ["line:1"]
        evidence["instruction"]["protected"] = ["line:2"]
        evidence["before"]["data"] = b"A\nA\n"
        evidence["after"]["data"] = b"A\n"
        self.assertEqual("UNKNOWN", dispatch.compare_captured_transformation(evidence)["status"])

    def test_png_protection(self):
        from test_png_transform_integrity import png
        evidence = self.evidence("png", "replace")
        evidence["instruction"]["required"] = ["pixel:0:0"]
        evidence["instruction"]["protected"] = ["pixel:1:0"]
        evidence["instruction"]["parameters"]["replacements"] = {"pixel:0:0":[1,0,0]}
        evidence["before"]["data"] = png([0]*27)
        evidence["after"]["data"] = png([1]+[0]*26)
        self.assertEqual("PASS_SCOPED", dispatch.compare_captured_transformation(evidence)["status"])
        evidence["after"]["data"] = png([1,0,0,0,1,0]+[0]*21)
        result = dispatch.compare_captured_transformation(evidence)
        self.assertEqual("ALERT", result["status"])
        self.assertEqual(["pixel:1:0"], result["protected_changed"])
        evidence["instruction"]["protected"] = ["pixel:9:0"]
        self.assertEqual(["pixel:9:0"], dispatch.compare_captured_transformation(evidence)["protected_missing_source"])

    def test_wav_protection(self):
        from test_wav_transform_integrity import wav
        evidence = self.evidence("wav", "replace")
        evidence["instruction"]["required"] = ["sample:0:0"]
        evidence["instruction"]["protected"] = ["sample:1:0"]
        evidence["instruction"]["parameters"]["replacements"] = {"sample:0:0":-5}
        evidence["before"]["data"] = wav([0,10,-20])
        evidence["after"]["data"] = wav([-5,10,-20])
        self.assertEqual("PASS_SCOPED", dispatch.compare_captured_transformation(evidence)["status"])
        evidence["after"]["data"] = wav([-5,11,-20])
        result = dispatch.compare_captured_transformation(evidence)
        self.assertEqual("ALERT", result["status"])
        self.assertEqual(["sample:1:0"], result["protected_changed"])
        evidence["instruction"]["protected"] = ["sample:9:0"]
        self.assertEqual(["sample:9:0"], dispatch.compare_captured_transformation(evidence)["protected_missing_source"])

    def test_xlsx_protection(self):
        from test_xlsx_transform_integrity import workbook, A, B, PART
        evidence = self.evidence("xlsx", "replace")
        instruction = evidence["instruction"]
        instruction["required"] = [A]
        instruction["protected"] = [B, PART + "!C1"]
        instruction["parameters"]["replacements"] = {A:["n","4"]}
        evidence["before"]["data"] = workbook()
        for output, status, changed in (
                (workbook(a="4"), "PASS_SCOPED", None),
                (workbook(a="4", b="6"), "ALERT", [B]),
                (workbook(a="4", formula="A1-B1"), "ALERT", [PART + "!C1"])):
            evidence["after"]["data"] = output
            result = dispatch.compare_captured_transformation(evidence)
            self.assertEqual(status, result["status"])
            if changed is not None:
                self.assertEqual(changed, result["protected_changed"])
        instruction["protected"] = [PART + "!D1"]
        evidence["after"]["data"] = workbook(a="4")
        result = dispatch.compare_captured_transformation(evidence)
        self.assertEqual("ALERT", result["status"])
        self.assertEqual([PART + "!D1"], result["protected_missing_source"])

    def test_sqlite_protection(self):
        from test_sqlite_transform_integrity import database, A, B
        evidence = self.evidence("sqlite", "remove")
        instruction = evidence["instruction"]
        instruction["required"] = [A]
        instruction["protected"] = [B]
        evidence["before"]["data"] = database([(1,"a"),(2,"b"),(3,"c")])
        for rows, status in (
                ([(2,"b"),(3,"c")], "PASS_SCOPED"),
                ([(2,"changed"),(3,"c")], "ALERT"),
                ([(3,"c")], "ALERT")):
            evidence["after"]["data"] = database(rows)
            result = dispatch.compare_captured_transformation(evidence)
            self.assertEqual(status, result["status"])
            if status == "ALERT":
                self.assertEqual([B], result["protected_changed"])
        missing = '["items",[["int",9]]]'
        instruction["protected"] = [missing]
        result = dispatch.compare_captured_transformation(evidence)
        self.assertEqual("ALERT", result["status"])
        self.assertEqual([missing], result["protected_missing_source"])

    def test_docx_protection(self):
        from test_docx_transform_integrity import document, A, B
        evidence = self.evidence("docx", "replace")
        instruction = evidence["instruction"]
        instruction["required"] = [A]
        instruction["protected"] = [B]
        instruction["parameters"]["replacements"] = {A:"new"}
        evidence["before"]["data"] = document()
        evidence["after"]["data"] = document(a="new")
        self.assertEqual("PASS_SCOPED", dispatch.compare_captured_transformation(evidence)["status"])
        evidence["after"]["data"] = document(a="new", b="changed")
        result = dispatch.compare_captured_transformation(evidence)
        self.assertEqual("ALERT", result["status"])
        self.assertEqual([B], result["protected_changed"])
        instruction["required"] = [B]
        instruction["protected"] = [A]
        instruction["parameters"]["replacements"] = {B:"changed"}
        evidence["after"]["data"] = document(b="changed")
        self.assertEqual("PASS_SCOPED", dispatch.compare_captured_transformation(evidence)["status"])
        evidence["after"]["data"] = document(a="new", b="changed")
        self.assertEqual([A], dispatch.compare_captured_transformation(evidence)["protected_changed"])
        missing = "body:9/run:0/text:0"
        instruction["protected"] = [missing]
        result = dispatch.compare_captured_transformation(evidence)
        self.assertEqual("ALERT", result["status"])
        self.assertEqual([missing], result["protected_missing_source"])

    def test_pdf_protection(self):
        from test_pdf_transform_integrity import pdf, digest, A, B, NEW, OTHER
        evidence = self.evidence("pdf", "replace")
        instruction = evidence["instruction"]
        instruction["required"] = [A]
        instruction["parameters"]["replacements"] = {A:digest(NEW)}
        instruction["protected"] = [B, "object:3:0"]
        evidence["before"]["data"] = pdf()
        for output, status, changed in (
                (pdf(a=NEW), "PASS_SCOPED", None),
                (pdf(a=NEW, b=OTHER), "ALERT", [B]),
                (pdf(a=NEW, width=200), "ALERT", ["object:3:0"])):
            evidence["after"]["data"] = output
            result = dispatch.compare_captured_transformation(evidence)
            self.assertEqual(status, result["status"])
            if changed is not None:
                self.assertEqual(changed, result["protected_changed"])
        instruction["protected"] = ["object:99:0"]
        result = dispatch.compare_captured_transformation(evidence)
        self.assertEqual("ALERT", result["status"])
        self.assertEqual(["object:99:0"], result["protected_missing_source"])

    def test_simultaneous_violations_consolidated(self):
        evidence = self.evidence("json", "remove")
        evidence["instruction"]["required"] = ["/X"]
        evidence["instruction"]["protected"] = ["/Y"]
        evidence["before"]["data"] = b'{"X":1,"Y":2,"Z":3}'
        evidence["after"]["data"] = b'{"X":1,"Y":4,"W":5}'
        result = dispatch.compare_captured_transformation(evidence)
        self.assertEqual("ALERT", result["status"])
        self.assertEqual([
            {"status":"ALERT", "selector":"/W", "reasons":["UNAUTHORIZED_ADDITION"]},
            {"status":"ALERT", "selector":"/X", "reasons":["REQUIRED_CHANGE_MISSING"]},
            {"status":"ALERT", "selector":"/Y", "reasons":["PROTECTED_MEMBER_CHANGED","UNAUTHORIZED_CHANGE"]},
            {"status":"ALERT", "selector":"/Z", "reasons":["UNAUTHORIZED_REMOVAL"]},
        ], result["findings"])

    def test_consolidation_preserves_uncertainty_and_deduplicates(self):
        from handoff_monitor.transformation_findings import consolidate_findings
        alert = {"status":"ALERT", "code":"TEST", "protected_changed":["X"]}
        unknown = {"status":"UNKNOWN", "code":"NOT_COMPARABLE"}
        self.assertEqual([
            {"status":"ALERT", "selector":"X", "reasons":["PROTECTED_MEMBER_CHANGED"]},
            unknown,
        ], consolidate_findings(alert, alert, unknown))
