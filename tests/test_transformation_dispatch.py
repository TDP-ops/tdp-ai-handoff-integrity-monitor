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
                    self.assertEqual(expected,result)

    def test_unsupported_scope(self):
        for field, value in (("limits", {"max":1}), ("protected", ["Y"])):
            evidence = self.evidence("csv","remove")
            evidence["instruction"][field] = value
            self.assertEqual("UNKNOWN", dispatch.compare_captured_transformation(evidence)["status"])
        self.assertEqual("UNKNOWN", dispatch.compare_captured_transformation(
            self.evidence("pdf","remove"))["status"])

    def test_missing_capture_preserved(self):
        for status in ("ERROR","ALERT","UNKNOWN"):
            evidence = {"status":status,"code":"TEST"}
            self.assertEqual(evidence, dispatch.compare_captured_transformation(evidence))
