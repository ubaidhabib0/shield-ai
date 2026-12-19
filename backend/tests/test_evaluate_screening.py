import unittest
from evaluate_screening import CASES, evaluate


class ScreeningEvaluationTests(unittest.TestCase):
    def test_all_cases_counted(self):
        for threshold in (0, 20, 40, 60, 80, 100):
            report = evaluate(threshold)
            self.assertEqual(sum(report[key] for key in ("tp", "fp", "tn", "fn")), len(CASES))
            self.assertEqual(report["tp"] + report["fn"], sum(label for _, _, label in CASES))

    def test_threshold_tradeoff(self):
        low, high = evaluate(20), evaluate(60)
        self.assertGreaterEqual(low["recall"], high["recall"])
        self.assertGreaterEqual(low["false_positive_rate"], high["false_positive_rate"])
        self.assertGreater(low["fp"], 0)
        self.assertGreater(high["fn"], 0)

    def test_threshold_validation(self):
        for threshold in (-1, 101):
            with self.assertRaises(ValueError):
                evaluate(threshold)
