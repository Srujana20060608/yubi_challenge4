import unittest
from voiceaudit.textnorm import *


class TestChecksums(unittest.TestCase):
    def test_verhoeff_known_vector(self):
        self.assertEqual(verhoeff_check_digit("236"), "3")
        self.assertTrue(verhoeff_ok("2363"))
        self.assertFalse(verhoeff_ok("2364"))

    def test_verhoeff_detects_all_single_digit_errors_and_adjacent_swaps(self):
        base = "234567890124"
        full = base + verhoeff_check_digit(base)
        self.assertTrue(verhoeff_ok(full))
        for i in range(len(full)):
            for d in "0123456789":
                if d != full[i]:
                    self.assertFalse(verhoeff_ok(full[:i] + d + full[i + 1:]))
        for i in range(len(full) - 1):
            if full[i] != full[i + 1]:
                sw = full[:i] + full[i + 1] + full[i] + full[i + 2:]
                self.assertFalse(verhoeff_ok(sw))

    def test_luhn(self):
        self.assertTrue(luhn_ok("4111111111111111"))
        self.assertFalse(luhn_ok("4111111111111112"))


class TestSensitive(unittest.TestCase):
    def test_card_variants(self):
        for t in ["Card 4111 1111 1111 1111.", "card 4111-1111-1111-1111",
                  "four one one one one one one one one one one one one one one one",
                  "four " + "double one " * 7 + "one"]:
            self.assertIn("card", sensitive_kinds(t), t)

    def test_pan(self):
        self.assertIn("pan", sensitive_kinds("PAN is ABCDE1234F"))
        self.assertIn("pan", sensitive_kinds("P A N: A B C D E 1 2 3 4 F"))
        self.assertNotIn("pan", sensitive_kinds("Your EMI of 4500 rupees is due"))

    def test_otp_needs_keyword_and_digits(self):
        self.assertIn("credential", sensitive_kinds("Your OTP is 482913"))
        self.assertNotIn("credential", sensitive_kinds("Never share your OTP with anyone"))
        self.assertNotIn("credential", sensitive_kinds("Your EMI is 482913 rupees"))

    def test_checksum_invalid_numbers_not_flagged_even_long(self):
        self.assertEqual(sensitive_kinds("Reference 6460653285723164"), set())   # regression: sliding-window FP
        self.assertEqual(sensitive_kinds("Reference 9876543210"), set())

    def test_redact_masks_digits_and_pan(self):
        self.assertNotIn("4111", redact("number 4111 1111 1111 1111 ok"))
        self.assertNotIn("ABCDE1234F", redact("pan ABCDE1234F"))


class TestNorm(unittest.TestCase):
    def test_evasions(self):
        self.assertEqual(norm("A-R-R-E-S-T you"), "arrest you")
        self.assertEqual(norm("AR\u200bREST"), "arrest")
        self.assertEqual(norm("don\u2019t"), "don't")

    def test_neg_before(self):
        self.assertTrue(neg_before("this is not a guaranteed", 14, 4))
        self.assertFalse(neg_before("we offer a guaranteed", 12, 4))
