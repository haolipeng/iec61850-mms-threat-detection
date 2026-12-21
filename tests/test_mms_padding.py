"""Regression checks for report Data BIT STRING padding handling."""
import unittest

from src.utils.normalize_mms_padding import report_padding
from src.utils.reconstruct_pcap import tlv


def report(data):
    return tlv(0xa3, tlv(0xa0, tlv(0xa1, tlv(0x80, b'RPT')) + tlv(0xa0, data)))


class PaddingTests(unittest.TestCase):
    def test_two_bit_value_and_six_unused_bits(self):
        raw = report(bytes.fromhex('840206ff'))
        self.assertEqual(report_padding(raw), [(len(raw) - 1, 6)])

    def test_skip_bit_string_lookalikes(self):
        # A long octet string containing the same byte sequence is opaque.
        opaque = tlv(0x89, bytes.fromhex('840206ff') * 40)
        nested = tlv(0xa2, tlv(0xa1, bytes.fromhex('84020241')))
        raw = report(opaque + nested)
        self.assertEqual(report_padding(raw), [(len(raw) - 1, 2)])
        self.assertEqual(report_padding(tlv(0xa0, nested)), [])

    def test_reject_invalid_bounds(self):
        with self.assertRaises(ValueError):
            report_padding(report(bytes.fromhex('840306ff')))
        with self.assertRaises(ValueError):
            report_padding(report(bytes.fromhex('840208ff')))


if __name__ == '__main__':
    unittest.main()
