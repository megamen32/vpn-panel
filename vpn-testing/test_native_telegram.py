"""Focused integration: reject HTTP-only green, bad nonce and stalled native DC.

Expected <1s, emergency wall 10s. No external account or network is used.
"""
import json
import socket
import struct
import threading
import time
import unittest
from unittest import mock

from unified_runner import _read_exact, _telegram_dc, _telegram_native_check, endpoint_eligible, load_plan
from pathlib import Path


class NativeTelegramTest(unittest.TestCase):
    def wire_probe(self, reply):
        client, server = socket.socketpair()
        errors = []

        def serve():
            try:
                with server:
                    server.settimeout(1)
                    self.assertEqual(_read_exact(server, 3), b'\x05\x01\x00')
                    server.sendall(b'\x05\x00')
                    self.assertEqual(_read_exact(server, 10), b'\x05\x01\x00\x01' + socket.inet_aton('91.108.56.130') + b'\x01\xbb')
                    server.sendall(b'\x05\x00\x00\x01' + bytes(6))
                    request = _read_exact(server, 42)
                    self.assertEqual(request[:2], b'\xef\x0a')
                    self.assertEqual(struct.unpack('<I', request[22:26])[0], 0xbe7e8ef1)
                    reply(server, request[26:])
            except Exception as exc:
                errors.append(exc)

        worker = threading.Thread(target=serve)
        worker.start()
        with mock.patch('unified_runner.socket.create_connection', return_value=client):
            result = _telegram_dc('91.108.56.130', 11080, .15)
        worker.join(1)
        self.assertFalse(worker.is_alive())
        if errors:
            raise errors[0]
        return result

    def test_matching_nonce_passes_and_foreign_nonce_fails(self):
        for valid in (True, False):
            def reply(server, nonce):
                payload = struct.pack('<QQII', 0, 1, 20, 0x05162463) + (nonce if valid else bytes(16))
                server.sendall(bytes([10]) + payload)
            result = self.wire_probe(reply)
            self.assertEqual(result['ok'], valid)

    def test_stalled_dc_fails_within_one_total_deadline(self):
        result = self.wire_probe(lambda server, nonce: time.sleep(.2))
        self.assertFalse(result['ok'])
        self.assertLess(result['latencyMs'], 250)

    def test_oversized_frame_rejected_without_allocating_payload(self):
        result = self.wire_probe(lambda server, nonce: server.sendall(b'\x7f\xff\xff\xff'))
        self.assertFalse(result['ok'])
        self.assertIn('frame length', result['error'])

    def test_website_success_does_not_hide_missing_or_bad_native_result(self):
        plan = load_plan(Path(__file__).with_name('test-plan.json'))
        endpoint = {'checks': [{'id': 'telegram', 'ok': True}], 'udp': {'ok': True}}
        self.assertFalse(endpoint_eligible(plan, endpoint, 'health'))
        endpoint['telegramNative'] = {'ok': False}
        self.assertFalse(endpoint_eligible(plan, endpoint, 'health'))
        endpoint['telegramNative'] = {'ok': True}
        self.assertTrue(endpoint_eligible(plan, endpoint, 'health'))

    def test_current_dcs_are_required_and_failed_historical_ip_remains_visible(self):
        spec = load_plan(Path(__file__).with_name('test-plan.json'))['telegramNativeCheck']
        def result(dc, *_):
            return {'dc': dc, 'ok': dc != '91.108.56.130', 'latencyMs': 100}
        with mock.patch('unified_runner._telegram_dc', side_effect=result):
            observed = _telegram_native_check(spec, 11080)
        self.assertTrue(observed['ok'])
        self.assertEqual(len(observed['dcs']), 5)
        self.assertFalse(observed['advisoryOk'])
        self.assertEqual(observed['advisoryDcs'][0]['dc'], '91.108.56.130')
        def failed_current(dc, *_):
            return {'dc': dc, 'ok': dc != '149.154.171.5', 'latencyMs': 100}
        with mock.patch('unified_runner._telegram_dc', side_effect=failed_current):
            observed = _telegram_native_check(spec, 11080)
        self.assertFalse(observed['ok'])
        self.assertTrue(observed['advisoryOk'])


if __name__ == '__main__':
    unittest.main()
