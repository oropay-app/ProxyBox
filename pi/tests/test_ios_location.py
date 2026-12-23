"""Paired iPhone scheduling with an in-memory bridge and temporary config."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
import ios_location as ios


class LocationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.etc = Path(tmp.name)
        self.ip = '10.77.0.12'
        self.actions = []
        self.identify_error = self.send_error = None
        self.time = 10
        clock = patch.object(ios.time, 'monotonic', side_effect=lambda: self.time)
        clock.start()
        self.addCleanup(clock.stop)
        self.controller = ios.Controller(self.etc, self.locate, bridge=self.bridge, available=lambda: True)
        self.controller.refresh_devices()
        self.clients(self.phone())
        self.controller.action('auto_on', 'phone')

    def phone(self, joined=100):
        return {'ip': self.ip, 'mac': 'test-phone', 'joined_at': joined}

    def clients(self, *rows):
        self.controller.observe_clients(rows)

    def locate(self, address):
        return dict(ok=True, latitude=1, longitude=2, guards=ios.guards(self.etc))

    def bridge(self, req, *, prepare=None):
        action = req['action']
        if action == 'devices':
            return {'devices': [{'id': 'phone'}]}
        self.actions.append(action)
        if action != 'identify' or prepare is None:
            raise AssertionError('expected one paired session')
        if self.identify_error:
            return self.identify_error
        req = prepare(self.ip)
        if req is None:
            return {'ok': False, 'outcome': 'not_sent'}
        self.actions.append(req['action'])
        if req['guard'] != ios.guards(self.etc) or req['expected_ipv4'] != self.ip:
            return {'ok': False, 'error': 'stale_request', 'outcome': 'not_sent'}
        return self.send_error or {'ok': True}

    def test_reconnect_same_address_same_profile(self):
        c = self.controller
        c.tick()
        self.clients()
        c.tick()
        self.assertEqual(self.actions, ['identify', 'set'])
        c.wake.clear()
        self.clients(self.phone())
        self.assertTrue(c.wake.is_set())
        c.tick()
        c.tick()
        self.assertEqual(self.actions, ['identify', 'set'] * 2)

    def test_new_session_between_samples_and_no_jitter_or_other_client_resend(self):
        c = self.controller
        c.tick()
        self.clients(self.phone(101), {'ip': '10.77.0.13', 'mac': 'other'})
        c.tick()
        self.assertEqual(self.actions.count('set'), 1)
        self.clients(self.phone(200))
        c.tick()
        self.assertEqual(self.actions.count('set'), 2)

    def test_new_lease_rediscovers_paired_phone(self):
        self.controller.tick()
        self.ip = '10.77.0.23'
        self.clients(self.phone())
        self.controller.tick()
        self.assertEqual(self.actions, ['identify', 'set'] * 2)
        self.assertEqual(self.controller.snapshot()['devices'][0]['status'], 'accepted')

    def test_new_profile_skips_old_retry_delay(self):
        c = self.controller
        self.identify_error = {'ok': False, 'outcome': 'not_sent'}
        c.tick()
        c.tick()
        self.assertEqual(self.actions, ['identify'])
        self.identify_error = None
        (self.etc / 'proxy.json').write_text(json.dumps({'outbound': {'server': 'new'}}))
        c.tick()
        self.assertEqual(self.actions, ['identify', 'identify', 'set'])

    def test_identification_timeout_is_retryable_and_backoff_is_capped(self):
        c = self.controller
        self.identify_error = {'ok': False, 'outcome': 'unknown'}
        for number, wait in enumerate([15, 30, 60, 120, 120], 1):
            c.tick()
            self.time += wait - 1
            c.tick()
            self.assertEqual(len(self.actions), number)
            self.time += 1
        self.assertTrue(c.snapshot()['devices'][0]['auto'])
        self.identify_error = None
        c.tick()
        self.assertEqual(self.actions[-1], 'set')

    def test_reconnect_skips_backoff_and_unknown_mutation_stops_auto(self):
        c = self.controller
        self.clients()
        self.identify_error = {'ok': False, 'outcome': 'not_sent'}
        c.tick()
        self.identify_error = None
        self.send_error = {'ok': False, 'outcome': 'unknown'}
        self.clients(self.phone())
        c.tick()
        self.assertFalse(c.snapshot()['devices'][0]['auto'])
        self.time += 300
        self.clients(self.phone(200))
        c.tick()
        self.assertEqual(self.actions, ['identify', 'identify', 'set'])

    def test_manual_sync_does_not_race_an_extra_auto_command(self):
        c = self.controller
        c.tick()
        self.assertEqual(c.action('sync', 'phone')[0], 'ok')
        c.tick()
        self.assertEqual(self.actions, ['identify', 'set'] * 2)

    def test_auto_off_and_pending_clear(self):
        c = self.controller
        c.action('auto_off', 'phone')
        self.clients(self.phone(200))
        c.tick()
        self.assertEqual(self.actions, [])
        c.action('clear', 'phone')
        self.identify_error = {'ok': False, 'outcome': 'unknown'}
        c.tick()
        self.identify_error = None
        self.clients(self.phone(250))
        c.tick()
        self.clients(self.phone(350))
        c.tick()
        self.assertEqual(self.actions, ['identify', 'identify', 'clear'])

    def test_disabling_during_lookup_cancels_delivery(self):
        c = self.controller
        def disable(address):
            c.action('auto_off', 'phone')
            return self.locate(address)
        c.resolve_geo = disable
        c.tick()
        self.assertEqual(c.snapshot()['devices'][0]['status'], 'error')
        self.clients(self.phone(250))
        c.tick()
        self.assertEqual(self.actions.count('identify'), 1)

    def test_reconnect_during_failed_delivery_overrides_backoff(self):
        c = self.controller
        def disconnect(address):
            self.clients()
            self.clients(self.phone(300))
            return {'ok': False}
        c.resolve_geo = disconnect
        c.tick()
        c.resolve_geo = self.locate
        c.tick()
        self.assertEqual(self.actions, ['identify', 'identify', 'set'])
