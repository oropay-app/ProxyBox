"""Full private pipe protocol using a simulated paired phone, without network or root."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

PI = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PI / 'app'))
sys.path.insert(0, str(PI))
import ios_location as ios
import ios_device_bridge as bridge


HELPER = r'''
import contextlib, os, sys
from pathlib import Path
import ios_device_bridge as b
root = Path(__file__).parent
mode = os.environ.get('FAKE_PHONE', '')
b.GUARD_PATHS = {k:root/k for k in b.GUARD_PATHS}
b.private_home = lambda: root
b.pair_records = lambda path: {'test-device': {'peer_name': 'test'}}
b.mutation_lock = lambda path: contextlib.nullcontext()

def record(event):
    with (root/'events').open('a') as f:
        print(event, file=f)

class Phone:
    def __init__(self, *args): pass

    @contextlib.asynccontextmanager
    async def connection(self, ident, *, tunnel):
        record('open' if tunnel else 'extra connection')
        if mode == 'connect_failure': raise OSError
        if mode == 'early_exit': os._exit(1)
        try:
            yield dict(device_id=ident, device_ipv4='10.77.0.10'), object()
        finally:
            record('closed')

    async def ddi_ready(self, rsd):
        if mode == 'route_changed':
            (root/'proxy.json').write_text('{"outbound":{"type":"changed"}}')
        return True

    @contextlib.asynccontextmanager
    async def location(self, rsd):
        yield self

    async def invoke(self, feature, payload, *, action_identifier):
        print('private-library-output')
        record('set' if payload else 'clear')
        if mode == 'lost_ack': os._exit(2)
        if mode == 'timeout': raise TimeoutError
        return {}

b.PmdBackend = Phone
raise SystemExit(b.main())
'''


class SessionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        helper = self.root / 'fake.py'
        helper.write_text('import sys\nsys.path.insert(0, %r)\n' % str(PI) + HELPER)
        env = patch.dict(os.environ, GEOBOX_IOS_PYTHON=sys.executable,
                         GEOBOX_IOS_BRIDGE=str(helper), FAKE_PHONE='')
        env.start()
        self.addCleanup(env.stop)
        self.c = ios.Controller(self.root, self.geo, available=lambda: True)
        self.c.refresh_devices()
        self.c.action('auto_on', 'test-device')

    def geo(self, address):
        self.assertEqual(address, '10.77.0.10')
        self.assertEqual(self.events(), ['open'])
        return dict(ok=True, city='Sample', latitude=4, longitude=-7,
                    guards=ios.guards(self.root))

    def events(self):
        return (self.root / 'events').read_text().splitlines()

    def step(self, mode=''):
        os.environ['FAKE_PHONE'] = mode
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs):
            self.c.tick()
        self.assertNotIn('test-device', logs.getvalue())
        self.assertNotIn('private-library-output', logs.getvalue())
        return self.c.snapshot()['devices'][0]

    def test_one_connection_one_delivery_with_no_duplicate(self):
        result = self.step()
        self.assertEqual(result['status'], 'accepted')
        self.assertEqual(result['city'], 'Sample')
        self.step()
        self.assertEqual(self.events(), ['open', 'set', 'closed'])

    def test_clear_does_not_resolve_a_proxy(self):
        self.c.resolve_geo = lambda _: self.fail('clear should not resolve')
        self.c.action('clear', 'test-device')
        self.assertEqual(self.step()['status'], 'cleared')
        self.assertEqual(self.events(), ['open', 'clear', 'closed'])

    def test_lookup_failure_closes_without_delivery(self):
        self.c.resolve_geo = lambda _: {'ok': False, 'message': 'lookup failed'}
        self.assertEqual(self.step()['message'], 'lookup failed')
        self.assertEqual(self.events(), ['open', 'closed'])

    def test_early_exit_can_retry(self):
        result = self.step('early_exit')
        self.assertEqual(result['status'], 'offline')
        self.assertTrue(result['auto'])

    def test_connect_failure_can_retry(self):
        result = self.step('connect_failure')
        self.assertEqual(result['status'], 'offline')
        self.assertTrue(result['auto'])

    def test_recheck_after_image_check_blocks_changed_route(self):
        self.assertEqual(self.step('route_changed')['status'], 'error')
        self.assertEqual(self.events(), ['open', 'closed'])

    def test_process_lost_after_submit_stops_retries(self):
        result = self.step('lost_ack')
        self.assertEqual(result['status'], 'timeout')
        self.assertFalse(result['auto'])
        self.step()
        self.assertEqual(self.events(), ['open', 'set'])

    def test_device_ack_timeout_stops_retries(self):
        result = self.step('timeout')
        self.assertFalse(result['auto'])
        self.assertEqual(self.events(), ['open', 'set', 'closed'])

    def test_session_rejects_changed_recipient_or_missing_guard(self):
        good = dict(action='clear', device_id='test-device', guard=ios.guards(self.root),
                    expected_ipv4='10.77.0.10')
        for command in (dict(good, device_id='other-device'),
                        dict(good, expected_ipv4='10.77.0.11'),
                        {k:v for k,v in good.items() if k!='guard'},
                        dict(action='identify',device_id='test-device')):
            with self.assertRaises(bridge.BridgeError):
                bridge.session_command(command, 'test-device', '10.77.0.10')
