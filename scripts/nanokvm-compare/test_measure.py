import contextlib
import io
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import measure as m


def sample(up, user, start=100):
    stat = '7 (a ) b) S ' + '0 ' * 10 + f'{user} 3 ' + '0 ' * 6 + str(start)
    return m.parse(f'{stat}\n{up} 0\nVmRSS: 11 kB\nVmHWM: 13 kB\n'
                   'RssAnon: 9 kB\nMemAvailable: 42 kB\n', 100)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(500 if self.path == '/fail' else 200)
        self.send_header('Content-Length', '20' if self.path == '/partial' else '6')
        self.end_headers()
        self.wfile.write(b'SECRET')

    def log_message(self, *args):
        pass


class Checks(unittest.TestCase):
    def test_units(self):
        a, b = sample(2, 5), sample(4, 55)
        self.assertEqual(m.delta(a, b), dict(cpu_ms=500, elapsed_ms=2000, cpu_pct=25))
        self.assertEqual(a['rss_bytes'], 11264)
        self.assertEqual(a['available_bytes'], 43008)
        self.assertEqual(m.mbps(125000, .5), 2)
        with self.assertRaises(ValueError):
            m.delta(a, sample(4, 55, 101))

    def test_download(self):
        with HTTPServer(('127.0.0.1', 0), Handler) as server:
            thread = Thread(target=server.serve_forever, kwargs={'poll_interval': .01})
            thread.start()
            try:
                url = f'http://127.0.0.1:{server.server_port}/'
                output = io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    result = m.request(url, (), 2, expected=6)
                    self.assertEqual(result['bytes'], 6)
                    for path, size in [('partial', 6), ('fail', 6), ('', 7)]:
                        with self.assertRaises(ValueError):
                            m.request(url + path, (), 2, expected=size)
                self.assertNotIn('SECRET', output.getvalue() + str(result))
            finally:
                server.shutdown()
                thread.join()
